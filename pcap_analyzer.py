"""Extract the public IP addresses from pcap files or live traffic and show what is known about them."""

import argparse
import csv
import datetime
import email.utils
import functools
import gzip
import ipaddress
import json
import math
import os
import re
import sys
import tempfile
import threading
import time
import zlib
from collections import Counter, deque

import requests
from rich.box import ASCII_DOUBLE_HEAD
from rich.cells import cell_len
from rich.console import Console
from rich.live import Live
from rich.markup import escape
from rich.progress import (
    Progress,
    ProgressColumn,
    TaskProgressColumn,
    TextColumn,
    TimeRemainingColumn,
)
from rich.progress_bar import ProgressBar
from rich.table import Table
from scapy.error import Scapy_Exception
from scapy.layers.dns import DNS
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.utils import PcapReader

__version__ = '1.2.0'   # the release workflow reads and changes this line

RIPE_URL = 'https://stat.ripe.net/data/whois/data.json'
THREATFOX_URL = 'https://threatfox-api.abuse.ch/api/v1/'
PCAP_SUFFIXES = ('pcap', 'pcapng', '.cap')
THREATFOX_KEY_VARIABLE = 'THREATFOX_API_KEY'
TIMEOUT = 30        # seconds
LOOKUPS_AT_ONCE = 4 # several times faster than one at a time, without straining the free services
RETRIES = 2         # more tries when a service is busy or the connection drops, after 1 and 2 seconds
BUSY_STATUSES = (429, 500, 502, 503, 504)
MAX_RETRY_DELAY = 30    # seconds; if a service asks for more, the lookup fails instead
MAX_SAVED_AGE = {'ripe': 7 * 86400, 'threatfox': 86400}     # seconds that saved results are used for
NO_RESULT = '-'     # the service has no data
NOT_CHECKED = '?'   # the lookup failed or was skipped, so nothing is known
FORMULA_STARTS = tuple('=+-@\uff1d\uff0b\uff0d\uff20')     # including the full-width forms of these four signs
LIVE_ROWS = 20      # IPs shown while capturing; the final table has all of them
MAX_HOSTNAMES = 5   # host names kept for each IP
MAX_HELLOS = 100    # TLS connections whose first message is waiting for its next packet
MAX_HELLO_SIZE = 2 ** 14        # bytes of such a message that are kept
MAX_HELLO_PACKETS = 100         # packets of such a message that are read. Usually there are one to three.
MAX_PORTS = 50      # ports kept for each IP
# The start of an unencrypted HTTP request to the server itself, up to the line with the name of the host.
# Requests to a proxy start with a full address or CONNECT instead, and name another server.
HTTP_REQUEST = re.compile(rb'[A-Za-z0-9!#$%&\'*+.^_`|~-]+ [/*][^\r\n]* HTTP/1\.[01]\r\n'
                          rb'(?:[^\r\n]+\r\n)*?(?i:host):[ \t]*([a-zA-Z0-9._-]+)(?::[0-9]*)?[ \t]*\r\n')
MIN_HOSTNAME_WIDTH = 18
GOOD_HOSTNAME_WIDTH = 32
MIN_WRAP_WIDTH = 12
SHOWN_PORTS = 3     # ports of each IP in the table
LOOKUP_FIELDS = ('net_range', 'net_name', 'country', 'mal_score', 'mal_type', 'mal_alias')
EXPORT_FIELDS = ('source', 'ip', 'hostnames', 'ports', 'packets_from', 'packets_to', 'bytes_from', 'bytes_to',
                 'first_seen', 'last_seen', 'ripe_checked', *LOOKUP_FIELDS[:3], 'threatfox_checked', *LOOKUP_FIELDS[3:])
COLUMNS = (     # heading (short ones on two lines save room), field, style, alignment, importance
    ('IP', 'ip', 'cyan', 'left', 0),
    ('Hostname', 'hostnames', 'cyan', 'left', 1),
    ('Ports', 'ports', None, 'left', 8),
    ('Pkts\nFrom', 'packets_from', None, 'right', 7),
    ('Pkts\nTo', 'packets_to', None, 'right', 7),
    ('Bytes\nFrom', 'bytes_from', None, 'right', 9),
    ('Bytes\nTo', 'bytes_to', None, 'right', 9),
    ('Net Range', 'net_range', 'dim cyan', 'left', 10),
    ('Net Name', 'net_name', 'dim cyan', 'left', 2),
    ('Country', 'country', 'dim cyan', 'left', 3),
    ('Mal\nScore', 'mal_score', 'red', 'left', 4),
    ('Mal Type', 'mal_type', 'red', 'left', 5),
    ('Mal Alias', 'mal_alias', 'red', 'left', 6),
)
# When the terminal is too narrow for all columns, those with the highest importance number are left out
# first. The IP always stays. The extras, from this number up, are only shown if nothing has to be squeezed.
EXTRA_COLUMNS = 9
NO_WRAP = ('ip', 'hostnames', 'country', 'mal_score')


def make_console(**options):
    """ Returns a console that shows text as it is. Rich would otherwise show parts of some IPv6 addresses,
        such as :1234: or :abc:, as emoji. """
    return Console(emoji=False, **options)


console = make_console()
pause = time.sleep


class PlainBar(ProgressBar):
    """ A progress bar drawn with -, as Rich draws it on terminals that have no line characters """

    def __rich_console__(self, console, options):
        options = options.copy()
        options.encoding = 'ascii'
        return super().__rich_console__(console, options)


class PlainBarColumn(ProgressColumn):
    def render(self, task):
        return PlainBar(total=task.total, completed=task.completed, width=40)


class LookupFailed(Exception):
    """A lookup service could not be used."""


class NotACache(Exception):
    """A file exists but does not contain saved lookup results."""


def positive(number_type):
    def parse(text):
        value = number_type(text)
        if not value > 0:
            raise argparse.ArgumentTypeError('must be more than 0')
        return value
    parse.__name__ = number_type.__name__
    return parse


def parse_arguments(argv=None):
    parser = argparse.ArgumentParser(
        description='pcap_analyzer.py is a script that will:\n'
                    '    * recurse through a provided directory to identify pcaps,\n'
                    '      or capture live traffic from a network interface,\n'
                    '    * extract unique public IPs,\n'
                    '    * and provide security intelligence via a user-friendly graph output.',
        formatter_class=argparse.RawTextHelpFormatter,
        epilog=f'Set {THREATFOX_KEY_VARIABLE} to check the IPs against ThreatFox.\n'
               'A free key is available from https://auth.abuse.ch/\n ',
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        '-d', '--directory',
        help='The directory path to scan for pcap files.\nDefault value: [current directory]',
    )
    source.add_argument(
        '-i', '--interface',
        help='Capture live traffic from this network interface instead,\n'
             'until Ctrl+C is pressed. Needs administrator or root rights.',
    )
    source.add_argument(
        '--list-interfaces', action='store_true',
        help='Show the network interfaces that can be captured from.',
    )
    parser.add_argument(
        '--duration', metavar='SECONDS', type=positive(float),
        help='With --interface: stop after this many seconds.',
    )
    parser.add_argument(
        '--count', metavar='PACKETS', type=positive(int),
        help='With --interface: stop after this many packets.',
    )
    parser.add_argument(
        '--filter', metavar='EXPRESSION',
        help='With --interface: only capture the packets that match this filter,\n'
             'in tcpdump syntax, such as "tcp port 443" or "not port 22".',
    )
    parser.add_argument(
        '--top', metavar='N', type=positive(int),
        help='Only look up, show and save the N public IPs with the most packets\n'
             'of each pcap or capture. A live capture looks them up when it ends.',
    )
    parser.add_argument(
        '--no-lookup', action='store_true',
        help='Send nothing to RIPE or ThreatFox. Shows what the traffic itself tells.',
    )
    parser.add_argument(
        '--cache', metavar='FILE',
        help='Remember lookup results in this .json file and use them in later runs,\n'
             'those from ThreatFox for a day and those from RIPE for a week.',
    )
    parser.add_argument(
        '-o', '--output', metavar='FILE',
        help='Also save the results to a .csv or .json file.\nAn existing file is replaced.',
    )
    parser.add_argument('--version', action='version', version=f'pcap_analyzer.py {__version__}')
    args = parser.parse_args(argv)
    if args.interface is None:
        if args.duration is not None or args.count is not None or args.filter is not None:
            parser.error('--duration, --count and --filter need --interface')
        if args.directory is None:
            args.directory = os.getcwd()
        if not os.path.isdir(args.directory):
            parser.error(f'not a directory: {args.directory}')
    if args.cache is not None:
        if args.no_lookup:
            parser.error('--cache makes no sense with --no-lookup')
        if not args.cache.lower().endswith('.json'):    # above all, it must not look like a pcap
            parser.error('the file for --cache must end in .json')
        if os.path.isdir(args.cache) or not os.path.isdir(os.path.dirname(args.cache) or '.'):
            parser.error(f'cannot write to {args.cache}')
    if args.output is not None:
        # Checked now, so a long run doesn't end without its results
        if not args.output.lower().endswith(('.csv', '.json')):
            parser.error('the output file must end in .csv or .json')
        if os.path.isdir(args.output) or not os.path.isdir(os.path.dirname(args.output) or '.'):
            parser.error(f'cannot create the output file: {args.output}')
        if args.cache is not None and same_file(args.cache, args.output):
            parser.error('--cache and --output must be different files')
    return args


def same_file(one, other):
    """ Whether two paths lead to the same file, which may not exist yet. For new files, names that only
        differ in upper and lower case count as the same, as they are on Windows and usually on macOS. """
    if os.path.exists(one) and os.path.exists(other):
        return os.path.samefile(one, other)
    return os.path.realpath(one).casefold() == os.path.realpath(other).casefold()


def get_pcaps(srcdir):
    """ Returns a sorted list of pcap files recursively identified from supplied directory """
    return sorted(
        os.path.join(root, name)
        for root, _, names in os.walk(srcdir)
        for name in names if name.lower().endswith(PCAP_SUFFIXES)
    )


@functools.lru_cache(maxsize=65536)
def public_address(ip):
    """ Returns the IP as an address object if it is public (e.g., non-RFC1918, loopback, linklocal, ...) """
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return address if address.is_global and not address.is_multicast else None


def clean_hostname(name):
    """ Returns a host name from a packet as lower-case text without unusual characters """
    text = name.decode('ascii', 'replace') if isinstance(name, bytes) else str(name)
    text = text.rstrip('.').lower()[:253]
    return ''.join(character if '!' <= character <= '~' else '?' for character in text)


def is_ip(text):
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def first_message(data):
    """ Returns the first message of a TLS connection, which can be spread over several records, and whether
        the rest of it is still to come """
    message, position = b'', 0
    while data[position:position + 2] == b'\x16\x03'[:len(data) - position]:     # a record with setup messages
        if position + 5 > len(data):
            return message, True
        end = position + 5 + int.from_bytes(data[position + 3:position + 5], 'big')
        message += data[position + 5:end]
        if len(message) >= 4 + int.from_bytes(message[1:4], 'big') > 4:
            return message, False
        if end >= len(data):
            return message, True
        position = end
    return message, False


def server_name(hello):
    """ Returns the name of the server a TLS connection is for, from its first message, or b'' if it is not there.
        The message may be incomplete. Raises an IndexError if it ends early or is damaged. """
    def number(position, size):
        if position + size > len(hello):
            raise IndexError
        return int.from_bytes(hello[position:position + size], 'big')

    position = 38                               # after the message type, length, version and random bytes
    position += 1 + number(position, 1)         # session ID
    position += 2 + number(position, 2)         # cipher suites
    position += 1 + number(position, 1)         # compression methods
    end = position + 2 + number(position, 2)    # extensions
    position += 2
    while position < end:
        kind, size = number(position, 2), number(position + 2, 2)
        if kind == 0:                           # server name: list length, name type, name length, name
            length = number(position + 7, 2)
            number(position + 9, length)        # the whole name must be there
            return hello[position + 9:position + 9 + length] if number(position + 6, 1) == 0 else b''
        position += 4 + size
    return b''


def service_port(packet):
    """ Returns the port a packet is for, such as (443, 'tcp'), or None """
    for layer, name in ((TCP, 'tcp'), (UDP, 'udp')):
        if layer in packet:
            # The lower port is usually the service, and the higher one the client's temporary port
            return min(packet[layer].sport, packet[layer].dport), name
    return None


def count_port(ports, port):
    """ Counts a port, keeping only the MAX_PORTS busiest so that a port scan cannot use up the memory """
    if port in ports or len(ports) < MAX_PORTS:
        ports[port] += 1
    else:
        # The "space-saving" method: the new port takes over the place and count of the least used
        # one. A port that gets busy later then still rises to the top.
        least_used = min(ports, key=ports.get)
        ports[port] = ports.pop(least_used) + 1


def busiest_ports(ports):
    """ Returns ports as text such as 443/tcp, with the most used first """
    ordered = sorted(ports.items(), key=lambda item: (-item[1], item[0]))
    return [f'{port}/{protocol}' for (port, protocol), _ in ordered]


class Traffic:
    """Counts the packets of each public IP, and collects the host names that resolved to it."""

    def __init__(self):
        self.lock = threading.Lock()    # during a live capture, packets arrive on another thread
        self.ips = {}                   # public IP: its counters
        self.hostnames = {}             # public IP: the names it was looked up or contacted under
        self.hellos = {}                # TLS connection: where its first message starts, the pieces by position and the packets read

    def add(self, packet):
        with self.lock:
            port = service_port(packet)
            # The size on the network, which is more than was saved if the capture cut packets short
            size = packet.wirelen or len(packet.original)
            for layer in (IP, IPv6):
                if layer in packet:
                    self.count(packet[layer].src, 'from', port, size, packet.time)
                    self.count(packet[layer].dst, 'to', port, size, packet.time)
            if TCP in packet:
                ip = packet[TCP].underlayer     # of several IP layers in a tunnel, the one that TCP belongs to
                while ip is not None and not isinstance(ip, (IP, IPv6)):
                    ip = ip.underlayer
                if ip is not None:
                    self.learn_server_name(ip, packet[TCP])
            if DNS in packet:
                try:
                    self.learn_hostnames(packet[DNS])
                except (AttributeError, IndexError, TypeError, ValueError):
                    pass  # a damaged DNS message

    def count(self, ip, direction, port, size, time):
        if public_address(ip):
            counters = self.ips.get(ip)
            if counters is None:
                counters = self.ips[ip] = {'packets_from': 0, 'packets_to': 0, 'bytes_from': 0, 'bytes_to': 0,
                                           'first_seen': float(time), 'last_seen': float(time), 'ports': Counter()}
            counters[f'packets_{direction}'] += 1
            counters[f'bytes_{direction}'] += size
            # Packets are not always saved in order
            counters['first_seen'] = min(counters['first_seen'], float(time))
            counters['last_seen'] = max(counters['last_seen'], float(time))
            if port:
                count_port(counters['ports'], port)

    def learn_hostnames(self, dns):
        if not dns.qr or not dns.qd:
            return
        # The name that was asked for, since the answers may be for an alias of it
        name = clean_hostname(dns.qd[0].qname)
        for record in dns.an or ():
            if record.type in (1, 28):  # A and AAAA
                self.add_hostname(str(record.rdata), name)

    def add_hostname(self, ip, name):
        address = public_address(ip)
        if address and name:
            names = self.hostnames.setdefault(str(address), [])
            if name not in names and len(names) < MAX_HOSTNAMES:
                names.append(name)

    def learn_server_name(self, ip, tcp):
        """ Learns the name of the server from an unencrypted HTTP request, if its first packet has the name, or
            from the first message of a TLS connection, which is not encrypted either.
            That message is often larger than one packet. Its packets may be repeated or out of order, but the
            first one must come first, since only it shows that a TLS connection starts. """
        data = tcp.payload.original or bytes(tcp.payload)
        connection = ip.src, tcp.sport, ip.dst, tcp.dport
        sequence = tcp.seq
        if tcp.flags & 2:       # SYN, which starts a connection and takes one number, before any data
            sequence = (sequence + 1) % 2 ** 32
            if connection in self.hellos and self.hellos[connection][0] != sequence:
                del self.hellos[connection]     # from an earlier connection with the same ports
        if not data:
            return
        request = HTTP_REQUEST.match(data)
        if request:
            name = clean_hostname(request[1])
            if not is_ip(name):
                self.add_hostname(ip.dst, name)
            return
        first, pieces, packets = self.hellos.get(connection, (None, None, 0))
        position = 0 if first is None else (sequence - first) % 2 ** 32
        if first is None or position > MAX_HELLO_SIZE:
            # The packet may end anywhere, even after the first byte
            if data[:2] != b'\x16\x03'[:len(data)] or not public_address(ip.dst):
                return      # not the start of a TLS connection to a public IP
            first, pieces, packets, position = sequence, {}, 0, 0
        pieces[position] = max(data, pieces.get(position, b''), key=len)

        start = b''
        for position in sorted(pieces):
            if position > len(start):
                break       # a packet is missing
            start += pieces.pop(position)[len(start) - position:]
        pieces[0] = start
        self.hellos.pop(connection, None)
        if start[5:6] not in (b'', b'\x01'):
            return          # another kind of message
        message, unfinished = first_message(start)
        try:
            self.add_hostname(ip.dst, clean_hostname(server_name(message)))
        except IndexError:
            size = sum(map(len, pieces.values()))
            if unfinished and size <= MAX_HELLO_SIZE and packets < MAX_HELLO_PACKETS:
                if len(self.hellos) >= MAX_HELLOS:      # forget the oldest, whose rest probably never came
                    del self.hellos[next(iter(self.hellos))]
                self.hellos[connection] = first, pieces, packets + 1

    def rows(self, limit=None):
        """ Returns what is known about each public IP, with the busiest first """
        with self.lock:
            rows = [{'ip': ip, 'hostnames': list(self.hostnames.get(ip, ())), **counters,
                     'ports': busiest_ports(counters['ports'])} for ip, counters in self.ips.items()]

        def order(row):
            address = public_address(row['ip'])
            return -(row['packets_from'] + row['packets_to']), address.version, address
        return sorted(rows, key=order)[:limit]


def read_pcap(pcap):
    """ Returns the traffic in a pcap """
    traffic = Traffic()
    # Opened here because Scapy leaves a damaged file open, which locks it on Windows
    with open(pcap, 'rb') as file:
        compressed = file.peek(2)[:2] == b'\x1f\x8b'
        with gzip.GzipFile(fileobj=file) if compressed else file as stream:
            # Read one packet at a time, so large files don't have to fit in memory
            for packet in PcapReader(stream):
                traffic.add(packet)
    return traffic


def retry_delay(response, attempt):
    """ Returns how many seconds to wait before asking a busy service again, or None if that is too long """
    wanted = response.headers.get('Retry-After', '').strip()
    if wanted.isascii() and wanted.isdigit():
        digits = wanted.lstrip('0')
        delay = int(digits or 0) if len(digits) < 10 else MAX_RETRY_DELAY + 1     # more digits: far too long
    else:
        try:
            # The other form is a moment, such as "Wed, 23 Dec 2026 07:28:00 GMT"
            moment = email.utils.parsedate_to_datetime(wanted)
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=datetime.timezone.utc)
            delay = math.ceil((moment - datetime.datetime.now(datetime.timezone.utc)).total_seconds())
        except (TypeError, ValueError, OverflowError):
            return 2 ** attempt     # the service did not say, or not in a form that is understood
    return max(delay, 1) if delay <= MAX_RETRY_DELAY else None


def request_json(service, method, url, retries=RETRIES, **options):
    """ Returns the JSON object a service answered with, asking again if it is busy """
    for attempt in range(retries + 1):
        try:
            response = requests.request(method, url, timeout=TIMEOUT, **options)
        except requests.RequestException as error:
            # A connection that drops, also in the middle of an answer, may work the next time.
            # Waiting for a second timeout would take too long.
            dropped = (isinstance(error, (requests.ConnectionError, requests.exceptions.ChunkedEncodingError))
                       and not isinstance(error, requests.Timeout))
            if attempt == retries or not dropped:
                raise LookupFailed(f'{service} lookup failed ({type(error).__name__})') from error
            delay = 2 ** attempt
        else:
            delay = retry_delay(response, attempt) if response.status_code in BUSY_STATUSES else None
            if attempt == retries or delay is None:
                break
        pause(delay)
    try:
        response.raise_for_status()
        answer = response.json()
    except requests.HTTPError as error:
        raise LookupFailed(f'{service} answered with HTTP {error.response.status_code}') from error
    except requests.RequestException as error:
        raise LookupFailed(f'{service} lookup failed ({type(error).__name__})') from error
    if not isinstance(answer, dict):
        raise LookupFailed(f'{service} sent an unexpected answer')
    return answer


def ripe_lookup(ip, retries=RETRIES):
    """ Returns the network range, network name and country registered for an IP """
    answer = request_json('RIPE', 'GET', RIPE_URL, retries, params={'resource': ip})
    details = {}
    routes = {}
    try:
        # Registries differ in case, and the first record is the most specific
        for records, found in ((answer['data']['records'], details),
                               (answer['data'].get('irr_records') or [], routes)):
            for record in records:
                for item in record:
                    found.setdefault(item['key'].lower(), item['value'])
    except (KeyError, TypeError, AttributeError) as error:
        raise LookupFailed('RIPE sent an unexpected answer') from error
    return (
        details.get('cidr') or details.get('inetnum') or details.get('inet6num') or details.get('netrange')
        # RIPE has no registration for some networks, such as ARIN's IPv6 ones, but knows their route
        or routes.get('route') or routes.get('route6') or NO_RESULT,
        details.get('netname') or routes.get('descr') or NO_RESULT,
        (details.get('country') or NO_RESULT).upper(),
    )


def threatfox_lookup(ip, key, retries=RETRIES):
    """ Returns the confidence level, threat type and malware name ThreatFox has for an IP """
    answer = request_json('ThreatFox', 'POST', THREATFOX_URL, retries, headers={'Auth-Key': key},
                          json={'query': 'search_ioc', 'search_term': ip})
    status = answer.get('query_status')
    if status == 'no_result':
        return NO_RESULT, NO_RESULT, NO_RESULT
    if status != 'ok' or not isinstance(answer.get('data'), list):
        raise LookupFailed('ThreatFox did not accept the query')

    # The search also finds longer addresses, such as 11.2.3.45 for 1.2.3.4
    if ':' in ip:
        whole_ip = re.compile(rf'(?<![\da-f:]){re.escape(ip)}(?![\da-f:])', re.IGNORECASE)
    else:
        whole_ip = re.compile(rf'(?<![\d.]){re.escape(ip)}(?!\.?\d)')
    matches = [ioc for ioc in answer['data'] if whole_ip.search(str(ioc.get('ioc')))]
    if not matches:
        return NO_RESULT, NO_RESULT, NO_RESULT
    best = max(matches, key=lambda ioc: ioc.get('confidence_level') or 0)
    confidence = best.get('confidence_level')
    return (
        NO_RESULT if confidence is None else str(confidence),
        best.get('threat_type') or NO_RESULT,
        best.get('malware_alias') or best.get('malware_printable') or NO_RESULT,
    )


class SavedLookups:
    """Lookup results from earlier runs, which are kept in a file."""

    FORMAT = 'pcap_analyzer.py lookups 1'

    def __init__(self, path):
        """ Reads the file, if it exists. Raises an OSError or NotACache if it cannot be used. """
        self.path = os.path.realpath(path)
        self.results = {service: {} for service in MAX_SAVED_AGE}   # service: IP: when, and the result
        self.changed = False
        self.load()

    def load(self):
        """ Adds the results in the file, except for old ones """
        try:
            with open(self.path, encoding='utf-8') as file:
                saved = json.load(file)
        except FileNotFoundError:
            return
        except (ValueError, RecursionError) as error:
            raise NotACache('the file has other content') from error
        # Another file, perhaps with results, must not be replaced
        if not isinstance(saved, dict) or saved.get('format') != self.FORMAT:
            raise NotACache('the file has other content')
        now = time.time()
        for service, max_age in MAX_SAVED_AGE.items():
            entries = saved.get(service)
            for ip, entry in entries.items() if isinstance(entries, dict) else ():
                match entry:
                    case [int() | float() as when, [str() as first, str(), str()] as result]:
                        # The score from ThreatFox is used as a number
                        usable = service != 'threatfox' or first == NO_RESULT or re.fullmatch('[0-9]{1,3}', first)
                        known_since = self.results[service].get(ip, (0, None))[0]
                        if usable and now - max_age < when <= now and when > known_since:
                            self.results[service][ip] = when, tuple(result)

    def get(self, service, ip):
        """ Returns a saved result, or None """
        return self.results[service].get(ip, (None, None))[1]

    def add(self, service, ip, result):
        self.results[service][ip] = int(time.time()), result
        self.changed = True

    def save(self):
        """ Replaces the file in one step, so that it is never left half written """
        if not self.changed:
            return
        self.load()     # another run may have added results in the meantime
        with tempfile.NamedTemporaryFile('w', encoding='utf-8', dir=os.path.dirname(self.path), delete=False) as file:
            try:
                json.dump({'format': self.FORMAT, **self.results}, file)
                file.close()
                os.replace(file.name, self.path)
            except BaseException:
                file.close()
                os.unlink(file.name)
                raise
        self.changed = False


class Enricher:
    """Looks up IPs in the background, several at a time. Asks about each IP once and reports each problem once."""

    def __init__(self, threatfox_key, ripe=True, saved=None):
        self.threatfox_key = threatfox_key
        self.ripe = ripe
        self.saved = saved
        self.results = {}
        self.reported = set()
        self.failing = set()
        self.started = set()
        self.waiting = deque()
        self.workers = 0
        self.changed = threading.Condition()    # held while changing any of the above

    def report(self, problem):
        with self.changed:
            known = problem in self.reported
            self.reported.add(problem)
        if not known:
            console.print(f'[yellow]\\[!] {escape(problem)}. Affected IPs show "{NOT_CHECKED}".[/yellow]')

    def saved_result(self, service, ip):
        """ Returns a result from an earlier run, or None """
        with self.changed:
            return self.saved.get(service, ip) if self.saved else None

    def attempt(self, service, lookup, ip, *args):
        # A service that is failing gets one try per IP until it answers again. Otherwise every IP
        # would wait for the retries when there is no connection.
        try:
            result = lookup(ip, *args, retries=0 if lookup in self.failing else RETRIES)
            self.failing.discard(lookup)
            if self.saved:
                with self.changed:
                    self.saved.add(service, ip, result)
            return result
        except LookupFailed as error:
            self.failing.add(lookup)
            self.report(str(error))
            return (NOT_CHECKED,) * 3

    def lookup(self, ip):
        """ Returns what the services know about an IP """
        # Saved results from ThreatFox can be used without a key too
        threat, network = self.saved_result('threatfox', ip), self.saved_result('ripe', ip)
        if not threat and self.threatfox_key:
            threat = self.attempt('threatfox', threatfox_lookup, ip, self.threatfox_key)
        if not network and self.ripe:
            network = self.attempt('ripe', ripe_lookup, ip)
        unknown = (NOT_CHECKED,) * 3
        return *(network or unknown), *(threat or unknown)

    def start(self, ip):
        """ Starts looking up an IP in the background, unless that was done before """
        if not self.ripe and not self.threatfox_key:
            return
        with self.changed:
            if ip in self.started:
                return
            self.started.add(ip)
            self.waiting.append(ip)
            if self.workers < LOOKUPS_AT_ONCE:
                self.workers += 1
                # A daemon thread, so that Ctrl+C does not have to wait for an answer
                threading.Thread(target=self.work, daemon=True).start()

    def work(self):
        """ Looks up the waiting IPs, until there are none """
        while True:
            with self.changed:
                if not self.waiting:
                    self.workers -= 1
                    return
                ip = self.waiting.popleft()
            try:
                result = self.lookup(ip)
            except Exception as error:  # noqa: BLE001
                # Whatever goes wrong, the IP gets a result. Without one, the wait for it would never end.
                self.report(f'A lookup failed unexpectedly ({type(error).__name__})')
                result = (NOT_CHECKED,) * len(LOOKUP_FIELDS)
            with self.changed:
                self.results[ip] = result
                self.changed.notify_all()

    def finished(self, ips):
        """ Yields the IPs as their lookups finish """
        waiting = set(ips)
        while waiting:
            with self.changed:
                done = waiting & self.results.keys()
                if not done:
                    self.changed.wait(0.2)  # not for long, so that Ctrl+C is noticed on Windows too
                    continue
            waiting -= done
            yield from done

    def lookup_all(self, ips):
        """ Looks up the IPs and shows the progress. Returns when each one has a result. """
        for ip in ips:
            self.start(ip)
        waiting = self.started.intersection(ips) - self.results.keys()
        if waiting:
            with Progress(TextColumn('[progress.description]{task.description}'), PlainBarColumn(), TaskProgressColumn(),
                          TimeRemainingColumn(elapsed_when_finished=True), console=console) as progress:
                for _ in progress.track(self.finished(waiting), total=len(waiting)):
                    pass

    def unused_fields(self):
        """ Returns the fields that no lookup fills in, so the table can leave them out """
        threatfox = self.threatfox_key or (self.saved and self.saved.results['threatfox'])
        return (() if self.ripe else LOOKUP_FIELDS[:3]) + (() if threatfox else LOOKUP_FIELDS[3:])

    def describe(self, row):
        """ Returns the row with the lookup results that are known so far """
        result = self.results.get(row['ip'], (NOT_CHECKED,) * len(LOOKUP_FIELDS))
        return {**row, **dict(zip(LOOKUP_FIELDS, result))}

    def describe_all(self, rows):
        """ Returns the rows with their lookup results, waiting for those """
        self.lookup_all([row['ip'] for row in rows])
        if self.saved:
            try:
                with self.changed:
                    self.saved.save()
            except (OSError, NotACache) as error:
                console.print(f'[yellow]\\[!] Could not save the lookup results: {escape(str(error))}[/yellow]')
        return [self.describe(row) for row in rows]


def readable_size(size):
    """ Returns a number of bytes as text, such as 1.5 MB """
    for unit in ('B', 'kB', 'MB', 'GB'):
        if size < 1000:
            break
        size /= 1000
    else:
        unit = 'TB'
    return f'{size:.0f} {unit}' if unit == 'B' or size >= 100 else f'{size:.1f} {unit}'


def display(value, shown=1, width=None):
    """ Returns a value as text for the table, without characters that could change the terminal.
        Of a list, the first values are shown and how many more there are, shortened to the width if one is given. """
    if isinstance(value, list):
        more = f' +{len(value) - shown}' if len(value) > shown else ''
        value = ', '.join(value[:shown])
        if width is not None and len(value) + len(more) > width:
            value = value[:max(width - len(more) - 3, 1)] + '...'
        value = value + more or NO_RESULT
    return escape(''.join(character if character.isprintable() else ' ' for character in str(value)))


def build_table(source, rows, unused=()):
    """ Returns the table, without the unused fields and with as many columns as the terminal has room for """
    def cell(row, key, width=None):
        if key.startswith('bytes_'):
            return readable_size(row[key])
        return display(row[key], SHOWN_PORTS if key == 'ports' else 1, width)

    def fixed(column):
        return column[1] in NO_WRAP or column[3] == 'right'

    def width(column, squeezed=False, limit=None):
        """ Returns the width of a column's content: all of it, or squeezed, the least that shows it properly """
        name, key = column[:2]
        texts = [cell(row, key) for row in rows]
        content = max(map(cell_len, texts), default=0)
        if key == 'hostnames':     # a long host name is cut off
            content = min(content, MIN_HOSTNAME_WIDTH if squeezed else limit or content)
        elif squeezed and not fixed(column):    # it wraps between words, and inside a long word
            content = min(MIN_WRAP_WIDTH, max((cell_len(word) for text in texts for word in text.split()), default=0))
        return max(content, *(cell_len(line) for line in name.split('\n')))

    def room(widths):
        """ Returns the room that is left beside columns of these widths, which also have padding and borders """
        return console.width - 1 - sum(3 + width for width in widths)

    # When the terminal is too narrow, the least important columns are left out, until the rest fits
    used = [column for column in COLUMNS if column[1] not in unused]
    columns = list(used)
    for importance in sorted({column[4] for column in used} - {0}, reverse=True):
        squeezed = importance < EXTRA_COLUMNS   # the extras are only shown if nothing has to be squeezed for them
        if room(width(column, squeezed, GOOD_HOSTNAME_WIDTH) for column in columns) >= 0:
            break
        columns = [column for column in columns if column[4] != importance]
    hidden = [column[0].replace('\n', ' ') for column in used if column not in columns]
    caption = f'{NO_RESULT} no data   {NOT_CHECKED} not checked'
    if hidden:
        caption += f'\nA wider window or --output also shows: {", ".join(hidden)}'

    # The room that is left goes to the host name first, since it says the most, then to the columns
    # that would otherwise wrap, and what is still left to a host name that is longer than most.
    widths = {column: width(column, squeezed=True) for column in columns}
    hostname = [column for column in columns if column[1] == 'hostnames']
    for column, limit in [*((column, GOOD_HOSTNAME_WIDTH) for column in hostname),
                          *((column, None) for column in sorted(columns, key=lambda column: column[4])),
                          *((column, None) for column in hostname)]:
        widths[column] += max(0, min(room(widths.values()), width(column, limit=limit) - widths[column]))

    table = Table(title=f'Public IPs from {display(source)}', caption=caption, box=ASCII_DOUBLE_HEAD)
    for column in columns:
        name, _, style, justify, _ = column
        table.add_column(name, style=style, justify=justify, no_wrap=fixed(column), overflow='fold', width=widths[column])
    for row in rows:
        table.add_row(*(cell(row, key, widths[column] if key == 'hostnames' else None)
                        for column in columns for key in column[1:2]))
    return table


def export_row(source, row):
    """ Returns a table row as a dictionary for a file, with None where there is no data """
    result = {'source': source, **row}
    for field in ('first_seen', 'last_seen'):
        time = datetime.datetime.fromtimestamp(row[field], datetime.timezone.utc)
        result[field] = time.isoformat(timespec='milliseconds').replace('+00:00', 'Z')
    for service, fields in (('ripe', LOOKUP_FIELDS[:3]), ('threatfox', LOOKUP_FIELDS[3:])):
        result[f'{service}_checked'] = any(row[field] != NOT_CHECKED for field in fields)
        for field in fields:
            if row[field] in (NO_RESULT, NOT_CHECKED):
                result[field] = None
    if result['mal_score'] is not None:
        result['mal_score'] = int(result['mal_score'])
    return {field: result[field] for field in EXPORT_FIELDS}


def spreadsheet_safe(value):
    """ Returns text that a spreadsheet could run as a formula with a leading quote, which stops that """
    if isinstance(value, str) and (value[:1].isspace() or value.startswith(FORMULA_STARTS)):
        return f"'{value}"
    return value


def save_results(path, results):
    with open(path, 'w', encoding='utf-8', newline='') as file:
        if path.lower().endswith('.json'):
            json.dump(results, file, indent=2, ensure_ascii=False)
            file.write('\n')
            return
        writer = csv.DictWriter(file, EXPORT_FIELDS)
        writer.writeheader()
        for result in results:
            writer.writerow({name: spreadsheet_safe(' '.join(value) if isinstance(value, list) else value)
                             for name, value in result.items()})


def finish(output, results, code):
    """ Saves the results if asked to, and returns the exit code """
    if output is None:
        return code
    try:
        save_results(output, results)
    except OSError as error:
        console.print(f'[red]\\[!] Could not save {escape(output)}: {escape(str(error))}[/red]')
        return 1
    console.print(f'\\[*] Saved {len(results)} results to {escape(output)}')
    return code


def make_enricher(args):
    if args.no_lookup:
        console.print('\\[*] Lookups are off, so nothing is sent to RIPE or ThreatFox.')
        return Enricher(None, ripe=False)
    key = os.environ.get(THREATFOX_KEY_VARIABLE, '').strip()
    if not key:
        console.print(f'[yellow]\\[!] {THREATFOX_KEY_VARIABLE} is not set, so ThreatFox is not asked about the IPs.[/yellow]')
    return Enricher(key, saved=args.saved)


def get_interfaces():
    """ Returns the name and description of each interface that can be captured from """
    # Imported here, because finding the interfaces slows down the start on Windows
    from scapy.interfaces import get_working_ifaces
    return [(interface.name, interface.description) for interface in get_working_ifaces()]


class UnknownInterface(Exception):
    """There is no network interface with the given name."""


class BadFilter(Exception):
    """The capture filter cannot be used. The message says why."""


def check_filter(expression, interface):
    """ Raises BadFilter if the capture filter is not valid. Checked first, so the capture doesn't fail later. """
    from scapy.arch.common import compile_filter
    try:
        compile_filter(expression, iface=interface)
    except ImportError as error:
        raise BadFilter('Capture filters need libpcap, which was not found') from error
    except Scapy_Exception as error:
        # Scapy's message ends with the reason in brackets
        reason = re.search(r'\((.*)\)\s*$', str(error), re.DOTALL)
        raise BadFilter(reason.group(1) if reason else str(error)) from error
    except OSError:
        pass  # the interface could not be opened for the check; the capture itself reports that


def start_sniffer(interface, on_packet, count, capture_filter=None):
    """ Starts capturing in the background, until stopped or count matching packets were seen """
    from scapy.config import conf
    from scapy.sendrecv import AsyncSniffer
    try:
        conf.ifaces.dev_from_name(interface)
    except ValueError as error:
        raise UnknownInterface(interface) from error
    if capture_filter:
        check_filter(capture_filter, interface)
    listening = threading.Event()
    sniffer = AsyncSniffer(iface=interface, prn=on_packet, store=False, count=count or 0,
                           filter=capture_filter or None, started_callback=listening.set)
    sniffer.start()
    # Scapy opens the interface in the background. Packets sent before that would be missed,
    # so this returns only once it is listening, or has failed.
    while sniffer.thread.is_alive() and not listening.wait(0.05):
        pass
    return sniffer


def show_interfaces():
    for name, description in get_interfaces():
        console.print(escape(name if description in ('', name) else f'{name}  ({description})'))
    return 0


def show_table(title, source, traffic, args, enricher):
    """ Looks up the IPs and shows the table. Returns the results for a file, which name the source. """
    rows = traffic.rows()
    left_out = len(rows) - len(rows[:args.top])
    rows = enricher.describe_all(rows[:args.top])
    console.print()
    console.print(build_table(title, rows, enricher.unused_fields()))
    if left_out:
        console.print(f'\\[*] Left out because of --top: {left_out} public IPs with fewer packets')
    return [export_row(source, row) for row in rows]


def capture_live(args):
    """ Shows the public IPs in live traffic. Returns 0, 1 if the capture failed and 2 for a bad interface or filter """
    traffic = Traffic()
    try:
        sniffer = start_sniffer(args.interface, traffic.add, args.count, args.filter)
    except UnknownInterface:
        console.print(f'[red]\\[!] Unknown network interface: {escape(args.interface)}. '
                      'Use --list-interfaces to see the names.[/red]')
        return 2
    except BadFilter as error:
        console.print(f'[red]\\[!] The capture filter cannot be used: {display(error)}[/red]')
        console.print('    Filters use the tcpdump syntax, for example "tcp port 443" or "not port 22".')
        return 2
    enricher = make_enricher(args)
    source = f'live capture on {args.interface}' + (f', filter: {args.filter}' if args.filter else '')
    console.print(f'\\[*] Capturing on {escape(args.interface)}. Press Ctrl+C to stop.\n')
    end = None if args.duration is None else time.monotonic() + args.duration
    try:
        with Live(console=console, auto_refresh=False, transient=True) as live:
            while sniffer.thread.is_alive() and (end is None or time.monotonic() < end):
                shown = traffic.rows(min(LIVE_ROWS, args.top or LIVE_ROWS))
                # The lookups run in the background, so they hold up neither the table nor the end of the capture
                # and with --top they wait for the end, because other IPs can still become the busiest ones
                for row in shown if args.top is None else ():
                    enricher.start(row['ip'])
                live.update(build_table(source, [enricher.describe(row) for row in shown],
                                        enricher.unused_fields()), refresh=True)
                sniffer.thread.join(0.5 if end is None else max(0, min(0.5, end - time.monotonic())))
    except KeyboardInterrupt:
        pass
    finally:
        if sniffer.thread.is_alive():
            try:
                sniffer.stop()
            except Scapy_Exception:
                pass  # it stopped by itself in the meantime

    code = 0
    if sniffer.exception is not None:
        error = sniffer.exception
        console.print(f'[red]\\[!] Could not capture on {escape(args.interface)}: {escape(str(error) or type(error).__name__)}[/red]')
        if isinstance(error, PermissionError):
            console.print('    Capturing needs administrator or root rights, for example with sudo.')
        code = 1
    if code and not traffic.rows():
        return code
    return finish(args.output, show_table(source, source, traffic, args, enricher), code)


def main(argv=None):
    """ Returns 0, 1 if a pcap could not be read or the results could not be saved, and 2 for a bad --cache file """
    args = parse_arguments(argv)
    if args.list_interfaces:
        return show_interfaces()
    args.saved = None
    if args.cache is not None:
        try:
            args.saved = SavedLookups(args.cache)
        except NotACache:
            console.print(f'[red]\\[!] {escape(args.cache)} exists, but has no saved lookup results. '
                          'Choose another file for --cache.[/red]')
            return 2
        except OSError as error:
            console.print(f'[red]\\[!] Could not read {escape(args.cache)}: {escape(str(error))}[/red]')
            return 2
    if args.interface is not None:
        return capture_live(args)
    pcaps = get_pcaps(args.directory)
    if not pcaps:
        console.print(f'\\[*] No PCAPs found in {escape(args.directory)}')
        return finish(args.output, [], 0)
    console.print('\\[*] PCAPs found:')
    for pcap in pcaps:
        console.print(f'    {escape(pcap)}')

    enricher = make_enricher(args)
    results = []
    unreadable = 0
    for pcap in pcaps:
        console.print(f'\n\\[*] Processing PCAP: {escape(pcap)}\n')
        try:
            traffic = read_pcap(pcap)
        except (OSError, EOFError, zlib.error, Scapy_Exception) as error:
            console.print(f'[red]\\[!] Could not read {escape(pcap)}: {escape(str(error))}[/red]')
            unreadable += 1
            continue
        results.extend(show_table(f'pcap: {pcap}', pcap, traffic, args, enricher))
    return finish(args.output, results, 1 if unreadable else 0)


if __name__ == '__main__':
    sys.exit(main())
