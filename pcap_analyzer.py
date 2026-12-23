"""Extract the public IP addresses from pcap files or live traffic and show what is known about them."""

import argparse
import csv
import gzip
import ipaddress
import json
import os
import re
import sys
import threading
import time
import zlib
from collections import Counter

import requests
from rich.console import Console
from rich.live import Live
from rich.markup import escape
from rich.progress import track
from rich.table import Table
from scapy.error import Scapy_Exception
from scapy.layers.inet import IP
from scapy.layers.inet6 import IPv6
from scapy.utils import PcapReader

RIPE_URL = 'https://stat.ripe.net/data/whois/data.json'
THREATFOX_URL = 'https://threatfox-api.abuse.ch/api/v1/'
PCAP_SUFFIXES = ('pcap', 'pcapng', '.cap')
THREATFOX_KEY_VARIABLE = 'THREATFOX_API_KEY'
TIMEOUT = 30        # seconds
NO_RESULT = '-'     # the service has no data
NOT_CHECKED = '?'   # the lookup failed or was skipped, so nothing is known
FORMULA_STARTS = tuple('=+-@＝＋－＠')     # including the full-width forms
LIVE_ROWS = 20      # IPs shown while capturing; the final table has all of them
EXPORT_FIELDS = ('source', 'ip', 'packets_from', 'packets_to', 'ripe_checked', 'net_range', 'net_name', 'country',
                 'threatfox_checked', 'mal_score', 'mal_type', 'mal_alias')

console = Console()


class LookupFailed(Exception):
    """A lookup service could not be used."""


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
        '-o', '--output', metavar='FILE',
        help='Also save the results to a .csv or .json file.\nAn existing file is replaced.',
    )
    args = parser.parse_args(argv)
    if args.interface is None:
        if args.duration is not None or args.count is not None:
            parser.error('--duration and --count need --interface')
        if args.directory is None:
            args.directory = os.getcwd()
        if not os.path.isdir(args.directory):
            parser.error(f'not a directory: {args.directory}')
    if args.output is not None:
        # Checked now, so a long run doesn't end without its results
        if not args.output.lower().endswith(('.csv', '.json')):
            parser.error('the output file must end in .csv or .json')
        if os.path.isdir(args.output) or not os.path.isdir(os.path.dirname(args.output) or '.'):
            parser.error(f'cannot create the output file: {args.output}')
    return args


def get_pcaps(srcdir):
    """ Returns a sorted list of pcap files recursively identified from supplied directory """
    return sorted(
        os.path.join(root, name)
        for root, _, names in os.walk(srcdir)
        for name in names if name.lower().endswith(PCAP_SUFFIXES)
    )


def count_packets(pcap):
    """ Returns how many packets each IP in a pcap sent, and how many it received """
    sent, received = Counter(), Counter()
    # Opened here because Scapy leaves a damaged file open, which locks it on Windows
    with open(pcap, 'rb') as file:
        compressed = file.peek(2)[:2] == b'\x1f\x8b'
        with gzip.GzipFile(fileobj=file) if compressed else file as stream:
            # Read one packet at a time, so large files don't have to fit in memory
            for packet in PcapReader(stream):
                for layer in (IP, IPv6):
                    if layer in packet:
                        sent[packet[layer].src] += 1
                        received[packet[layer].dst] += 1
    return sent, received


def get_public_ips(ips):
    """ Returns a sorted list of public ips (e.g., non-RFC1918, loopback, linklocal, ...) """
    addresses = [ipaddress.ip_address(ip) for ip in ips]
    return [str(ip) for ip in sorted(addresses, key=lambda ip: (ip.version, ip)) if ip.is_global and not ip.is_multicast]


def request_json(service, method, url, **options):
    """ Returns the JSON object a service answered with """
    try:
        response = requests.request(method, url, timeout=TIMEOUT, **options)
        response.raise_for_status()
        answer = response.json()
    except requests.HTTPError as error:
        raise LookupFailed(f'{service} answered with HTTP {error.response.status_code}') from error
    except requests.RequestException as error:
        raise LookupFailed(f'{service} lookup failed ({type(error).__name__})') from error
    if not isinstance(answer, dict):
        raise LookupFailed(f'{service} sent an unexpected answer')
    return answer


def ripe_lookup(ip):
    """ Returns the network range, network name and country registered for an IP """
    answer = request_json('RIPE', 'GET', RIPE_URL, params={'resource': ip})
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


def threatfox_lookup(ip, key):
    """ Returns the confidence level, threat type and malware name ThreatFox has for an IP """
    answer = request_json('ThreatFox', 'POST', THREATFOX_URL, headers={'Auth-Key': key},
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


class Enricher:
    """Looks up IPs, asking about each one only once and reporting each problem only once."""

    def __init__(self, threatfox_key):
        self.threatfox_key = threatfox_key
        self.results = {}
        self.reported = set()

    def attempt(self, lookup, *args):
        try:
            return lookup(*args)
        except LookupFailed as error:
            if str(error) not in self.reported:
                self.reported.add(str(error))
                console.print(f'[yellow]\\[!] {escape(str(error))}. Affected IPs show "{NOT_CHECKED}".[/yellow]')
            return (NOT_CHECKED,) * 3

    def lookup(self, ip):
        if ip not in self.results:
            threat = (NOT_CHECKED,) * 3
            if self.threatfox_key:
                threat = self.attempt(threatfox_lookup, ip, self.threatfox_key)
            self.results[ip] = (*self.attempt(ripe_lookup, ip), *threat)
        return self.results[ip]


def build_table(source, rows):
    table = Table(title=f'Public IPs from {escape(source)}',
                  caption=f'{NO_RESULT} no data   {NOT_CHECKED} not checked')
    table.add_column('IP', style='cyan', no_wrap=True)
    for name in ('Pkts From', 'Pkts To'):
        table.add_column(name, justify='right')
    for name in ('Net Range', 'Net Name', 'Country'):
        table.add_column(name, style='dim cyan')
    for name in ('Mal Score', 'Mal Type', 'Mal Alias'):
        table.add_column(name, style='red')
    for row in rows:
        table.add_row(*(escape(str(value)) for value in row))
    return table


def export_row(pcap, row):
    """ Returns a table row as a dictionary, with None where there is no data """
    ip, sent, received, *details = row
    network, threat = details[:3], details[3:]
    checked = [part != [NOT_CHECKED] * 3 for part in (network, threat)]
    network, threat = ([None if value in (NO_RESULT, NOT_CHECKED) else value for value in part]
                       for part in (network, threat))
    if threat[0] is not None:
        threat[0] = int(threat[0])
    return dict(zip(EXPORT_FIELDS, (pcap, ip, sent, received, checked[0], *network, checked[1], *threat)))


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
            writer.writerow({name: spreadsheet_safe(value) for name, value in result.items()})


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


def busiest_public_ips(sent, received):
    ips = get_public_ips(sent.keys() | received.keys())
    ips.sort(key=lambda ip: sent[ip] + received[ip], reverse=True)
    return ips


def make_enricher():
    key = os.environ.get(THREATFOX_KEY_VARIABLE, '').strip()
    if not key:
        console.print(f'[yellow]\\[!] {THREATFOX_KEY_VARIABLE} is not set, so the IPs are not checked for malware.[/yellow]')
    return Enricher(key)


def get_interfaces():
    """ Returns the name and description of each interface that can be captured from """
    # Imported here, because finding the interfaces slows down the start on Windows
    from scapy.interfaces import get_working_ifaces
    return [(interface.name, interface.description) for interface in get_working_ifaces()]


class UnknownInterface(Exception):
    """There is no network interface with the given name."""


def start_sniffer(interface, on_packet, count):
    """ Starts capturing in the background, until stopped or count packets were seen """
    from scapy.config import conf
    from scapy.sendrecv import AsyncSniffer
    try:
        conf.ifaces.dev_from_name(interface)
    except ValueError as error:
        raise UnknownInterface(interface) from error
    sniffer = AsyncSniffer(iface=interface, prn=on_packet, store=False, count=count or 0)
    sniffer.start()
    return sniffer


def show_interfaces():
    for name, description in get_interfaces():
        console.print(escape(name if description in ('', name) else f'{name}  ({description})'))
    return 0


def capture_live(args):
    """ Shows the public IPs in live traffic. Returns 0, 1 if the capture failed and 2 for an unknown interface """
    sent, received = Counter(), Counter()
    lock = threading.Lock()

    def on_packet(packet):
        with lock:
            for layer in (IP, IPv6):
                if layer in packet:
                    sent[packet[layer].src] += 1
                    received[packet[layer].dst] += 1

    def rows(limit=None):
        with lock:
            now_sent, now_received = Counter(sent), Counter(received)
        return [(ip, now_sent[ip], now_received[ip], *enricher.results.get(ip, (NOT_CHECKED,) * 6))
                for ip in busiest_public_ips(now_sent, now_received)[:limit]]

    try:
        sniffer = start_sniffer(args.interface, on_packet, args.count)
    except UnknownInterface:
        console.print(f'[red]\\[!] Unknown network interface: {escape(args.interface)}. '
                      'Use --list-interfaces to see the names.[/red]')
        return 2
    enricher = make_enricher()
    source = f'live capture on {args.interface}'
    console.print(f'\\[*] Capturing on {escape(args.interface)}. Press Ctrl+C to stop.\n')
    stopping = threading.Lock()

    def stop():
        with stopping:
            if sniffer.thread.is_alive():
                try:
                    sniffer.stop()
                except Scapy_Exception:
                    pass  # it stopped by itself in the meantime

    # A timer ends the capture on time, even while a lookup is waiting for an answer
    end = None if args.duration is None else time.monotonic() + args.duration
    timer = threading.Timer(args.duration or 0, stop)
    timer.daemon = True
    if end is not None:
        timer.start()
    try:
        with Live(console=console, auto_refresh=False, transient=True) as live:
            while sniffer.thread.is_alive() and (end is None or time.monotonic() < end):
                shown = rows(LIVE_ROWS)
                live.update(build_table(source, shown), refresh=True)
                waiting = [row[0] for row in shown if row[0] not in enricher.results]
                if waiting:
                    enricher.lookup(waiting[0])
                else:
                    sniffer.thread.join(0.5 if end is None else max(0, min(0.5, end - time.monotonic())))
    except KeyboardInterrupt:
        pass
    finally:
        timer.cancel()
        stop()

    code = 0
    if sniffer.exception is not None:
        error = sniffer.exception
        console.print(f'[red]\\[!] Could not capture on {escape(args.interface)}: {escape(str(error) or type(error).__name__)}[/red]')
        if isinstance(error, PermissionError):
            console.print('    Capturing needs administrator or root rights, for example with sudo.')
        code = 1
    if code and not rows():
        return code
    for row in track(rows(), console=console):
        enricher.lookup(row[0])
    final = rows()
    console.print()
    console.print(build_table(source, final))
    return finish(args.output, [export_row(source, row) for row in final], code)


def main(argv=None):
    """ Returns 0, or 1 if a pcap could not be read or the results could not be saved """
    args = parse_arguments(argv)
    if args.list_interfaces:
        return show_interfaces()
    if args.interface is not None:
        return capture_live(args)
    pcaps = get_pcaps(args.directory)
    if not pcaps:
        console.print(f'\\[*] No PCAPs found in {escape(args.directory)}')
        return finish(args.output, [], 0)
    console.print('\\[*] PCAPs found:')
    for pcap in pcaps:
        console.print(f'    {escape(pcap)}')

    enricher = make_enricher()
    results = []
    unreadable = 0
    for pcap in pcaps:
        console.print(f'\n\\[*] Processing PCAP: {escape(pcap)}\n')
        try:
            sent, received = count_packets(pcap)
        except (OSError, EOFError, zlib.error, Scapy_Exception) as error:
            console.print(f'[red]\\[!] Could not read {escape(pcap)}: {escape(str(error))}[/red]')
            unreadable += 1
            continue
        ips = busiest_public_ips(sent, received)
        rows = [(ip, sent[ip], received[ip], *enricher.lookup(ip)) for ip in track(ips, console=console)]
        console.print()
        console.print(build_table(f'pcap: {pcap}', rows))
        results.extend(export_row(pcap, row) for row in rows)
    return finish(args.output, results, 1 if unreadable else 0)


if __name__ == '__main__':
    sys.exit(main())
