"""Run with: python -m unittest discover tests"""

import contextlib
import csv
import datetime
import email.utils
import gzip
import io
import json
import os
import random
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import requests
from scapy.error import Scapy_Exception
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap, wrpcapng

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pcap_analyzer

KEY = 'test-key'
RIPE = {'data': {'records': [
    [{'key': 'NetRange', 'value': '8.8.8.0 - 8.8.8.255'}, {'key': 'CIDR', 'value': '8.8.8.0/24'},
     {'key': 'NetName', 'value': 'GOGL'}], [], [{'key': 'Country', 'value': 'US'}]]}}


def response(body, status=200):
    result = requests.Response()
    result.status_code = status
    result._content = body if isinstance(body, bytes) else requests.compat.json.dumps(body).encode()
    return result


# How the lines of a table start
EDGE = '+-'            # above the headings and below the last row
HEADING_END = '+='     # below the headings
UPRIGHT = '|'          # headings and rows

LOADED = datetime.datetime.now(datetime.timezone.utc)
LINK = Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02')  # without it, Scapy asks the network for addresses


def dns_answer(name, *addresses, alias=None):
    """A DNS response saying that the name, or its alias, has these addresses."""
    records = [DNSRR(rrname=name, type='CNAME', rdata=alias)] if alias else []
    records += [DNSRR(rrname=alias or name, type='AAAA' if ':' in address else 'A', rdata=address)
                for address in addresses]
    return (LINK / IP(src='192.168.1.1', dst='192.168.1.5') / UDP(sport=53, dport=40000)
            / DNS(qr=1, qd=DNSQR(qname=name), an=records))


class SnifferThread(threading.Thread):
    """When the program waits for the capture, presses Ctrl+C once the packets have arrived."""

    def join(self, timeout=None):
        sniffer = self.sniffer
        if timeout is None or not sniffer.interrupt:
            return super().join(timeout)
        if sniffer.delivered.wait(timeout):
            sniffer.interrupt = False
            raise KeyboardInterrupt


class FakeSniffer:
    """Delivers packets like Scapy's AsyncSniffer, then waits to be stopped or fails."""

    def __init__(self, packets=(), error=None, stops_itself=False):
        self.packets, self.exception, self.stops_itself = packets, None, stops_itself
        self.error, self.stopped, self.delivered, self.interrupt = error, threading.Event(), threading.Event(), False

    def start(self, interface, on_packet, count, capture_filter=None):
        if interface == 'missing0':
            raise pcap_analyzer.UnknownInterface(interface)
        self.arguments = (interface, count)
        self.capture_filter = capture_filter
        self.thread = SnifferThread(target=self.run, args=(on_packet,), daemon=True)
        self.thread.sniffer = self
        self.thread.start()
        return self

    def run(self, on_packet):
        for packet in self.packets:
            on_packet(packet)
        self.delivered.set()
        if self.error:
            self.exception = self.error
        elif not self.stops_itself:
            self.stopped.wait(30)

    def stop(self):
        if not self.thread.is_alive():
            raise Scapy_Exception('Not running')
        self.stop_time = time.monotonic()
        self.stopped.set()
        self.thread.join()


def client_hello(name):
    """The first message of a real TLS connection to a server, as Python sends it."""
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    connection = ssl.create_default_context().wrap_bio(incoming, outgoing, server_hostname=name)
    with contextlib.suppress(ssl.SSLWantReadError):
        connection.do_handshake()
    return outgoing.read()


def tls_packets(data, ip='8.8.8.8', sizes=(), seq=2 ** 32 - 10, port=50000):
    """The packets that send the data to a server. The sizes say where it is split."""
    layer, source = (IPv6, '2001:db8::5') if ':' in ip else (IP, '192.168.1.5')
    packets = []
    for size in (*sizes, len(data)):
        piece, data = data[:size], data[size:]
        packets.append(LINK / layer(src=source, dst=ip) / TCP(sport=port, dport=443, seq=seq, flags='PA') / Raw(piece))
        seq = (seq + len(piece)) % 2 ** 32
    return packets


def ioc(value, confidence=50, **details):
    return {'ioc': value, 'confidence_level': confidence, 'threat_type': 'botnet_cc',
            'malware_alias': 'BokBot,IceID', **details}


class AnalyzerTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = directory.name
        self.ripe = response(RIPE)
        self.threatfox = response({'query_status': 'no_result', 'data': 'Your search did not yield any results'})
        self.delay = 0  # seconds each lookup takes
        self.active = self.most_active = 0  # lookups running at the same time
        self.counting = threading.Lock()
        self.output = io.StringIO()
        console = pcap_analyzer.make_console(file=self.output, width=300)
        environment = {name: value for name, value in os.environ.items() if name != 'THREATFOX_API_KEY'}
        for patch in (mock.patch.object(pcap_analyzer, 'console', console),
                      mock.patch.dict(os.environ, environment, clear=True)):
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch.object(pcap_analyzer, 'pause')  # so retries don't slow the tests down
        self.pause = patch.start()
        self.addCleanup(patch.stop)
        patch = mock.patch('requests.request', side_effect=self.answer)
        self.request = patch.start()
        self.addCleanup(patch.stop)

    def answer(self, method, url, **options):
        self.assertGreater(options['timeout'], 0)
        with self.counting:
            self.active += 1
            self.most_active = max(self.most_active, self.active)
        time.sleep(self.delay)
        with self.counting:
            self.active -= 1
        result = self.ripe if url == pcap_analyzer.RIPE_URL else self.threatfox
        if isinstance(result, list):    # one answer after the other, then the last one again
            result = result.pop(0) if len(result) > 1 else result[0]
        if isinstance(result, Exception):
            raise result
        return result

    def write_pcap(self, name, *ips, more=()):
        """Write a pcap with a packet to each IP, followed by more packets."""
        path = os.path.join(self.directory, name)
        write = wrpcapng if name.endswith('ng') else wrpcap
        write(path, [LINK / ARP()] + [
            LINK / (IPv6(src='fe80::1', dst=ip) if ':' in ip else IP(src='192.168.1.5', dst=ip)) / TCP()
            for ip in ips] + list(more))
        return path

    def run_main(self, *args, key=KEY, directory=True):
        if key:
            os.environ['THREATFOX_API_KEY'] = key
        code = pcap_analyzer.main([*(['-d', self.directory] if directory else []), *args])
        return code, self.output.getvalue()

    def row(self, output, ip):
        """The table cells for an IP, by column heading."""
        rows = self.rows(output)
        return dict(zip(rows[0], next(row for row in rows if row[0] == ip)))

    def rows(self, output):
        """The cells of every table row, starting with the headings."""
        rows, headings, in_headings = [], None, False
        for line in output.splitlines():
            cells = [cell.strip() for cell in line.strip(UPRIGHT).split(UPRIGHT)]
            if line.startswith(EDGE):
                in_headings, headings = True, None
            elif line.startswith(HEADING_END):
                in_headings = False
                rows.append(headings)
            elif line.startswith(UPRIGHT) and in_headings:
                # Headings can take two lines
                headings = [' '.join(filter(None, parts)) for parts in zip(headings or [''] * len(cells), cells)]
            elif line.startswith(UPRIGHT):
                rows.append(cells)
        return rows

    def counts(self, output, ip):
        row = self.row(output, ip)
        return [row['Pkts From'], row['Pkts To']]

    def details(self, output, ip):
        """What the lookups found for an IP, with None for columns that are not shown."""
        row = self.row(output, ip)
        return [row.get(name) for name in ('Net Range', 'Net Name', 'Country', 'Mal Score', 'Mal Type', 'Mal Alias')]

    def test_shows_enriched_ips(self):
        self.write_pcap('a.pcap', '8.8.8.8')
        self.threatfox = response({'query_status': 'ok', 'data': [ioc('8.8.8.8:443', 75)]})
        code, output = self.run_main()
        self.assertEqual(code, 0)
        self.assertEqual(self.row(output, '8.8.8.8'), {
            'IP': '8.8.8.8', 'Hostname': '-', 'Ports': '20/tcp', 'Pkts From': '0', 'Pkts To': '1', 'Bytes From': '0 B',
            'Bytes To': '54 B', 'Net Range': '8.8.8.0/24',
            'Net Name': 'GOGL', 'Country': 'US', 'Mal Score': '75', 'Mal Type': 'botnet_cc',
            'Mal Alias': 'BokBot,IceID'})
        self.assertEqual(self.request.call_args_list[0].kwargs['headers'], {'Auth-Key': KEY})
        self.assertNotIn(KEY, output)

    def test_only_public_ips_are_looked_up(self):
        ips = ['10.0.0.1', '172.16.0.1', '192.168.1.1', '127.0.0.1', '169.254.1.1', '0.0.0.0', '100.64.0.1',
               '224.0.0.251', '239.255.255.250', '255.255.255.255', '203.0.113.9', '9.9.9.9', '100.0.0.1',
               '::1', '::', 'fe80::1', 'fd00::1', 'ff02::fb', '2001:db8::1', '2620:fe::fe', 'not an address']
        self.assertEqual([ip for ip in ips if pcap_analyzer.public_address(ip)], ['9.9.9.9', '100.0.0.1', '2620:fe::fe'])
        self.write_pcap('a.pcap', *ips[:-1])
        output = self.run_main()[1]
        self.assertEqual([row[0] for row in self.rows(output)], ['IP', '9.9.9.9', '100.0.0.1', '2620:fe::fe'])
        self.assertEqual(self.request.call_count, 6)

    def test_counts_packets_in_each_direction(self):
        packets = [('192.168.1.5', '9.9.9.9')] * 2 + [('8.8.8.8', '192.168.1.5')] * 3 + [
            ('192.168.1.5', '8.8.8.8'), ('8.8.8.8', '1.1.1.1')]
        wrpcap(os.path.join(self.directory, 'a.pcap'),
               [LINK / ARP()] + [LINK / IP(src=src, dst=dst) / TCP() for src, dst in packets])
        self.write_pcap('b.pcap', '2620:fe::fe')
        output = self.run_main()[1]
        self.assertEqual(self.counts(output, '8.8.8.8'), ['4', '1'])
        self.assertEqual(self.counts(output, '9.9.9.9'), ['0', '2'])
        self.assertEqual(self.counts(output, '1.1.1.1'), ['0', '1'])
        self.assertEqual(self.counts(output, '2620:fe::fe'), ['0', '1'])
        positions = [output.index(f' {ip} ') for ip in ('8.8.8.8', '9.9.9.9', '1.1.1.1')]
        self.assertEqual(positions, sorted(positions), 'the busiest IP comes first')

    def export(self, name, key=KEY):
        path = os.path.join(self.directory, name)
        code, output = self.run_main('-o', path, key=key)
        self.assertEqual(code, 0, output)
        with open(path, encoding='utf-8', newline='') as file:
            return json.load(file) if name.lower().endswith('.json') else list(csv.DictReader(file))

    def test_json_export(self):
        pcap = self.write_pcap('a.pcap', '8.8.8.8', '9.9.9.9')
        self.threatfox = response({'query_status': 'ok', 'data': [ioc('8.8.8.8:443', 75)]})
        results = self.export('out.JSON')
        for result in results:
            self.assertRegex(result.pop('first_seen'), r'^20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$')
            self.assertEqual(result.pop('last_seen')[-1], 'Z')
            self.assertEqual((result.pop('bytes_from'), result.pop('bytes_to')), (0, 54))
        self.assertEqual(results, [
            {'source': pcap, 'ip': '8.8.8.8', 'hostnames': [], 'ports': ['20/tcp'], 'packets_from': 0, 'packets_to': 1,
             'ripe_checked': True, 'net_range': '8.8.8.0/24', 'net_name': 'GOGL', 'country': 'US',
             'threatfox_checked': True, 'mal_score': 75, 'mal_type': 'botnet_cc', 'mal_alias': 'BokBot,IceID'},
            {'source': pcap, 'ip': '9.9.9.9', 'hostnames': [], 'ports': ['20/tcp'], 'packets_from': 0, 'packets_to': 1,
             'ripe_checked': True,
             'net_range': '8.8.8.0/24', 'net_name': 'GOGL', 'country': 'US', 'threatfox_checked': True,
             'mal_score': None, 'mal_type': None, 'mal_alias': None}])

    def test_export_marks_ips_that_were_not_checked(self):
        self.write_pcap('a.pcap', '8.8.8.8')
        self.ripe = requests.ConnectionError()
        result, = self.export('out.json', key=None)
        self.assertEqual((result['ripe_checked'], result['threatfox_checked']), (False, False))
        self.assertEqual((result['net_name'], result['mal_score']), (None, None))
        result, = self.export('out.csv', key=None)
        self.assertEqual((result['threatfox_checked'], result['mal_score']), ('False', ''))

    def test_csv_export_is_safe_to_open_in_a_spreadsheet(self):
        self.write_pcap('a.pcap', '8.8.8.8')
        self.write_pcap('b.pcap', '9.9.9.9')
        self.ripe = response({'data': {'records': [[
            {'key': 'netname', 'value': '=HYPERLINK("x","Gr\u00f6\u00dfe, 1")'}, {'key': 'country', 'value': '@SUM(1)'}]]}})
        results = self.export('out.csv')
        self.assertEqual([result['ip'] for result in results], ['8.8.8.8', '9.9.9.9'])
        self.assertEqual(results[0]['net_name'], '\'=HYPERLINK("x","Gr\u00f6\u00dfe, 1")')
        self.assertEqual(results[0]['country'], "'@SUM(1)")
        self.assertEqual(results[0]['net_range'], '')
        self.assertEqual(self.export('out.json')[0]['net_name'], '=HYPERLINK("x","Gr\u00f6\u00dfe, 1")')

    def test_formulas_are_recognized(self):
        for start in ('', ' ', '\t', '\r', '\n', '\r\n', '\xa0'):
            for sign in '=+-@\uff1d\uff0b\uff0d\uff20':  # also the full-width forms
                text = f'{start}{sign}1+1'
                self.assertEqual(pcap_analyzer.spreadsheet_safe(text), f"'{text}")
        for value in ('GOGL', '8.8.8.0/24', 'A-B=C', '', None, True, 75):
            self.assertEqual(pcap_analyzer.spreadsheet_safe(value), value)

    def test_export_replaces_old_results(self):
        with open(os.path.join(self.directory, 'out.json'), 'w') as file:
            file.write('old results')
        self.assertEqual(self.export('out.json'), [])

    def test_export_problems(self):
        self.write_pcap('a.pcap', '8.8.8.8')
        os.mkdir(os.path.join(self.directory, 'folder.csv'))
        for name in ('out.txt', '', 'folder.csv', os.path.join('missing', 'out.csv')):
            with self.subTest(name=name), self.assertRaises(SystemExit) as stop, \
                    mock.patch('sys.stderr', io.StringIO()):
                self.run_main('-o', name and os.path.join(self.directory, name))
            self.assertEqual(stop.exception.code, 2)
        self.assertEqual(self.request.call_count, 0, 'found before any lookup')
        with mock.patch.object(pcap_analyzer, 'save_results', side_effect=OSError('disk full')):
            code, output = self.run_main('-o', os.path.join(self.directory, 'out.csv'))
        self.assertEqual(code, 1)
        self.assertIn('disk full', output)

    def capture(self, sniffer, *args, interrupt=True):
        """Run a live capture, pressing Ctrl+C once the packets have arrived."""
        sniffer.interrupt = interrupt
        with mock.patch.object(pcap_analyzer, 'start_sniffer', sniffer.start):
            return self.run_main('-i', 'eth0', *args, directory=False)

    def packets(self, *pairs):
        return [LINK / ARP()] + [
            LINK / (IPv6(src=src, dst=dst) if ':' in dst else IP(src=src, dst=dst)) / TCP() for src, dst in pairs]

    def test_ipv6_addresses_are_not_shown_as_emoji(self):
        # Rich knows :1234:, :abc:, :100: and :bee: as emoji names
        ips = ['2620:fe:abc:1234::100', '2620:fe:bee:100:abcd:a:b:cd']
        self.write_pcap('a.pcap', *ips, more=[dns_answer('odd:100:name.example', ips[0])])
        code, output = self.run_main()
        self.assertEqual(code, 0)
        self.assertEqual(self.row(output, ips[0])['Hostname'], 'odd:100:name.example')
        self.assertEqual(self.row(output, ips[1])['IP'], ips[1])
        self.assertTrue(output.isascii() or not any(ord(character) > 0xffff for character in output))
        self.output.seek(0)
        self.output.truncate()
        code, output = self.capture(FakeSniffer(self.packets(('fd00::5', ips[0]))), '--no-lookup')
        self.assertEqual(self.row(output, ips[0])['IP'], ips[0])

    def test_long_hostname_leaves_room_for_the_other_columns(self):
        long_name = '.'.join(['a' * 60] * 4)
        ip = '2606:4700:4700:1235:5678:9abd:def0:1111'
        pcap = self.write_pcap('a.pcap', ip, '8.8.8.8', more=[
            dns_answer(long_name, ip), dns_answer('second.example', ip), dns_answer('short.example', '8.8.8.8')])
        rows = [{**row, **dict.fromkeys(pcap_analyzer.LOOKUP_FIELDS, 'GOOGLE CLOUD-EXAMPLE')}
                for row in pcap_analyzer.read_pcap(pcap).rows()]
        shown_columns = []
        for width in (64, 80, 100, 140, 200, 500):
            with self.subTest(width=width), mock.patch.object(pcap_analyzer, 'console', pcap_analyzer.make_console(file=io.StringIO(), width=width)):
                pcap_analyzer.console.print(pcap_analyzer.build_table('test', rows))
                output = pcap_analyzer.console.file.getvalue()
                self.assertLessEqual(max(len(line) for line in output.splitlines()), width)
                row = self.row(output, ip)
                shown = row.pop('Hostname')
                self.assertEqual(shown, long_name + ' +1' if width == 500 else long_name[:len(shown) - 6] + '... +1')
                self.assertGreaterEqual(len(shown), 18)
                self.assertEqual(self.row(output, '8.8.8.8')['Hostname'], 'short.example')
                # Whatever else is shown is shown whole, and the rest is named below the table
                self.assertEqual(row.pop('IP'), ip)
                self.assertEqual(row.get('Pkts To', '1'), '1')
                self.assertNotIn('...', ''.join([*row, *row.values()]))
                self.assertEqual('also shows' in output, len(row) + 2 < len(pcap_analyzer.COLUMNS))
                shown_columns.append(len(row) + 2)
        self.assertEqual(shown_columns, sorted(shown_columns), 'a wider terminal shows more')
        self.assertEqual((shown_columns[0], shown_columns[-1]), (2, len(pcap_analyzer.COLUMNS)))
        saved = {result['ip']: result['hostnames'] for result in self.export('out.json')}
        self.assertEqual(saved[ip], [long_name, 'second.example'], 'saved files keep the whole name')

    def test_shows_the_hostnames_that_were_looked_up(self):
        self.write_pcap('a.pcap', '8.8.8.8', '2620:fe::fe', '1.1.1.1', '9.9.9.9', more=[
            dns_answer('Example.COM', '8.8.8.8', '2620:fe::fe', '192.168.1.9', alias='cdn.example.net'),
            dns_answer('other.example', '8.8.8.8'), dns_answer('example.com', '8.8.8.8'),
            LINK / IP(src='192.168.1.5', dst='9.9.9.9') / UDP(dport=53) / DNS(qd=DNSQR(qname='query.example')),
            LINK / IP(src='192.168.1.1', dst='192.168.1.5') / UDP(sport=53) / (b'\xff' * 40)])
        results = {result['ip']: result['hostnames'] for result in self.export('out.json')}
        self.assertEqual(results, {'8.8.8.8': ['example.com', 'other.example'], '2620:fe::fe': ['example.com'],
                                   '1.1.1.1': [], '9.9.9.9': []})
        output = self.output.getvalue()
        self.assertEqual([self.row(output, ip)['Hostname'] for ip in ('8.8.8.8', '2620:fe::fe', '1.1.1.1')],
                         ['example.com +1', 'example.com', '-'])
        saved = {result['ip']: result['hostnames'] for result in self.export('out.csv')}
        self.assertEqual(saved['8.8.8.8'], 'example.com other.example')

    def hostnames(self, *packets):
        """The host names found in a pcap with these packets, by IP."""
        self.write_pcap('names.pcap', more=packets)
        traffic = pcap_analyzer.read_pcap(os.path.join(self.directory, 'names.pcap'))
        self.assertLessEqual(len(traffic.hellos), pcap_analyzer.MAX_HELLOS)
        return {row['ip']: row['hostnames'] for row in traffic.rows()}

    def test_shows_the_server_names_of_tls_connections(self):
        hello = client_hello('www.Example.com')
        for ip in ('8.8.8.8', '2001:4860:4860::8888'):
            for sizes in ((), (1,), (1, 1, 1, 1, 1, 1), (2,), (4,), (5,), (6,), (100,), (len(hello) - 1,), (50, 60, 70)):
                with self.subTest(ip=ip, sizes=sizes):
                    self.assertEqual(self.hostnames(*tls_packets(hello, ip, sizes)), {ip: ['www.example.com']})

    def test_server_names_can_be_spread_over_tls_records(self):
        message = client_hello('www.example.com')[5:]
        for size in (1, 3, 40, 100, len(message) - 1):
            pieces = [message[start:start + size] for start in range(0, len(message), size)]
            data = b''.join(b'\x16\x03\x01' + len(piece).to_bytes(2, 'big') + piece for piece in pieces)
            for sizes in ((), (6,), (47,), (46, 1, 2, 60)):
                with self.subTest(record=size, packets=sizes):
                    self.assertEqual(self.hostnames(*tls_packets(data, sizes=sizes)), {'8.8.8.8': ['www.example.com']})

    def test_split_server_names_survive_repeated_and_mixed_packets(self):
        first = tls_packets(client_hello('first.example'), sizes=(60,), port=50001)
        second = tls_packets(client_hello('second.example'), '1.1.1.1', sizes=(60,), port=50001)
        packets = [first[0], second[0], first[0], first[0], second[1], second[1], first[1]]
        self.assertEqual(self.hostnames(*packets), {'8.8.8.8': ['first.example'], '1.1.1.1': ['second.example']})

    def test_split_server_names_may_arrive_out_of_order(self):
        hello = client_hello('www.example.com')
        packets = tls_packets(hello, sizes=(10, 10, 10, 10))
        generator = random.Random(1)
        for number in range(20):
            rest = packets[1:] + generator.sample(packets, 2)
            generator.shuffle(rest)
            with self.subTest(number=number):
                self.assertEqual(self.hostnames(packets[0], *rest), {'8.8.8.8': ['www.example.com']})
        # The packets may also be cut in other places when they are sent again
        again = tls_packets(hello, sizes=(25,))
        self.assertEqual(self.hostnames(packets[0], packets[2], *again), {'8.8.8.8': ['www.example.com']})

    def test_server_name_that_starts_in_the_opening_packet(self):
        # TCP Fast Open: the SYN flag takes the sequence number before the data
        first, second = tls_packets(client_hello('www.example.com'), sizes=(60,))
        first[TCP].flags = 'S'
        first[TCP].seq -= 1
        self.assertEqual(self.hostnames(first, second), {'8.8.8.8': ['www.example.com']})

    def test_server_names_in_a_tunnel_belong_to_the_inner_ip(self):
        inner = tls_packets(client_hello('www.example.com'))[0][IP]
        self.assertEqual(self.hostnames(LINK / IPv6(src='2001:db8::5', dst='2001:4860:4860::8888') / inner),
                         {'2001:4860:4860::8888': [], '8.8.8.8': ['www.example.com']})
        self.assertEqual(self.hostnames(LINK / IP(src='192.168.1.5', dst='1.1.1.1') / inner)['1.1.1.1'], [])

    def test_reused_connection_after_an_unfinished_message(self):
        unfinished = tls_packets(client_hello('old.example'), sizes=(60,))[0]
        new = tls_packets(client_hello('new.example'), sizes=(60,), seq=2 ** 31)
        self.assertEqual(self.hostnames(unfinished, *new), {'8.8.8.8': ['new.example']})

    def test_unfinished_tls_messages_use_little_memory(self):
        traffic = pcap_analyzer.Traffic()
        for port in range(1000, 1010 + pcap_analyzer.MAX_HELLOS):
            traffic.add(IP(bytes(IP(dst='8.8.8.8') / TCP(sport=port, seq=0) / Raw(b'\x16\x03\x01\x40\x00\x01'))))
            for position in range(7, 30000, 4000):
                traffic.add(IP(bytes(IP(dst='8.8.8.8') / TCP(sport=port, seq=position) / Raw(b'x' * 4000))))
        self.assertLessEqual(len(traffic.hellos), pcap_analyzer.MAX_HELLOS)
        for _, pieces, _ in traffic.hellos.values():
            self.assertLessEqual(sum(map(len, pieces.values())), pcap_analyzer.MAX_HELLO_SIZE)

    def test_saved_lookups_are_used_in_later_runs(self):
        self.write_pcap('a.pcap', '8.8.8.8', '1.1.1.1')
        cache = os.path.join(self.directory, 'lookups.json')
        code, output = self.run_main('--cache', cache)
        self.assertEqual((code, self.request.call_count), (0, 4))
        expected = self.rows(output)
        with open(cache, encoding='utf-8') as file:
            self.assertNotIn(KEY, file.read())
        self.assertEqual(sorted(os.listdir(self.directory)), ['a.pcap', 'lookups.json'])

        self.output.truncate(0)
        self.output.seek(0)
        code, output = self.run_main('--cache', cache)
        self.assertEqual((code, self.request.call_count), (0, 4), 'nothing was asked again')
        self.assertEqual(self.rows(output), expected)

        # Results from ThreatFox get old first, and only the IPs that are new are asked about
        self.write_pcap('b.pcap', '9.9.9.9')
        for age, requests_expected in ((2 * 86400, 4 + 3 + 1), (8 * 86400, 8 + 3 + 2)):
            later = time.time() + age
            with self.subTest(age=age), mock.patch.object(pcap_analyzer.time, 'time', return_value=later):
                self.run_main('--cache', cache)
                self.assertEqual(self.request.call_count, requests_expected)

    def test_saved_threat_reports_are_used_without_a_key(self):
        self.write_pcap('a.pcap', '8.8.8.8')
        cache = os.path.join(self.directory, 'lookups.json')
        expected = self.row(self.run_main('--cache', cache)[1], '8.8.8.8')
        self.write_pcap('a.pcap', '8.8.8.8', '1.1.1.1')
        self.output.truncate(0)
        self.output.seek(0)
        self.request.reset_mock()
        del os.environ['THREATFOX_API_KEY']
        output = self.run_main('--cache', cache, key=None)[1]
        self.assertEqual([call.args[1] for call in self.request.call_args_list], [pcap_analyzer.RIPE_URL])
        self.assertEqual(self.row(output, '8.8.8.8'), expected)
        self.assertEqual(self.row(output, '1.1.1.1')['Mal Score'], pcap_analyzer.NOT_CHECKED)

    def test_results_of_other_runs_are_kept(self):
        cache = os.path.join(self.directory, 'lookups.json')
        first, second = pcap_analyzer.SavedLookups(cache), pcap_analyzer.SavedLookups(cache)
        first.add('ripe', '8.8.8.8', ('a', 'b', 'c'))
        second.add('ripe', '1.1.1.1', ('d', 'e', 'f'))
        first.save()
        second.save()
        saved = pcap_analyzer.SavedLookups(cache)
        self.assertEqual(saved.get('ripe', '8.8.8.8'), ('a', 'b', 'c'))
        self.assertEqual(saved.get('ripe', '1.1.1.1'), ('d', 'e', 'f'))

        # The newer result about an IP wins
        with mock.patch.object(pcap_analyzer.time, 'time', return_value=time.time() + 60):
            first.add('ripe', '1.1.1.1', ('g', 'h', 'i'))
            first.save()
            second.add('ripe', '9.9.9.9', ('j', 'k', 'l'))
            second.save()
            self.assertEqual(pcap_analyzer.SavedLookups(cache).get('ripe', '1.1.1.1'), ('g', 'h', 'i'))

        # A file that was replaced by another one meanwhile is not touched
        with open(cache, 'w', encoding='utf-8') as file:
            file.write('text')
        second.add('ripe', '9.9.9.9', ('j', 'k', 'l'))
        with self.assertRaises(pcap_analyzer.NotACache):
            second.save()
        with open(cache, encoding='utf-8') as file:
            self.assertEqual(file.read(), 'text')

    def test_the_cache_must_be_a_json_file(self):
        for name in ('lookups.pcap', 'lookups.CAP', 'lookups'):
            with self.subTest(name=name), mock.patch('sys.stderr', io.StringIO()) as shown, \
                    self.assertRaises(SystemExit) as stop:
                self.run_main('--cache', os.path.join(self.directory, name))
            self.assertEqual(stop.exception.code, 2)
            self.assertIn('must end in .json', shown.getvalue())

    def test_results_and_lookups_need_different_files(self):
        self.write_pcap('a.pcap', '8.8.8.8')
        path = os.path.join(self.directory, 'results.json')
        same = os.path.join(self.directory, '.', 'results.json')

        def assert_rejected(output):
            with self.subTest(output=output, exists=os.path.exists(path)), \
                    mock.patch('sys.stderr', io.StringIO()) as shown, self.assertRaises(SystemExit) as stop:
                self.run_main('--cache', path, '-o', output)
            self.assertEqual(stop.exception.code, 2)
            self.assertIn('must be different files', shown.getvalue())
            self.request.assert_not_called()

        assert_rejected(same)
        assert_rejected(os.path.join(self.directory, 'Results.JSON'))
        open(path, 'w').close()
        assert_rejected(same)
        os.unlink(path)
        code, _ = self.run_main('--cache', os.path.join(self.directory, 'lookups.json'), '-o', path)
        self.assertEqual(code, 0)

    def test_only_the_busiest_ips_are_shown(self):
        more = [LINK / IP(src='192.168.1.5', dst=ip) / TCP() for ip in ('9.9.9.9', '9.9.9.9', '1.1.1.1')]
        self.write_pcap('a.pcap', '8.8.8.8', '1.1.1.1', '9.9.9.9', more=more)
        path = os.path.join(self.directory, 'results.json')
        code, output = self.run_main('--top', '2', '-o', path)
        self.assertEqual(code, 0)
        self.assertEqual([row[0] for row in self.rows(output)], ['IP', '9.9.9.9', '1.1.1.1'])
        self.assertIn('Left out because of --top: 1 ', output)
        self.assertEqual(self.request.call_count, 4, 'the others are not looked up')
        with open(path, encoding='utf-8') as file:
            self.assertEqual([result['ip'] for result in json.load(file)], ['9.9.9.9', '1.1.1.1'])
        self.output.truncate(0)
        self.assertNotIn('because of --top', self.run_main('--top', '3')[1])

        self.output.truncate(0)
        self.request.reset_mock()

        def packets():
            yield from self.packets(('8.8.8.8', '192.168.1.5'))
            time.sleep(0.8)     # the live table shows this IP before the other one gets busier
            yield from self.packets(('192.168.1.5', '9.9.9.9'), ('192.168.1.5', '9.9.9.9'))
        code, output = self.capture(FakeSniffer(packets()), '--top', '1')
        self.assertEqual((code, self.request.call_count), (0, 2))
        self.assertEqual([row[0] for row in self.rows(output)][-1], '9.9.9.9')

    def test_failed_lookups_are_not_saved(self):
        self.write_pcap('a.pcap', '8.8.8.8')
        cache = os.path.join(self.directory, 'lookups.json')
        working, self.ripe = self.ripe, response({}, 404)
        self.run_main('--cache', cache)
        self.ripe = working
        self.request.reset_mock()
        output = self.run_main('--cache', cache)[1]
        self.assertEqual([call.args[1] for call in self.request.call_args_list], [pcap_analyzer.RIPE_URL])
        self.assertEqual(self.rows(output)[-1][0], '8.8.8.8')

    def test_other_files_are_not_replaced_by_the_cache(self):
        self.write_pcap('a.pcap', '8.8.8.8')
        cache = os.path.join(self.directory, 'other.json')
        for content in ('', '[]', '{"ripe": {}}', 'text', '[' * 100000):
            with self.subTest(content=content[:20]):
                with open(cache, 'w', encoding='utf-8') as file:
                    file.write(content)
                code, output = self.run_main('--cache', cache)
                self.assertEqual((code, self.request.call_count), (2, 0))
                self.assertIn('has no saved lookup results', output)
                with open(cache, encoding='utf-8') as file:
                    self.assertEqual(file.read(), content)

    def test_damaged_cache_entries_are_ignored(self):
        self.write_pcap('a.pcap', '8.8.8.8')
        cache = os.path.join(self.directory, 'lookups.json')
        good = [time.time(), ['50', 'b', 'c']]
        for entry in (None, [], [good[0], ['a', 'b']], [good[0], [1, 2, 3]], ['x', good[1]],
                      [good[0] + 1000, good[1]], [True, good[1]], [good[0], ['high', 'b', 'c']],
                      [10 ** 400, good[1]], [-10 ** 400, good[1]], [float('nan'), good[1]], [float('inf'), good[1]]):
            with self.subTest(entry=entry):
                self.request.reset_mock()
                with open(cache, 'w', encoding='utf-8') as file:
                    json.dump({'format': pcap_analyzer.SavedLookups.FORMAT,
                               'ripe': {'8.8.8.8': good}, 'threatfox': {'8.8.8.8': entry}}, file)
                self.assertEqual(self.run_main('--cache', cache)[0], 0)
                self.assertEqual(self.request.call_count, 1)

    def test_results_are_shown_if_the_cache_cannot_be_saved(self):
        self.write_pcap('a.pcap', '8.8.8.8')
        cache = os.path.join(self.directory, 'lookups.json')
        with mock.patch('os.replace', side_effect=OSError('disk full')):
            code, output = self.run_main('--cache', cache)
        self.assertEqual(code, 0)
        self.assertIn('Could not save the lookup results: disk full', output)
        self.assertEqual(self.row(output, '8.8.8.8')['Country'], 'US')
        self.assertEqual(os.listdir(self.directory), ['a.pcap'], 'no temporary file is left')

    def test_shows_the_host_names_of_http_requests(self):
        for request, expected in (
                (b'GET / HTTP/1.1\r\nHost: www.Example.com\r\n\r\n', ['www.example.com']),
                (b'POST /a?b=c HTTP/1.0\r\nAccept: */*\r\nhOST:example.com:8080 \r\nContent-Length: 0\r\n', ['example.com']),
                (b'OPTIONS * HTTP/1.1\r\nHost: example.com.\r\n', ['example.com']),
                (b'PROPFIND /files HTTP/1.1\r\nHost: example.com\r\n\r\n', ['example.com']),
                (b'M-SEARCH * HTTP/1.1\r\nHost: example.com\r\n\r\n', ['example.com']),
                (b'\x00GET / HTTP/1.1\r\nHost: example.com\r\n\r\n', []),
                (b'GET / HTTP/1.1\r\nHost: 8.8.8.8\r\n\r\n', []),
                (b'GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n', []),
                (b'GET / HTTP/1.1\r\nHost: \x1b[31m.example.com\r\n\r\n', []),
                (b'GET / HTTP/1.1\r\nHost: www.exam', []),                             # cut off
                (b'POST / HTTP/1.1\r\nX: y\r\n\r\nHost: example.com\r\n', []),          # not in the header
                (b'GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n', []),   # to a proxy
                (b'CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n', []),
                (b'HTTP/1.1 200 OK\r\nHost: example.com\r\n\r\n', [])):
            with self.subTest(request=request):
                self.assertEqual(self.hostnames(*tls_packets(request)), {'8.8.8.8': expected})

    def test_every_request_of_an_http_connection_is_read(self):
        packets = [packet for number in range(3) for packet in tls_packets(
            b'GET / HTTP/1.1\r\nHost: %d.example.com\r\n\r\n' % number, seq=1000 + 100 * number)]
        self.assertEqual(self.hostnames(*packets), {'8.8.8.8': [f'{number}.example.com' for number in range(3)]})

    def test_long_requests_do_not_take_long(self):
        start = time.monotonic()
        for request in (b'GET /' + b' HTTP/1.1' * 7000, b'GET / HTTP/1.1\r\n' + b'Host:\r\n' * 8000,
                        b'GET / HTTP/1.1\r\nHost: ' + b'a' * 60000, b'GET / HTTP/1.1\r\n' + b'a\r\n' * 20000, b'A' * 60000):
            self.assertIsNone(pcap_analyzer.HTTP_REQUEST.match(request))
        self.assertLess(time.monotonic() - start, 1)

    def test_new_connections_with_the_same_ports_start_again(self):
        old = tls_packets(client_hello('old.example.com'), sizes=[50], seq=1000)[0]
        new = client_hello('www.example.com')
        for distance in (1, 10, 60, -5):
            for with_data in (True, False):
                with self.subTest(distance=distance, with_data=with_data):
                    first = 1000 + 1 + distance
                    if with_data:
                        packets = tls_packets(new, sizes=[50], seq=first)
                        packets[0][TCP].seq -= 1
                        packets[0][TCP].flags = 'S'
                    else:
                        packets = tls_packets(b'', seq=first - 1) + tls_packets(new, sizes=[50], seq=first)
                        packets[0][TCP].flags = 'S'
                        packets[0][TCP].remove_payload()
                    self.assertEqual(self.hostnames(old, *packets), {'8.8.8.8': ['www.example.com']})

    def test_a_repeated_opening_packet_changes_nothing(self):
        packets = tls_packets(client_hello('www.example.com'), sizes=[50], seq=1001)
        packets[0][TCP].seq = 1000
        packets[0][TCP].flags = 'S'
        self.assertEqual(self.hostnames(packets[0], packets[0], packets[1]), {'8.8.8.8': ['www.example.com']})

    def test_tls_messages_in_too_many_packets_are_given_up(self):
        hello = client_hello('www.example.com')
        most = pcap_analyzer.MAX_HELLO_PACKETS
        self.assertEqual(self.hostnames(*tls_packets(hello, sizes=[1] * most)), {'8.8.8.8': ['www.example.com']})
        self.assertEqual(self.hostnames(*tls_packets(hello, sizes=[1] * (most + 1))), {'8.8.8.8': []})

    def test_damaged_tls_messages_are_ignored(self):
        hello = client_hello('www.example.com')
        generator = random.Random(1)
        packets = [packet for size in range(0, len(hello), 7) for packet in tls_packets(hello[:size], port=1000 + size)]
        for number in range(300):
            damaged = bytearray(hello)
            for position in generator.sample(range(5, len(hello)), 5):
                damaged[position] = generator.randrange(256)
            packets += tls_packets(bytes(damaged), port=10000 + number)
        names = self.hostnames(*packets)['8.8.8.8']
        self.assertLessEqual(len(names), pcap_analyzer.MAX_HOSTNAMES)
        self.assertTrue(all(name.isascii() and name.isprintable() for name in names), names)

    def test_tls_to_a_private_server_is_not_collected(self):
        self.assertEqual(self.hostnames(*tls_packets(client_hello('intern.example'), '192.168.1.9')), {})

    def test_hostnames_are_limited_and_cleaned(self):
        self.write_pcap('a.pcap', '8.8.8.8', '9.9.9.9', more=[
            dns_answer(f'n{number}.example', '8.8.8.8') for number in range(7)] + [
            dns_answer(b'=Bad\x1b[31m[bold] name\xff.example', '9.9.9.9')])
        results = {result['ip']: result['hostnames'] for result in self.export('out.csv')}
        self.assertEqual(results['8.8.8.8'], ' '.join(f'n{number}.example' for number in range(5)))
        self.assertEqual(results['9.9.9.9'], "'=bad?[31m[bold]?name?.example")
        output = self.output.getvalue()
        self.assertEqual(self.row(output, '8.8.8.8')['Hostname'], 'n0.example +4')
        self.assertEqual(self.row(output, '9.9.9.9')['Hostname'], '=bad?[31m[bold]?name?.example')

    def test_shows_the_ports_used_with_each_ip(self):
        def packets(layer, service, count, ip='8.8.8.8'):
            # Both directions: the service port is the same, whoever sends
            return [LINK / IP(src='192.168.1.5', dst=ip) / layer(sport=50000 + number, dport=service)
                    for number in range(count)] + [
                    LINK / IP(src=ip, dst='192.168.1.5') / layer(sport=service, dport=60000)]
        self.write_pcap('a.pcap', more=[
            *packets(TCP, 443, 5), *packets(TCP, 8080, 1), *packets(UDP, 443, 2), *packets(UDP, 53, 2),
            *packets(TCP, 22, 1), *packets(TCP, 44271, 3, ip='9.9.9.9'),
            LINK / IP(src='192.168.1.5', dst='1.1.1.1') / ICMP(), LINK / IPv6(src='fe80::1', dst='2620:fe::fe') / UDP(sport=50000, dport=123),
            # A scan, with busy ports in the middle of it and after it
            *[LINK / IP(src='100.0.0.1', dst='192.168.1.5') / layer(sport=40000, dport=port)
              for number in range(1, 201) for layer, port in ((TCP, number), (UDP, 5000))],
            *[LINK / IP(src='100.0.0.1', dst='192.168.1.5') / TCP(sport=40000, dport=8443)] * 300])
        results = {result['ip']: result['ports'] for result in self.export('out.json')}
        self.assertEqual(results['8.8.8.8'], ['443/tcp', '53/udp', '443/udp', '22/tcp', '8080/tcp'])
        self.assertEqual(results['9.9.9.9'], ['44271/tcp'])
        self.assertEqual((results['1.1.1.1'], results['2620:fe::fe']), ([], ['123/udp']))
        self.assertEqual(len(results['100.0.0.1']), 50, 'a scan is cut off')
        self.assertEqual(results['100.0.0.1'][:2], ['8443/tcp', '5000/udp'], 'but the busy ports are kept')
        output = self.output.getvalue()
        self.assertEqual([self.row(output, ip)['Ports'] for ip in ('8.8.8.8', '9.9.9.9', '1.1.1.1')],
                         ['443/tcp, 53/udp, 443/udp +2', '44271/tcp', '-'])
        saved = {result['ip']: result['ports'] for result in self.export('out.csv')}
        self.assertEqual(saved['8.8.8.8'], '443/tcp 53/udp 443/udp 22/tcp 8080/tcp')

    def test_bytes_and_times(self):
        def packet(src, dst, time, payload=b'', wirelen=None):
            packet = LINK / IP(src=src, dst=dst) / TCP() / payload
            packet.time, packet.wirelen = time, wirelen
            return packet
        self.write_pcap('a.pcap', more=[
            packet('192.168.1.5', '8.8.8.8', 1700000100.25, b'x' * 946),
            packet('8.8.8.8', '192.168.1.5', 1700000050.5, wirelen=1500),   # saved out of order and cut short
            packet('8.8.8.8', '192.168.1.5', 1700000200, wirelen=1000000)])
        result, = self.export('out.json')
        self.assertEqual((result['bytes_from'], result['bytes_to']), (1500 + 1000000, 1000))
        self.assertEqual((result['first_seen'], result['last_seen']),
                         ('2023-11-14T22:14:10.500Z', '2023-11-14T22:16:40.000Z'))
        row = self.row(self.output.getvalue(), '8.8.8.8')
        self.assertEqual((row['Bytes From'], row['Bytes To']), ('1.0 MB', '1.0 kB'))
        self.assertEqual(self.counts(self.output.getvalue(), '8.8.8.8'), ['2', '1'])
        for size, text in ((0, '0 B'), (999, '999 B'), (1000, '1.0 kB'), (1500, '1.5 kB'), (148000, '148 kB'),
                           (3796299, '3.8 MB'), (2.5e9, '2.5 GB'), (3e12, '3.0 TB'), (5e15, '5000 TB')):
            self.assertEqual(pcap_analyzer.readable_size(size), text)

    def test_narrow_terminals_get_fewer_columns(self):
        self.write_pcap('a.pcap', '8.8.8.8', more=[dns_answer('a-long-host-name.example', '8.8.8.8')])
        expected = ['IP', 'Hostname', 'Ports', 'Pkts From', 'Pkts To', 'Net Name', 'Country', 'Mal Score', 'Mal Type',
                    'Mal Alias']
        for width, columns, hidden in (
                (30, ['IP'], 'Hostname, Ports, Pkts From'),
                (60, ['IP', 'Hostname', 'Net Name', 'Country'], 'Ports, Pkts From, Pkts To, Bytes From'),
                (80, ['IP', 'Hostname', 'Net Name', 'Country', 'Mal Score', 'Mal Type'], 'Ports, Pkts From, Pkts To, Bytes From'),
                (100, expected[:2] + expected[3:], 'Ports, Bytes From, Bytes To, Net Range'),
                (120, expected, 'Bytes From, Bytes To, Net Range'),
                (140, expected[:5] + ['Bytes From', 'Bytes To'] + expected[5:], 'Net Range'),
                (170, expected[:5] + ['Bytes From', 'Bytes To', 'Net Range'] + expected[5:], None)):
            with self.subTest(width=width):
                self.output.seek(0)
                self.output.truncate()
                with mock.patch.object(pcap_analyzer, 'console', pcap_analyzer.make_console(file=self.output, width=width)):
                    output = self.run_main()[1]
                self.assertEqual(list(self.row(output, '8.8.8.8')), columns)
                self.assertEqual(self.row(output, '8.8.8.8').get('Hostname', 'a-long-host-name.')[:17], 'a-long-host-name.')
                lines = [line for line in output.splitlines() if line.startswith((EDGE, HEADING_END, UPRIGHT))]
                self.assertLessEqual(max(map(len, lines)), width)
                self.assertTrue(''.join(lines).isascii(), lines)
                self.assertEqual('A wider window or --output also shows' in ' '.join(output.split()), hidden is not None)
                self.assertIn(hidden or 'not checked', ' '.join(output.split()))

    def test_live_capture_shows_hostnames(self):
        sniffer = FakeSniffer([dns_answer('example.com', '8.8.8.8'), *self.packets(('192.168.1.5', '8.8.8.8'))])
        self.assertEqual(self.row(self.capture(sniffer)[1], '8.8.8.8')['Hostname'], 'example.com')

    def test_live_capture_until_interrupted(self):
        sniffer = FakeSniffer(self.packets(('192.168.1.5', '8.8.8.8'), ('8.8.8.8', '192.168.1.5'),
                                           ('192.168.1.5', '8.8.8.8'), ('fe80::1', '2620:fe::fe')))
        path = os.path.join(self.directory, 'out.json')
        code, output = self.capture(sniffer, '-o', path)
        self.assertEqual(code, 0, output)
        self.assertTrue(sniffer.stopped.is_set())
        self.assertIn('Capturing on eth0. Press Ctrl+C to stop.', output)
        self.assertIn('Public IPs from live capture on eth0', output)
        self.assertEqual(self.counts(output, '8.8.8.8'), ['1', '2'])
        self.assertEqual(self.details(output, '8.8.8.8')[:2], ['8.8.8.0/24', 'GOGL'])
        self.assertEqual(self.counts(output, '2620:fe::fe'), ['0', '1'])
        with open(path, encoding='utf-8') as file:
            results = json.load(file)
        self.assertEqual([(r['source'], r['ip'], r['packets_to']) for r in results], [
            ('live capture on eth0', '8.8.8.8', 2), ('live capture on eth0', '2620:fe::fe', 1)])
        # These packets were made by the test, not captured. Scapy gives a packet the time it was made,
        # and a packet built on LINK takes over the time of LINK, which was made when this file was loaded.
        started = LOADED - datetime.timedelta(seconds=1)
        ended = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=1)
        for result in results:
            first, last = (datetime.datetime.fromisoformat(result[field].replace('Z', '+00:00'))
                           for field in ('first_seen', 'last_seen'))
            self.assertTrue(started <= first <= last <= ended, (started, first, last, ended))

    def test_live_capture_with_limits(self):
        sniffer = FakeSniffer(self.packets(('192.168.1.5', '8.8.8.8')), stops_itself=True)
        code, output = self.capture(sniffer, '--count', '2', interrupt=False)
        self.assertEqual(code, 0, output)
        self.assertEqual(sniffer.arguments, ('eth0', 2))
        self.assertEqual(self.counts(output, '8.8.8.8'), ['0', '1'])
        self.output.truncate(0)
        sniffer = FakeSniffer(self.packets(('192.168.1.5', '9.9.9.9')))
        code, output = self.capture(sniffer, '--duration', '0.3', interrupt=False)
        self.assertEqual(code, 0, output)
        self.assertTrue(sniffer.stopped.is_set())
        self.assertEqual(self.counts(output, '9.9.9.9'), ['0', '1'])

    def test_slow_lookups_do_not_extend_the_capture(self):
        sniffer = FakeSniffer(self.packets(('192.168.1.5', '8.8.8.8')))
        self.delay = 0.6
        started = time.monotonic()
        code, output = self.capture(sniffer, '--duration', '0.2', interrupt=False)
        self.assertEqual(code, 0, output)
        self.assertLess(sniffer.stop_time - started, 0.6, 'the capture ran until the lookup finished')
        self.assertEqual(self.counts(output, '8.8.8.8'), ['0', '1'])
        self.assertEqual(self.details(output, '8.8.8.8')[:2], ['8.8.8.0/24', 'GOGL'])

    def test_live_capture_without_rights(self):
        code, output = self.capture(FakeSniffer(error=PermissionError(1, 'Operation not permitted')))
        self.assertEqual(code, 1)
        self.assertIn('Could not capture on eth0', output)
        self.assertIn('administrator or root rights', output)
        self.assertNotIn('Public IPs from', output)

    def test_live_capture_keeps_packets_seen_before_a_failure(self):
        sniffer = FakeSniffer(self.packets(('192.168.1.5', '8.8.8.8')), error=OSError('Network is down'))
        code, output = self.capture(sniffer, interrupt=False)
        self.assertEqual(code, 1)
        self.assertIn('Network is down', output)
        self.assertEqual(self.counts(output, '8.8.8.8'), ['0', '1'])

    def test_live_capture_options(self):
        with mock.patch.object(pcap_analyzer, 'start_sniffer', FakeSniffer().start):
            code, output = self.run_main('-i', 'missing0', directory=False)
        self.assertEqual(code, 2)
        self.assertIn('Unknown network interface: missing0', output)
        for args in (['--count', '5'], ['--duration', '5'], ['--filter', 'tcp'], ['-i', 'eth0', '--count', '0'],
                     ['-i', 'eth0', '--duration', '-1'], ['-i', 'eth0', '-d', self.directory]):
            with self.subTest(args=args), self.assertRaises(SystemExit) as stop, \
                    mock.patch('sys.stderr', io.StringIO()):
                pcap_analyzer.main(args)
            self.assertEqual(stop.exception.code, 2)

    def test_live_capture_with_a_filter(self):
        sniffer = FakeSniffer(self.packets(('192.168.1.5', '8.8.8.8')))
        saved = os.path.join(self.directory, 'out.json')
        code, output = self.capture(sniffer, '--filter', 'tcp port 443', '-o', saved)
        self.assertEqual((code, sniffer.capture_filter), (0, 'tcp port 443'))
        self.assertIn('live capture on eth0, filter: tcp port 443', ' '.join(output.split()))
        with open(saved, encoding='utf-8') as file:
            self.assertEqual(json.load(file)[0]['source'], 'live capture on eth0, filter: tcp port 443')
        sniffer = FakeSniffer(self.packets(('192.168.1.5', '8.8.8.8')))
        self.capture(sniffer)
        self.assertIsNone(sniffer.capture_filter)

    def test_bad_filter_is_reported_before_capturing(self):
        def start(*args):
            raise pcap_analyzer.BadFilter('syntax error\x1b[2J')
        with mock.patch.object(pcap_analyzer, 'start_sniffer', start):
            code, output = self.run_main('-i', 'eth0', '--filter', 'tcp prt 443', directory=False)
        self.assertEqual(code, 2)
        self.assertIn('The capture filter cannot be used: syntax error', output)
        self.assertNotIn('\x1b', output)
        self.assertNotIn('Capturing on', output)

    def test_filters_are_checked(self):
        from scapy.arch.common import compile_filter
        from scapy.config import conf
        try:
            compile_filter('tcp', linktype=1)
        except ImportError:
            self.skipTest('libpcap is not installed')
        interface = conf.iface.name
        pcap_analyzer.check_filter('tcp port 443 or (udp and not port 53)', interface)
        for expression, reason in (('tcp prt 443', 'syntax error'), ('port 99999', '99999'), ('(tcp', 'syntax error')):
            with self.subTest(expression=expression), self.assertRaises(pcap_analyzer.BadFilter) as failure:
                pcap_analyzer.check_filter(expression, interface)
            self.assertIn(reason, str(failure.exception))
            self.assertNotIn('Failed to compile', str(failure.exception))
        with mock.patch('scapy.arch.common.compile_filter', side_effect=ImportError('libpcap is not available')), \
                self.assertRaisesRegex(pcap_analyzer.BadFilter, 'need libpcap'):
            pcap_analyzer.check_filter('tcp', interface)
        with mock.patch('scapy.arch.common.compile_filter', side_effect=OSError('no rights')):
            pcap_analyzer.check_filter('tcp', interface)

    def test_shows_its_version(self):
        # The release workflow relies on this form of the version and of the line that sets it
        self.assertRegex(pcap_analyzer.__version__, r'^[0-9]+\.[0-9]+\.[0-9]+$')
        with open(pcap_analyzer.__file__, encoding='utf-8') as file:
            self.assertEqual(len(re.findall(r"(?m)^__version__ = '[0-9.]+'", file.read())), 1)
        with mock.patch('sys.stdout', io.StringIO()) as shown, self.assertRaises(SystemExit) as stop:
            pcap_analyzer.main(['--version'])
        self.assertEqual((stop.exception.code, shown.getvalue()), (0, f'pcap_analyzer.py {pcap_analyzer.__version__}\n'))

    def test_lists_interfaces(self):
        with mock.patch.object(pcap_analyzer, 'get_interfaces', return_value=[('eth0', 'eth0'), ('Wi-Fi', 'Intel [AX]')]):
            code, output = self.run_main('--list-interfaces', directory=False)
        self.assertEqual((code, output), (0, 'eth0\nWi-Fi  (Intel [AX])\n'))

    def test_every_capture_format_is_found(self):
        os.mkdir(os.path.join(self.directory, 'sub'))
        names = ['a.pcap', 'b.pcapng', 'c.cap', 'd.PCAP', os.path.join('sub', 'e.pcapng')]
        for name in names:
            self.write_pcap(name, '8.8.8.8', '2620:fe::fe')
        for name in ('notes.txt', 'recap', 'a.pcap.md'):
            open(os.path.join(self.directory, name), 'w').close()
        self.assertEqual(pcap_analyzer.get_pcaps(self.directory),
                         [os.path.join(self.directory, name) for name in names])
        code, output = self.run_main()
        self.assertEqual(code, 0)
        self.assertEqual(output.count(' 8.8.8.8 '), 5)
        self.assertEqual(output.count(' 2620:fe::fe '), 5)

    def test_cut_short_pcap_shows_the_complete_packets(self):
        with open(self.write_pcap('a.pcap', '8.8.8.8', '9.9.9.9'), 'r+b') as file:
            file.truncate(os.path.getsize(file.name) - 10)
        output = self.run_main()[1]
        self.assertEqual(self.row(output, '8.8.8.8')['Net Name'], 'GOGL')

    def test_ripe_falls_back_to_the_route(self):
        self.ripe = response({'data': {
            'records': [[{'key': 'No match found for + ! 2620', 'value': 'fe::fe.'}]],
            'irr_records': [[{'key': 'route6', 'value': '2620:fe::/48'}, {'key': 'descr', 'value': 'Quad9'}]]}})
        self.assertEqual(pcap_analyzer.ripe_lookup('2620:fe::fe'), ('2620:fe::/48', 'Quad9', '-'))
        self.ripe = response({'data': {'records': [[
            {'key': 'inet6num', 'value': '2a00:1450::/37'}, {'key': 'netname', 'value': 'GOOGLE'},
            {'key': 'country', 'value': 'ie'}]]}})
        self.assertEqual(pcap_analyzer.ripe_lookup('2a00:1450::e'), ('2a00:1450::/37', 'GOOGLE', 'IE'))

    def test_missing_key_is_explained_and_not_reported_as_clean(self):
        self.write_pcap('a.pcap', '8.8.8.8')
        code, output = self.run_main(key=None)
        self.assertEqual(code, 0)
        self.assertIn('THREATFOX_API_KEY is not set', output)
        self.assertEqual(self.details(output, '8.8.8.8')[2:], ['US', None, None, None], 'no columns of question marks')
        self.assertEqual(self.request.call_count, 1)

    def test_no_lookup_sends_nothing(self):
        self.write_pcap('a.pcap', '8.8.8.8', more=[dns_answer('example.com', '8.8.8.8')])
        path = os.path.join(self.directory, 'out.json')
        code, output = self.run_main('--no-lookup', '-o', path)
        self.assertEqual(code, 0)
        self.assertEqual(self.request.call_count, 0)
        self.assertIn('Lookups are off, so nothing is sent to RIPE or ThreatFox.', output)
        self.assertNotIn('THREATFOX_API_KEY', output)
        self.assertEqual(self.row(output, '8.8.8.8'), {
            'IP': '8.8.8.8', 'Hostname': 'example.com', 'Ports': '20/tcp', 'Pkts From': '0', 'Pkts To': '1',
            'Bytes From': '0 B', 'Bytes To': '54 B'})
        with open(path, encoding='utf-8') as file:
            result, = json.load(file)
        self.assertEqual((result['hostnames'], result['ripe_checked'], result['threatfox_checked'], result['net_name']),
                         (['example.com'], False, False, None))

    def test_no_lookup_for_a_live_capture(self):
        code, output = self.capture(FakeSniffer(self.packets(('192.168.1.5', '8.8.8.8'))), '--no-lookup')
        self.assertEqual((code, self.request.call_count), (0, 0))
        self.assertEqual(self.row(output, '8.8.8.8')['Pkts To'], '1')

    def test_no_match_differs_from_failure(self):
        self.write_pcap('a.pcap', '8.8.8.8')
        self.assertEqual(self.details(self.run_main()[1], '8.8.8.8')[3:], ['-', '-', '-'])

    def test_threatfox_failures_do_not_stop_the_run(self):
        for failure, message in (
                (response({'error': 'Unauthorized'}, 401), 'ThreatFox answered with HTTP 401'),
                (response({'query_status': 'illegal_search_term'}), 'ThreatFox did not accept the query'),
                (response(b'<html>'), 'ThreatFox lookup failed'),
                (response([]), 'ThreatFox sent an unexpected answer'),
                (requests.Timeout(), 'ThreatFox lookup failed (Timeout)')):
            with self.subTest(message=message):
                self.output.seek(0)
                self.output.truncate()
                self.write_pcap('a.pcap', '8.8.8.8', '9.9.9.9')
                self.threatfox = failure
                code, output = self.run_main()
                self.assertEqual(code, 0)
                self.assertEqual(output.count(message), 1)
                for ip in ('8.8.8.8', '9.9.9.9'):
                    self.assertEqual(self.details(output, ip), ['8.8.8.0/24', 'GOGL', 'US', '?', '?', '?'])
                self.assertNotIn(KEY, output)

    def test_ripe_problems_do_not_stop_the_run(self):
        for answer, expected in ((response({'data': {'records': []}}), '-'), (response(b'', 500), '?'),
                                 (response({'data': None}), '?'), (requests.ConnectionError(), '?')):
            with self.subTest(expected=expected):
                self.output.seek(0)
                self.output.truncate()
                self.write_pcap('a.pcap', '8.8.8.8')
                self.ripe = answer
                self.assertEqual(self.details(self.run_main()[1], '8.8.8.8')[:3], [expected] * 3)

    def lookup_after(self, *failures):
        """Look up an IP when RIPE first fails in the given ways. Returns the network name and the waits."""
        self.output.seek(0)
        self.output.truncate()
        self.request.reset_mock()
        self.pause.reset_mock()
        self.write_pcap('a.pcap', '8.8.8.8')
        self.ripe = [*failures, response(RIPE)]
        name = self.details(self.run_main(key=None)[1], '8.8.8.8')[1]
        return name, [call.args[0] for call in self.pause.call_args_list], self.request.call_count

    def test_busy_services_are_asked_again(self):
        busy = response(b'busy', 503)
        self.assertEqual(self.lookup_after(busy), ('GOGL', [1], 2))
        self.assertEqual(self.lookup_after(busy, response(b'', 502)), ('GOGL', [1, 2], 3))
        self.assertEqual(self.lookup_after(requests.ConnectionError()), ('GOGL', [1], 2))
        cut_off = requests.exceptions.ChunkedEncodingError('Connection broken: IncompleteRead')
        self.assertEqual(self.lookup_after(cut_off), ('GOGL', [1], 2), 'the answer broke off in the middle')
        self.assertEqual(self.lookup_after(cut_off, cut_off, cut_off), ('?', [1, 2], 3))
        self.assertEqual(self.lookup_after(busy, busy, busy), ('?', [1, 2], 3))
        self.assertIn('RIPE answered with HTTP 503', self.output.getvalue())
        connection = requests.ConnectionError()
        self.assertEqual(self.lookup_after(connection, connection, connection), ('?', [1, 2], 3))

    def test_lookups_run_several_at_a_time(self):
        ips = [f'9.9.9.{number}' for number in range(1, 21)]
        self.write_pcap('a.pcap', *ips)
        self.write_pcap('b.pcap', *ips[:5], '8.8.8.8')
        self.delay = 0.1
        started = time.monotonic()
        code, output = self.run_main()
        self.assertEqual(code, 0, output)
        self.assertEqual(self.most_active, pcap_analyzer.LOOKUPS_AT_ONCE)
        self.assertLess(time.monotonic() - started, 21 * 2 * 0.1, 'no faster than one lookup at a time')
        self.assertEqual(self.request.call_count, 21 * 2, 'each IP is asked about once, by each service')
        asked = [call.kwargs['params']['resource'] for call in self.request.call_args_list if 'params' in call.kwargs]
        self.assertEqual(sorted(asked), sorted([*ips, '8.8.8.8']))
        for ip in ips:
            self.assertEqual(self.details(output, ip)[1], 'GOGL')

    def test_terminal_output_is_plain_ascii(self):
        self.write_pcap('a.pcap', '8.8.8.8', '1.1.1.1', '9.9.9.9')
        self.delay = 0.15    # long enough to draw the progress bar while it is partly done
        for width in (40, 120):
            with self.subTest(width=width):
                self.output.seek(0)
                self.output.truncate()
                console = pcap_analyzer.make_console(file=self.output, width=width, force_terminal=True,
                                                     color_system='standard', legacy_windows=False)
                with mock.patch.object(pcap_analyzer, 'console', console):
                    code, output = self.run_main()
                self.assertEqual(code, 0)
                self.assertRegex(output, r'Working\.\.\..*---.*100%')
                self.assertTrue(output.isascii(), sorted(set(filter(lambda character: not character.isascii(), output))))

    def test_unexpected_lookup_error_does_not_stop_the_run(self):
        self.write_pcap('a.pcap', '8.8.8.8', '9.9.9.9', '1.1.1.1')
        with mock.patch.object(pcap_analyzer, 'ripe_lookup', side_effect=KeyError('data')):
            code, output = self.run_main('-o', os.path.join(self.directory, 'out.json'))
        self.assertEqual(code, 0, output)
        self.assertEqual(output.count('A lookup failed unexpectedly (KeyError)'), 1)
        for ip in ('8.8.8.8', '9.9.9.9', '1.1.1.1'):
            self.assertEqual(self.details(output, ip)[1], '?')
        with open(os.path.join(self.directory, 'out.json'), encoding='utf-8') as file:
            self.assertEqual({result['ripe_checked'] for result in json.load(file)}, {False})

    def test_failing_service_is_asked_once_per_ip_until_it_answers(self):
        ips = ['8.8.8.8', '8.8.4.4', '1.1.1.1', '9.9.9.9']
        self.write_pcap('a.pcap', *ips)
        busy = response(b'', 503)
        patch = mock.patch.object(pcap_analyzer, 'LOOKUPS_AT_ONCE', 1)  # one after the other, so the order is known
        patch.start()
        self.addCleanup(patch.stop)
        # First IP: three tries. Second: one. Third: one, with an answer. Fourth: retries are back.
        self.ripe = [busy, busy, busy, busy, response(RIPE), busy, response(RIPE)]
        output = self.run_main(key=None)[1]
        self.assertEqual(self.request.call_count, 7)
        self.assertEqual([call.args[0] for call in self.pause.call_args_list], [1, 2, 1])
        self.assertEqual(sorted(self.details(output, ip)[1] for ip in ips), ['?', '?', 'GOGL', 'GOGL'])

    def test_waits_as_long_as_the_service_asks(self):
        def limited(delay):
            answer = response(b'', 429)
            answer.headers['Retry-After'] = delay
            return answer
        def moment(seconds):
            """The time that many seconds from now, in the form HTTP uses."""
            now = datetime.datetime.now(datetime.timezone.utc)
            return email.utils.format_datetime(now + datetime.timedelta(seconds=seconds), usegmt=True)
        self.assertEqual(self.lookup_after(limited('7')), ('GOGL', [7], 2))
        self.assertEqual(self.lookup_after(limited('0')), ('GOGL', [1], 2))
        self.assertEqual(self.lookup_after(limited('3600')), ('?', [], 1), 'too long to wait')
        # A service may also say when to come back
        name, waits, requests_made = self.lookup_after(limited(moment(8)))
        self.assertEqual((name, requests_made), ('GOGL', 2))
        self.assertIn(waits, ([7], [8]), 'the moment has whole seconds, so up to one less')
        self.assertEqual(self.lookup_after(limited(moment(-60))), ('GOGL', [1], 2), 'a moment that has passed')
        self.assertEqual(self.lookup_after(limited(moment(3600))), ('?', [], 1), 'too long to wait')
        self.assertEqual(self.lookup_after(limited('Wed, 23 Dec 2026 07:28:00')), ('GOGL', [1], 2), 'no time zone means UTC')
        self.assertEqual(self.lookup_after(limited('0007')), ('GOGL', [7], 2))
        self.assertEqual(self.lookup_after(limited('9' * 5000)), ('?', [], 1), 'more digits than can be a number')
        for unclear in ('soon', '-5', '1.5', '', 'Sat, 01 Jan 0001 00:00:00 +2359' + '9' * 30,
                        '\u00b2', '\u0663'):  # the last two are digits, but not 0 to 9
            self.assertEqual(self.lookup_after(limited(unclear)), ('GOGL', [1], 2), unclear)

    def test_lasting_failures_are_not_asked_again(self):
        for failure in (response(b'', 404), response(b'', 401), requests.Timeout(), requests.ConnectTimeout()):
            self.assertEqual(self.lookup_after(failure), ('?', [], 1))

    def test_threatfox_ignores_longer_addresses(self):
        self.threatfox = response({'query_status': 'ok', 'data': [
            ioc('8.8.8.80:443', 100), ioc('18.8.8.8:443', 100), ioc('8.8.8.8.9', 100)]})
        self.assertEqual(pcap_analyzer.threatfox_lookup('8.8.8.8', KEY), ('-', '-', '-'))
        self.threatfox = response({'query_status': 'ok', 'data': [
            ioc('[2620:fe::fe1]:443', 100), ioc('[1:2620:fe::fe]:443', 100), ioc('[2620:FE::FE]:443', 25)]})
        self.assertEqual(pcap_analyzer.threatfox_lookup('2620:fe::fe', KEY)[0], '25')

    def test_threatfox_shows_the_most_certain_match(self):
        self.threatfox = response({'query_status': 'ok', 'data': [
            ioc('8.8.8.8:443', 50), ioc('http://8.8.8.8/x', 100, malware_alias=None, malware_printable='Cobalt Strike'),
            ioc('8.8.8.8:80', None)]})
        self.assertEqual(pcap_analyzer.threatfox_lookup('8.8.8.8', KEY), ('100', 'botnet_cc', 'Cobalt Strike'))

    def test_each_ip_is_looked_up_once(self):
        self.write_pcap('a.pcap', '8.8.8.8', '8.8.8.8')
        self.write_pcap('b.pcap', '8.8.8.8')
        self.run_main()
        self.assertEqual(self.request.call_count, 2)  # one per service

    def test_compressed_pcap(self):
        with open(self.write_pcap('a.pcap', '8.8.8.8'), 'rb') as file:
            content = gzip.compress(file.read())
        with open(os.path.join(self.directory, 'a.pcap'), 'wb') as file:
            file.write(content)
        code, output = self.run_main()
        self.assertEqual((code, self.row(output, '8.8.8.8')['Net Name']), (0, 'GOGL'))

    def test_unreadable_pcap_does_not_stop_the_others(self):
        with open(os.path.join(self.directory, 'a.pcap'), 'wb') as file:
            file.write(b'not a capture file, just text')
        open(os.path.join(self.directory, 'b.pcap'), 'wb').close()
        self.write_pcap('c.pcap', '8.8.8.8')
        code, output = self.run_main()
        self.assertEqual(code, 1)
        self.assertEqual(output.count('Could not read'), 2)
        self.assertEqual(self.row(output, '8.8.8.8')['Net Name'], 'GOGL')

    def test_text_from_outside_is_not_formatted(self):
        self.write_pcap('[bold]a.pcap', '8.8.8.8')
        self.ripe = response({'data': {'records': [[
            {'key': 'cidr', 'value': '\x1b[31mX\u202e'}, {'key': 'netname', 'value': '[link=x]NAME[/link]'}]]}})
        output = self.run_main()[1]
        self.assertIn('[bold]a.pcap', output)
        self.assertEqual(self.details(output, '8.8.8.8')[:2], ['[31mX', '[link=x]NAME[/link]'])
        self.assertNotIn('\x1b', output)

    def test_empty_and_missing_directories(self):
        self.assertIn('No PCAPs found', self.run_main()[1])
        with self.assertRaises(SystemExit) as stop, mock.patch('sys.stderr', io.StringIO()):
            pcap_analyzer.main(['-d', os.path.join(self.directory, 'missing')])
        self.assertEqual(stop.exception.code, 2)


@unittest.skipUnless(sys.platform == 'linux' and shutil.which('ip') and os.geteuid() == 0,
                     'needs root on Linux, ideally in its own network namespace: sudo unshare -n')
class RealCaptureTest(unittest.TestCase):
    """Captures real packets from a virtual network cable made for the test."""

    def real_capture(self, packets, *options):
        """Capture the packets on a new virtual cable. Returns the saved results by IP."""
        from scapy.config import conf
        from scapy.sendrecv import sendp
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        subprocess.run(['ip', 'link', 'add', 'pcaptest0', 'type', 'veth', 'peer', 'name', 'pcaptest1'], check=True)
        self.addCleanup(subprocess.run, ['ip', 'link', 'delete', 'pcaptest0'])
        for name in ('pcaptest0', 'pcaptest1'):
            subprocess.run(['ip', 'link', 'set', name, 'up'], check=True)
        conf.ifaces.reload()    # Scapy remembers the interfaces, and these are new
        output = os.path.join(directory.name, 'out.json')
        script = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'pcap_analyzer.py')
        environment = {name: value for name, value in os.environ.items() if name != 'THREATFOX_API_KEY'}
        process = subprocess.Popen(
            [sys.executable, script, '-i', 'pcaptest1', *options, '-o', output],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=environment)
        self.addCleanup(process.kill)
        for line in process.stdout:
            if 'Capturing on pcaptest1' in line:
                break
        sendp(packets, iface='pcaptest0', verbose=False)
        rest, _ = process.communicate(timeout=120)
        self.assertEqual(process.returncode, 0, rest)
        with open(output, encoding='utf-8') as file:
            return {result['ip']: result for result in json.load(file)}

    def test_captures_from_an_interface(self):
        results = self.real_capture(
            [LINK / IP(src='10.0.0.5', dst='192.0.43.8') / TCP()] * 3
            + [LINK / IP(src='192.0.43.8', dst='10.0.0.5') / TCP()] * 2
            + [LINK / IPv6(src='fd00::5', dst='2620:fe::fe') / TCP()], '--duration', '4')
        self.assertEqual({ip: (result['packets_from'], result['packets_to']) for ip, result in results.items()},
                         {'192.0.43.8': (2, 3), '2620:fe::fe': (0, 1)})
        self.assertGreaterEqual(results['192.0.43.8']['bytes_to'], 3 * 54)
        self.assertEqual(results['192.0.43.8']['ports'], ['20/tcp'])
        self.assertEqual(results['192.0.43.8']['first_seen'][:2], '20')

    def test_captures_only_what_the_filter_matches(self):
        # Stops after the two matching packets. The duration only ends the test if the filter lets nothing through.
        results = self.real_capture(
            [LINK / IP(src='10.0.0.5', dst='192.0.43.8') / TCP(dport=443)] * 3
            + [LINK / IP(src='10.0.0.5', dst='192.0.43.9') / UDP(dport=53)] * 2
            + [LINK / IP(src='10.0.0.5', dst='192.0.43.10') / TCP(dport=80)],
            '--filter', 'udp port 53', '--count', '2', '--duration', '20', '--no-lookup')
        self.assertEqual({ip: result['packets_to'] for ip, result in results.items()}, {'192.0.43.9': 2})
        self.assertEqual(results['192.0.43.9']['source'], 'live capture on pcaptest1, filter: udp port 53')


class RepositoryTest(unittest.TestCase):
    def test_text_files_are_plain_ascii(self):
        """No emoji or special symbols. A character that the code needs is written as an escape, such as \\uff1d."""
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        checked = []
        for folder, folders, files in os.walk(root):
            folders[:] = [name for name in folders if name not in ('.git', 'samples', 'assets', '__pycache__', 'target')
                          and not name.endswith('_cache') and 'venv' not in name]
            for name in files:
                if name.lower().endswith(('.py', '.md', '.txt', '.yml', '.yaml', '.toml', '.cfg', '.gitignore',
                                          '.rs', '.lock')):
                    path = os.path.join(folder, name)
                    with open(path, encoding='utf-8') as file:
                        lines = file.read().splitlines()
                    found = [f'line {number}: {line.strip()[:60]!a}' for number, line in enumerate(lines, 1)
                             if not line.isascii()]
                    self.assertEqual(found, [], os.path.relpath(path, root))
                    checked.append(name)
        self.assertIn('pcap_analyzer.py', checked)
        self.assertIn('main.rs', checked)
        self.assertIn('readme.md', [name.lower() for name in checked])


    def test_both_builds_have_the_same_version(self):
        """A release holds both builds, and the workflow sets the version in these three files."""
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        for name, pattern in (('Cargo.toml', r'(?m)^\[package\]\n(?:(?!\[).*\n)*?version = "([0-9.]+)"'),
                              ('Cargo.lock', r'(?m)^name = "pcap_analyzer"\nversion = "([0-9.]+)"')):
            with open(os.path.join(root, 'rust', name), encoding='utf-8') as file:
                self.assertEqual(re.findall(pattern, file.read()), [pcap_analyzer.__version__], name)


if __name__ == '__main__':
    unittest.main()
