"""Tests for the hunting scripts. Run them with: python -m unittest discover tests"""

import contextlib
import gzip
import importlib.util
import io
import json
import os
import random
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOOLS_DIR))


def load_script(name):
    """Import a script by path, because the names with hyphens can't be imported"""
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), TOOLS_DIR / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ScriptTestCase(unittest.TestCase):
    """Runs each test from an empty folder, to check that scripts work from anywhere"""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)

    def run_script(self, script, *args):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            script.main([str(arg) for arg in args])
        return output.getvalue()


class ZeekLogTest(ScriptTestCase):
    HEADER = ('#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tdns\n'
              '#fields\tts\tid.resp_p\tquery\tAA\tanswers\tTTLs\n'
              '#types\ttime\tport\tstring\tbool\tvector[string]\tvector[interval]\n')

    def load(self, text):
        from lib.zeek import load_records
        Path('zeek.log').write_text(text, encoding='utf-8')
        return list(load_records('zeek.log'))

    def test_tab_separated_format(self):
        self.assertEqual(self.load(
            self.HEADER + '1700000000.5\t53\texample.com\tT\ta\\x2cb,1.2.3.4\t60.000000,-,5.5\n'
            '1700000001.0\t53\t-\tF\t(empty)\t-\n#close\t2023-11-14-22-14-00\n'), [
            {'ts': 1700000000.5, 'id.resp_p': 53, 'query': 'example.com', 'AA': True,
             'answers': ['a,b', '1.2.3.4'], 'TTLs': [60.0, 5.5]},
            {'ts': 1700000001.0, 'id.resp_p': 53, 'AA': False, 'answers': []}])

    def test_compressed_log(self):
        from lib.zeek import load_records
        lines = [json.dumps({'query': f'{n}.example.com'}) for n in range(1000)]
        data = gzip.compress('\n'.join(lines).encode())
        # The name does not matter, and joined gzip files are also valid
        Path('zeek.log').write_bytes(data + gzip.compress(b'\n{"query": "last.example.com"}'))
        records = list(load_records('zeek.log'))
        self.assertEqual((len(records), records[-1]), (1001, {'query': 'last.example.com'}))

        damaged = bytearray(data)
        damaged[len(data) // 2] ^= 0xff
        for content in (data[:-20], damaged, data + b'xx'):
            Path('zeek.log').write_bytes(content)
            with self.assertRaisesRegex(ValueError, 'damaged or incomplete'):
                list(load_records('zeek.log'))

    def test_joined_logs_with_different_fields(self):
        records = self.load(self.HEADER + '1.0\t53\ta.com\tF\t-\t-\n#close\tx\n'
                            '#separator \\x09\n#fields\tquery\tts\n#types\tstring\ttime\nb.com\t2.0\n')
        self.assertEqual([(r['query'], r['ts']) for r in records], [('a.com', 1.0), ('b.com', 2.0)])

    def test_escaped_characters(self):
        from lib.zeek import unescape
        for text, expected in ((r'\x2d', '-'), (r'p\xd0\xb0y', 'p\u0430y'), (r'a\\x41', r'a\x41'), (r'\xff', r'\xff'),
                               (r'Amazon.com\, Inc.', r'Amazon.com\, Inc.')):
            self.assertEqual(unescape(text), expected)

    def test_invalid_lines(self):
        for text in (self.HEADER + '1.0\t53\n', self.HEADER + 'x\t53\ta.com\tF\t-\t-\n', '1.0\t53\ta.com\n', '[1]\n'):
            with self.assertRaisesRegex(ValueError, 'is not valid'):
                self.load(text)


class LookalikesTest(ScriptTestCase):
    script = load_script('damerau_levenshtein_distance')

    def run_on(self, *domains, own=()):
        Path('in.txt').write_text('\n'.join(domains), encoding='utf-8')
        Path('own.txt').write_text('\n'.join(own), encoding='utf-8')
        brands = ['-b', 'own.txt'] if own else []
        output = self.run_script(self.script, '-t', 'domains', '-i', 'in.txt', '-o', 'out.txt', *brands)
        if not Path('out.txt').exists():
            self.assertIn('no output file', output)
            return []
        return [json.loads(line) for line in Path('out.txt').read_text(encoding='utf-8').splitlines()]

    def found(self, *domains, own=()):
        return {(m['domain'], m['target'], m['technique']) for m in self.run_on(*domains, own=own)}

    def test_typos(self):
        results = self.run_on('github.com', 'www.gooogle.com', 'FACEBOOOK.com', 'random123456789.com', '')
        self.assertEqual({m['domain'] for m in results}, {'www.gooogle.com', 'faceboook.com'})
        self.assertIn({'domain': 'www.gooogle.com', 'target': 'google.com', 'technique': 'typo', 'distance': 0.0909},
                      results)

    def test_length_filter_does_not_change_results(self):
        from pyxdameraulevenshtein import normalized_damerau_levenshtein_distance as distance
        from lib.domains import load_top_domains
        from lib.lookalikes import LookalikeFinder
        top = load_top_domains()[:2000]
        finder = LookalikeFinder(top)
        for domain in ['gooogle.com', 'gogle.com', 'yahooo.co', 'wikipedai.org', 'x.co', 'linkedin.com.br']:
            expected = {t: distance(domain, t) for t in top if 0 < distance(domain, t) < 0.2}
            self.assertEqual(dict(finder.typos(domain)), expected)

    def test_homographs(self):
        self.assertEqual(self.found('paypa1.com', 'rnicrosoft.com', 'g00gle.com', 'xn--pple-43d.com', 'p\u0430ypal.com'), {
            ('paypa1.com', 'paypal.com', 'homograph'),
            ('rnicrosoft.com', 'microsoft.com', 'homograph'),
            ('g00gle.com', 'google.com', 'homograph'),
            ('xn--pple-43d.com', 'apple.com', 'homograph'),
            ('p\u0430ypal.com', 'paypal.com', 'homograph')})

    def test_brands_in_other_domains(self):
        self.assertEqual(self.found('paypal-login.com', 'paypa1-secure.net', 'paypal.com.evil-site.ru'), {
            ('paypal-login.com', 'paypal.com', 'brand'),
            ('paypa1-secure.net', 'paypal.com', 'brand'),
            ('paypal.com.evil-site.ru', 'paypal.com', 'brand')})

    def test_legitimate_domains(self):
        self.assertEqual(self.run_on('www.google.de', 'login.paypal.com', 'pineapple.com', '10.0.0.1', 'pc.local',
                                     'xn--invalid-\u0430.com', '4.3.2.1.in-addr.arpa'), [])

    def test_own_domains(self):
        domains = ['www.acmecorp.com', 'myacmecorplogin.com', 'mail.acme-corp.cz', 'acmecorp.evil-site.ru', 'acmec0rp.com']
        self.assertEqual(self.found(*domains), set())
        self.assertEqual(self.found(*domains, own=['acmecorp.com']), {
            ('myacmecorplogin.com', 'acmecorp.com', 'brand'),
            ('mail.acme-corp.cz', 'acmecorp.com', 'brand'),
            ('acmecorp.evil-site.ru', 'acmecorp.com', 'brand'),
            ('acmec0rp.com', 'acmecorp.com', 'homograph')})

    def test_short_own_names_match_whole_words(self):
        self.assertEqual(self.found('abc-login.net', 'fabcon-site.net', own=['abc.com.au']),
                         {('abc-login.net', 'abc.com.au', 'brand')})

    def test_invalid_own_domain(self):
        with self.assertRaisesRegex(SystemExit, 'invalid domains: acmecorp'):
            self.run_on('github.com', own=['acmecorp'])


class DgaHuntTest(ScriptTestCase):
    script = load_script('dga-hunt')

    def test_locky_pcap(self):
        pcap = TOOLS_DIR / 'data' / 'capture_win11_dga_locky.pcap'
        self.run_script(self.script, '-s', 'pcap', '-i', pcap, '-o', 'out.txt')
        self.assertEqual(Path('out.txt').read_text(encoding='utf-8').split(), [
            'cfefhuwqui.pw', 'cxewiwbohq.biz', 'fvxmecnhgihtd.org', 'jepntwjomiaq.su',
            'jpslowpcbbaegjrc.org', 'lussbshcfbhqypv.info', 'oaedvogymkqaivswf.xyz', 'psvykcmk.su',
            'qpxyvqkebnhosrs.pw', 'rpbgxsalrtnrgdwq.work', 'xakckpsovshuyxl.biz', 'yswyrxqu.work'])

    def test_csv_uses_registered_domains(self):
        Path('in.csv').write_text('Domains\nwww.google.co.uk\nA.b.example.com.au\n10.0.0.1\nprinter.local\n',
                                  encoding='utf-8')
        names = [name for name, _ in self.script.read_csv('in.csv')]
        self.assertEqual(self.script.registered_domains(names), {'google.co.uk', 'example.com.au'})

    def test_csv_without_header(self):
        Path('in.csv').write_text('jepntwjomiaq.su\n', encoding='utf-8')
        self.run_script(self.script, '-s', 'csv', '-i', 'in.csv', '-o', 'out.txt')
        self.assertEqual(Path('out.txt').read_text(encoding='utf-8'), 'jepntwjomiaq.su\n')

    def test_invalid_pcap(self):
        with self.assertRaisesRegex(SystemExit, 'cannot be read'):
            self.run_script(self.script, '-s', 'pcap', '-i', TOOLS_DIR / 'README.md', '-o', 'out.txt')

    def test_failing_clients_in_pcap(self):
        pcap = TOOLS_DIR / 'data' / 'capture_win11_dga_locky.pcap'
        self.run_script(self.script, '-s', 'pcap', '-i', pcap, '-o', 'out.txt', '-c', 'clients.json')
        client = json.loads(Path('clients.json').read_text(encoding='utf-8'))
        self.assertEqual(client['client'], 'fd2d:ab8c:225:0:46a:c1a7:8a4b:1942')
        self.assertEqual((client['failed_domains'], client['suspicious_domains']), (10, 10))

    def test_failing_clients_in_zeek_log(self):
        def lookup(client, query, rcode):
            return json.dumps({'id.orig_h': client, 'query': query, 'rcode': rcode})
        lines = [lookup('10.0.0.1', f'word{n}example.com', 3) for n in range(12)]
        # A wrong search suffix, reverse lookups, successful lookups and few failures are not reported
        lines += [lookup('10.0.0.2', f'host{n}.example.com', 3) for n in range(50)]
        lines += [lookup('10.0.0.3', f'{n}.1.0.10.in-addr.arpa', 3) for n in range(50)]
        lines += [lookup('10.0.0.4', f'word{n}example.com', 0) for n in range(50)]
        lines += [lookup('10.0.0.5', f'word{n}example.com', 3) for n in range(9)]
        lines += [json.dumps({'id.orig_h': '10.0.0.6', 'rcode': 3})]
        Path('dns.log').write_text('\n'.join(lines), encoding='utf-8')
        self.run_script(self.script, '-s', 'zeek', '-i', 'dns.log', '-o', 'out.txt', '-c', 'clients.json')
        clients = [json.loads(line) for line in Path('clients.json').read_text(encoding='utf-8').splitlines()]
        self.assertEqual([(c['client'], c['failed_domains']) for c in clients], [('10.0.0.1', 12)])

    def test_responses_quoted_in_icmp_errors_have_no_client(self):
        from scapy.all import DNS, DNSQR, ICMP, IP, UDP
        response = IP(src='8.8.8.8', dst='10.0.0.1') / UDP(sport=53, dport=5000) / DNS(
            qr=1, rcode=3, qd=DNSQR(qname='example.com'))
        error = IP(src='10.0.0.1', dst='8.8.8.8') / ICMP(type=3, code=3) / response
        self.assertEqual(self.script.get_failed_client(IP(bytes(response))), '10.0.0.1')
        self.assertIsNone(self.script.get_failed_client(IP(bytes(error))))


class IsolationForestTest(ScriptTestCase):
    script = load_script('bro-dns-iforest')

    @staticmethod
    def record(query, **fields):
        return {'id.resp_p': 53, 'query': query, 'qclass': 1, 'qtype': 1, **fields}

    def run_on(self, records, *args):
        Path('dns.log').write_text('\n'.join(json.dumps(r) for r in records), encoding='utf-8')
        return self.run_script(self.script, '-i', 'dns.log', *args)

    def test_failed_lookups_are_found(self):
        rng = random.Random(1)
        records = [self.record(rng.choice(['www.example.com', 'mail.example.org', 'cdn.example.net']),
                               rtt=rng.random() / 10, rcode=0, TTLs=[rng.choice([60.0, 300.0, 3600.0])])
                   for _ in range(500)]
        failed = [self.record(''.join(rng.choices('abcdefghijklmnopqrstuvwxyz', k=16)) + '.biz', rtt=0.02, rcode=3)
                  for _ in range(10)]
        self.run_on(records + failed)
        outliers = [json.loads(line) for line in Path('outliers.json').read_text(encoding='utf-8').splitlines()]
        self.assertEqual(sum(r['rcode'] == 3 for r in outliers), 10)
        self.assertLessEqual(len(outliers), 51)

        clusters = Path('kmeans-clusters.json').read_text(encoding='utf-8').splitlines()
        self.assertEqual(sum(not line.startswith('#') for line in clusters), len(outliers))

    def test_missing_fields(self):
        for fields in ({}, {'TTLs': []}, {'rtt': 0.1}):
            self.assertEqual(len(self.script.get_features(self.record('example.com', **fields))), 8)

    def test_only_local_names_are_ignored(self):
        self.assertFalse(self.script.is_relevant({'query': 'printer.local'}))
        self.assertFalse(self.script.is_relevant({}))
        self.assertTrue(self.script.is_relevant({'query': 'api.localbitcoins.com'}))

    def test_identical_and_single_records(self):
        for count in (1, 20):
            self.assertIn('Time elapsed', self.run_on([self.record('example.com', rcode=0)] * count))

    def test_invalid_log(self):
        Path('dns.log').write_text('this is not a log\n', encoding='utf-8')
        with self.assertRaisesRegex(SystemExit, 'line 1 is not valid'):
            self.run_script(self.script, '-i', 'dns.log')


class BeaconHuntTest(ScriptTestCase):
    script = load_script('beacon-hunt')

    def setUp(self):
        super().setUp()
        self.rng = random.Random(1)

    def times(self, interval, jitter=0.0, count=100):
        time, times = 1.7e9, []
        for _ in range(count):
            time += interval * self.rng.uniform(1 - jitter, 1)
            times.append(time)
        return times

    @staticmethod
    def record(time, client='10.0.0.1', destination='1.2.3.4', **fields):
        return {'ts': time, 'id.orig_h': client, 'id.resp_h': destination, 'id.resp_p': 443, 'proto': 'tcp', **fields}

    def run_on(self, records, *args):
        Path('conn.log').write_text('\n'.join(json.dumps(r) for r in records), encoding='utf-8')
        output = self.run_script(self.script, '-i', 'conn.log', '-o', 'out.json', *args)
        if not Path('out.json').exists():
            self.assertIn('no output file', output)
            return []
        return [json.loads(line) for line in Path('out.json').read_text(encoding='utf-8').splitlines()]

    def test_finds_only_the_beacon(self):
        beacon = [self.record(t, orig_bytes=100) for t in self.times(60, jitter=0.2)]
        rare = [self.record(t, destination='1.2.3.5') for t in self.times(60, count=19)]
        irregular, time = [], 1.7e9
        for _ in range(200):
            time += self.rng.expovariate(1 / 60)
            irregular.append(self.record(time, client='10.0.0.2'))
        records = beacon + rare + irregular
        self.rng.shuffle(records)
        result, = self.run_on(records)
        self.assertEqual((result['client'], result['destination'], result['port']), ('10.0.0.1', '1.2.3.4', 443))
        self.assertEqual((result['connections'], result['bytes_sent']), (100, 10000))
        self.assertEqual(result['clients_of_destination'], 2)
        self.assertAlmostEqual(result['interval_seconds'], 54, delta=3)
        self.assertGreater(result['score'], 0.9)

    def test_tolerates_jitter_missed_beacons_and_bursts(self):
        self.assertEqual(len(self.run_on([self.record(t) for t in self.times(60, jitter=0.5)])), 1)
        self.assertEqual(len(self.run_on([self.record(t) for t in self.times(60) if self.rng.random() > 0.2])), 1)
        bursts = [self.record(t + delay) for t in self.times(60) for delay in (0, 0.3, 0.6)]
        result, = self.run_on(bursts)
        self.assertEqual((result['interval_seconds'], result['connections']), (60, 300))

    def test_simultaneous_connections_are_not_a_beacon(self):
        self.assertEqual(self.run_on([self.record(1.7e9)] * 50), [])

    def test_internal_destinations(self):
        records = [self.record(t, destination='10.0.0.9') for t in self.times(60)]
        with self.assertRaisesRegex(SystemExit, 'relevant connections'):
            self.run_on(records)
        self.assertEqual(len(self.run_on(records, '--internal')), 1)

    def test_host_names(self):
        # With a proxy, the destination address is internal but the host is not
        for fields in ({'host': 'c2.example.com:8080'}, {'server_name': 'c2.example.com'}):
            result, = self.run_on([self.record(t, destination='10.0.0.9', **fields) for t in self.times(60)])
            self.assertEqual(result['destination'], 'c2.example.com')
            self.assertIsNone(result['bytes_sent'])

    def test_time_formats(self):
        for value in (1700000000.5, 1700000000500, '2023-11-14T22:13:20.500000Z'):
            self.assertEqual(self.script.parse_time(value), 1700000000.5)


class PcrHuntTest(ScriptTestCase):
    script = load_script('pcr-hunt')

    @staticmethod
    def record(sent, received, client='10.0.0.1', destination='1.2.3.4', **fields):
        return {'id.orig_h': client, 'id.resp_h': destination, 'id.resp_p': 443, 'proto': 'tcp',
                'orig_bytes': sent, 'resp_bytes': received, **fields}

    def run_on(self, records, *args, baseline=None):
        for name, content in (('conn.log', records), ('old.log', baseline or [])):
            Path(name).write_text('\n'.join(json.dumps(r) for r in content), encoding='utf-8')
        if baseline:
            args += ('-b', 'old.log')
        output = self.run_script(self.script, '-i', 'conn.log', '-o', 'out.json', *args)
        if not Path('out.json').exists():
            self.assertIn('no output file', output)
            return []
        return [json.loads(line) for line in Path('out.json').read_text(encoding='utf-8').splitlines()]

    def test_uploads(self):
        result, = self.run_on([
            self.record(15_000_000, 1_000_000), self.record(15_000_000, 1_000_000),
            self.record(5_000_000, 95_000_000, destination='1.2.3.5'),  # download
            self.record(9_000_000, 0, client='10.0.0.2'),  # small upload
            self.record(50_000_000, 0, destination='10.0.0.9')])  # internal
        self.assertEqual((result['type'], result['client'], result['destination']), ('upload', '10.0.0.1', '1.2.3.4'))
        self.assertEqual((result['pcr'], result['bytes_sent'], result['connections']), (0.875, 30_000_000, 2))
        self.assertEqual(result['clients_of_destination'], 2)

    def test_upload_distributed_among_destinations(self):
        result, = self.run_on([self.record(1_000_000, 10_000, destination=f'1.2.3.{n}') for n in range(1, 31)])
        self.assertEqual((result['type'], result['client'], result['bytes_sent']), ('client', '10.0.0.1', 30_000_000))

    def test_change_over_baseline(self):
        baseline = [self.record(1_000_000, 19_000_000), self.record(20_000_000, 20_000_000, client='10.0.0.2')]
        records = [self.record(20_000_000, 20_000_000), self.record(20_000_000, 20_000_000, client='10.0.0.2')]
        self.assertEqual(self.run_on(records), [])
        result, = self.run_on(records, baseline=baseline)
        self.assertEqual((result['type'], result['client']), ('change', '10.0.0.1'))
        self.assertEqual((result['pcr'], result['baseline_pcr']), (0, -0.9))

    def test_usual_uploads(self):
        backup = self.record(30_000_000, 0)
        new = self.record(20_000_000, 0, destination='1.2.3.5')
        results = self.run_on([backup, new], baseline=[backup])
        self.assertEqual([(r['destination'], r['baseline_bytes_sent']) for r in results],
                         [('1.2.3.4', 30_000_000), ('1.2.3.5', 0)])
        self.assertNotIn('baseline_bytes_sent', self.run_on([backup, new])[0])

    def test_wrong_sizes_and_missing_fields(self):
        records = [self.record(4_000_000_000, 500, orig_ip_bytes=900, resp_ip_bytes=900), self.record(None, None),
                   {'id.orig_h': '10.0.0.1', 'id.resp_h': '1.2.3.4', 'id.resp_p': 443, 'proto': 'tcp'}]
        self.assertEqual(self.run_on(records), [])

    def test_internal_destinations(self):
        records = [self.record(50_000_000, 0, destination='10.0.0.9')]
        with self.assertRaisesRegex(SystemExit, 'relevant connections'):
            self.run_on(records)
        self.assertEqual(len(self.run_on(records, '--internal')), 1)


class DnsTunnelHuntTest(ScriptTestCase):
    script = load_script('dns-tunnel-hunt')

    def setUp(self):
        super().setUp()
        self.rng = random.Random(1)

    def names(self, domain, length, count=150):
        return [''.join(self.rng.choices('0123456789abcdef', k=length)) + '.' + domain for _ in range(count)]

    def run_on(self, names, *args):
        Path('dns.log').write_text('\n'.join(json.dumps(
            {'id.orig_h': '10.0.0.1', 'query': name, 'qtype_name': 'TXT'}) for name in names), encoding='utf-8')
        output = self.run_script(self.script, '-s', 'zeek', '-i', 'dns.log', '-o', 'out.json', *args)
        found = Path('out.json').exists()
        return [json.loads(line) for line in Path('out.json').read_text(encoding='utf-8').splitlines()] if found else [], output

    def test_finds_only_the_tunnel(self):
        names = self.names('t.evil-site.ru', 40)
        others = (self.names('short-names.net', 8) + self.names('few-names.net', 40, count=99)
                  + ['a-very-long-but-repeated-name.example.org'] * 500 + ['example.org'] * 500
                  + [f'{n}.0.168.192.in-addr.arpa' for n in range(200)] + self.names('corp.local', 40))
        (result,), _ = self.run_on(names + names[:50] + others)
        self.assertEqual((result['client'], result['domain']), ('10.0.0.1', 'evil-site.ru'))
        self.assertEqual((result['subdomains'], result['lookups']), (150, 200))
        self.assertEqual((result['average_length'], result['total_length']), (42, 6300))
        self.assertEqual(result['record_types'], {'TXT': 200})

    def test_popular_domains(self):
        names = self.names('amazonaws.com', 40)
        results, output = self.run_on(names)
        self.assertEqual(results, [])
        self.assertIn('ignored, use --popular to include them: amazonaws.com', output)
        self.assertEqual(len(self.run_on(names, '--popular')[0]), 1)

    def test_random_case_does_not_create_subdomains(self):
        name = 'a-very-long-but-repeated-name.example.org'
        names = [''.join(self.rng.choice((c, c.upper())) for c in name) for _ in range(500)]
        self.assertEqual(self.run_on(names)[0], [])

    def test_pcap(self):
        from scapy.all import DNS, DNSQR, ICMP, IP, UDP, Ether, IPv6, wrpcap

        def packet(name, qr=0):
            dns = DNS(qr=qr, qd=DNSQR(qname=name, qtype='NULL'))
            return IP(src='10.0.0.1', dst='8.8.8.8') / UDP(sport=5000, dport=53) / dns
        names = self.names('evil-site.ru', 40)
        packets = [packet(name) for name in names]
        packets += [packet(name, qr=1) for name in names]
        packets += [IP(src='8.8.8.8', dst='10.0.0.1') / ICMP(type=3, code=3) / packet(name) for name in names]
        packets += [IPv6(src='2001:db8::1') / UDP(dport=53) / DNS(qd=DNSQR(qname='www.example.com'))]
        wrpcap('dns.pcap', [Ether(src='00:00:00:00:00:01', dst='00:00:00:00:00:02') / p for p in packets])
        self.run_script(self.script, '-s', 'pcap', '-i', 'dns.pcap', '-o', 'out.json')
        result = json.loads(Path('out.json').read_text(encoding='utf-8'))
        self.assertEqual((result['client'], result['subdomains'], result['lookups']), ('10.0.0.1', 150, 150))
        self.assertEqual(result['record_types'], {'NULL': 150})


if __name__ == '__main__':
    unittest.main()
