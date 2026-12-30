"""Tests for the hunting scripts. Run them with: python -m unittest discover tests"""

import contextlib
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

    def test_log_not_in_json_format(self):
        Path('dns.log').write_text('#separator \\x09\n', encoding='utf-8')
        with self.assertRaisesRegex(SystemExit, 'JSON format'):
            self.run_script(self.script, '-i', 'dns.log')


if __name__ == '__main__':
    unittest.main()
