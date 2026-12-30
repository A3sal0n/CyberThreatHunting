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


class DamerauLevenshteinTest(ScriptTestCase):
    script = load_script('damerau_levenshtein_distance')

    def run_on(self, *domains):
        Path('in.txt').write_text('\n'.join(domains), encoding='utf-8')
        return self.run_script(self.script, '-t', 'domains', '-i', 'in.txt', '-o', 'out.txt')

    def test_finds_similar_domains(self):
        self.run_on('github.com', 'gooogle.com', 'FACEBOOOK.com', 'random123456789.com', '')
        results = {}
        for line in Path('out.txt').read_text(encoding='utf-8').splitlines():
            results.update(json.loads(line))
        self.assertEqual(set(results), {'gooogle.com', 'faceboook.com'})
        self.assertAlmostEqual(results['gooogle.com']['google.com'], 1 / 11)

    def test_length_filter_does_not_change_results(self):
        from pyxdameraulevenshtein import normalized_damerau_levenshtein_distance as distance
        from lib.damerau_levenshtein import DamerauLevenshtein
        from lib.domains import load_top_domains
        top = load_top_domains(2000)
        items = ['gooogle.com', 'gogle.com', 'yahooo.co', 'wikipedai.org', 'x.co', 'linkedin.com.br']
        expected = {i: {t: distance(i, t) for t in top if 0 < distance(i, t) < 0.2} for i in items if i not in top}
        actual = {}
        for entry in DamerauLevenshtein(items, top).calc_distance_domains():
            actual.update(entry)
        self.assertEqual(actual, {i: matches for i, matches in expected.items() if matches})

    def test_nothing_found(self):
        self.assertIn('no output file', self.run_on('github.com'))
        self.assertFalse(Path('out.txt').exists())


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
        self.assertEqual(self.script.get_csv_domains('in.csv'), {'google.co.uk', 'example.com.au'})

    def test_csv_without_header(self):
        Path('in.csv').write_text('jepntwjomiaq.su\n', encoding='utf-8')
        self.run_script(self.script, '-s', 'csv', '-i', 'in.csv', '-o', 'out.txt')
        self.assertEqual(Path('out.txt').read_text(encoding='utf-8'), 'jepntwjomiaq.su\n')

    def test_invalid_pcap(self):
        with self.assertRaisesRegex(SystemExit, 'cannot be read'):
            self.run_script(self.script, '-s', 'pcap', '-i', TOOLS_DIR / 'README.md', '-o', 'out.txt')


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
