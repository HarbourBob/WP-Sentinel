"""Offline scanner and Tk progress checks. No host or WordPress credentials needed."""
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
import json
import contextlib
import io
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ui = runpy.run_path(str(ROOT / 'sentinel-app.py'))


class ProgressTests(unittest.TestCase):
    def test_outcomes(self):
        scanner = ui['sentinel']
        monitoring = ui['remote'].load_module('monitoring')
        with tempfile.TemporaryDirectory() as work:
            site = Path(work) / 'site'
            (site / 'wp-includes').mkdir(parents=True)
            (site / 'wp-includes/version.php').write_text("<?php\n$wp_version = '7.2';")
            plugins = site / 'wp-content/plugins'
            themes = site / 'wp-content/themes'
            plugins.mkdir(parents=True)
            themes.mkdir()
            (plugins / 'index.php').write_text('<?php // Silence is golden.')
            for code, expected, label in [(0, 0, 'successfully'), (404, 0, 'unverified software'), (503, 3, 'incomplete checks')]:
                if code == 404:
                    (plugins / 'custom').mkdir()
                    (plugins / 'custom/main.php').write_text('<?php\nPlugin Name: Custom\nVersion: 1.0')
                    (themes / 'private').mkdir()
                    (themes / 'private/style.css').write_text('Version: 1.0')
                out = Path(work) / str(code)
                argv = ['sentinel.py', '--root', str(site), '--output', str(out), '--plugins', '--themes', '--file-inventory']
                with patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()), patch.object(
                        scanner.urllib.request, 'urlopen', side_effect=HTTPError('https://example.org', code, '', {}, None)):
                    self.assertEqual(scanner.main(), expected)
                report = json.loads((out / 'report.json').read_bytes())
                inventory = json.loads((out / 'file-inventory.json').read_bytes())
                self.assertIn('wp-content/plugins/index.php', inventory['entries'])
                self.assertFalse(any(r['plugin'] == 'index.php' for r in report['checks']['plugins']))
                self.assertEqual(bool(monitoring.failed_checks(report)), code == 503)
                self.panel.begin(argv)
                if code:
                    self.assertEqual(len([f for f in report['findings'] if f['source'] == 'software']), 2)
                    self.panel.consume('WPS-PROGRESS unverified 0 0')
                self.panel.finish(expected)
                self.assertIn(label, self.panel.activity['text'])

    def setUp(self):
        self.root = ui['tk'].Tk()
        self.root.withdraw()
        self.addCleanup(self.root.destroy)
        self.app = ui['App'](self.root)
        self.panel = self.app.progress

    def test_stream(self):
        with tempfile.TemporaryDirectory() as work:
            site = Path(work) / 'site'
            (site / 'wp-includes').mkdir(parents=True)
            for i in range(105):
                (site / 'wp-includes' / f'{i}.txt').write_text('fixture')
            for kind in ('plugins', 'themes'):
                folder = site / 'wp-content' / kind
                (folder / 'empty').mkdir(parents=True)
                (folder / 'private').mkdir()
                (folder / 'private' / 'readme.txt').write_text('custom')
                (folder / 'index.php').write_text('<?php')
            args = ['--root', str(site), '--output', str(Path(work) / 'out'),
                    '--file-inventory', '--progress', '--plugins', '--themes', '--persistence']
            scan = subprocess.run([sys.executable, '-I', '-B', str(ROOT / 'sentinel.py'), *args],
                                  capture_output=True, text=True)
            self.assertEqual(scan.returncode, 3, scan.stderr)
            self.assertIn('WPS-PROGRESS files 100 0', scan.stdout)
            self.panel.begin(args)
            self.assertNotIn('database', self.panel.plan)
            self.assertNotIn('core', self.panel.plan)
            for line in scan.stdout.splitlines(True):
                self.app.lines.put(('line', line))
            self.app.pump()
            self.assertEqual(self.panel.counts, dict(files='109', plugins='1 of 1', themes='1 of 1'))
            log = self.app.output.get('1.0', 'end')
            self.assertIn('109 files inspected', log)
            self.assertNotIn('WPS-PROGRESS', log)
            self.panel.finish(3)
            self.assertIn('incomplete', self.panel.activity['text'])

    def test_stages(self):
        p = self.panel
        p.begin(['--core', '--db-from-wp-config'])
        self.assertTrue(p.unknown)
        for stage in ('prepare', 'files', 'core', 'database', 'report', 'transfer', 'timeline', 'vulnerabilities', 'seal'):
            before = p.value
            p.consume(f'WPS-PROGRESS {stage} 0 0')
            self.assertGreaterEqual(p.value, before)
            if stage == 'core':
                p.consume('WPS-PROGRESS core 50 100')
                self.assertFalse(p.unknown)
        self.assertLess(p.value, 100)
        p.started -= 62
        p.finish(0)
        self.assertEqual(p.value, 100)
        self.assertIn('00:01:02', p.elapsed['text'])
        self.assertFalse(p.active)
        for code, state in [(2, 'failed'), (1, 'stopped'), (0, 'incomplete')]:
            p.begin([])
            self.assertEqual(p.counts, {})
            p.cancelled = code == 1
            if code == 0:
                p.consume('WPS-PROGRESS partial 0 0')
            p.finish(code)
            self.assertIn(state, p.activity['text'])
            self.assertEqual(p.value == 100, code == 0)


if __name__ == '__main__':
    unittest.main()
