"""Offline regression test for the Windows scan and review workflow."""
import json
import runpy
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import manage
import batch
import replace
import sentinel


class UnverifiedTest(unittest.TestCase):
    def test_empty_quarantine_tree(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve() / 'site'
            (root / 'wp-includes').mkdir(parents=True)
            for kind in ('plugins', 'themes'):
                (root / 'wp-content' / kind / 'custom/assets/css').mkdir(parents=True)

            def rescan(name, *options):
                out = root.parent / name
                subprocess.run([sys.executable, '-I', '-B', str(ROOT / 'sentinel.py'),
                                '--root', str(root), '--output', str(out), '--plugins', '--themes',
                                '--file-inventory', *options], stdout=subprocess.DEVNULL)
                return json.loads((out / 'report.json').read_bytes())

            empty = rescan('empty')
            for kind in ('plugins', 'themes'):
                self.assertEqual(empty['software'][kind], [])
                self.assertEqual(empty['checks'][kind], [])
            self.assertFalse([f for f in empty['findings'] if f['source'] == 'software'])
            for kind in ('plugins', 'themes'):
                (root / 'wp-content' / kind / 'custom/assets/css/.hidden').write_bytes(b'')
            restored = rescan('restored')
            self.assertEqual({f['rule'] for f in restored['findings'] if f['source'] == 'software'},
                             {'unverified-plugin', 'unverified-theme'})
            partial = rescan('partial', '--separate-site', 'wp-content/plugins/custom/assets')
            item = next(f for f in partial['findings'] if f['rule'] == 'unverified-plugin')
            self.assertFalse(manage.reviewable(item))

    def test_scan_and_review(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve() / 'site'
            (root / 'wp-includes').mkdir(parents=True)
            plugins = root / 'wp-content/plugins'
            theme = root / 'wp-content/themes/custom'
            theme.mkdir(parents=True)
            (theme / 'style.css').write_text('/* Custom */')
            plugin = plugins / 'custom'
            plugin.mkdir(parents=True)
            (plugin / 'main.php').write_text('<?php')
            (plugins / 'index.php').write_text('<?php')

            def scan(name):
                out = Path(work) / name
                result = subprocess.run([sys.executable, '-I', '-B', str(ROOT / 'sentinel.py'),
                                         '--root', str(root), '--output', str(out),
                                         '--plugins', '--themes', '--file-inventory'])
                self.assertEqual(result.returncode, 3)
                report = json.loads((out / 'report.json').read_bytes())
                rows = [f for f in report['findings'] if f['source'] == 'software']
                self.assertEqual([f['rule'] for f in rows], ['unverified-plugin', 'unverified-theme'])
                for row in rows:
                    self.assertEqual(row['severity'], 'review')
                    self.assertIn(row['location'], (out / 'report.html').read_text('utf-8'))
                    self.assertNotIn('quarantine', sentinel.finding_commands(row, 1, 'report.json', None))
                return rows, report['checks'], json.loads((out / 'file-inventory.json').read_bytes())

            rows, checks, inventory = scan('first')
            self.assertTrue(all(map(manage.reviewable, rows)))
            remote = runpy.run_path(str(ROOT / 'sentinel-remote.py'))
            run = Path(work) / 'first'
            report = json.loads((run / 'report.json').read_bytes())
            ordinary = Path(work) / 'ordinary'
            batch.make_plan(run / 'report.json', root, None, ordinary, priority='review')
            self.assertFalse(batch.load_plan(ordinary / 'plan.txt', root)[1])
            self.assertNotIn('database finding', (ordinary / 'skipped.txt').read_text())
            for n, row in enumerate(rows):
                selected = remote['component_report'](run, report, [], row['location'])
                source = Path(work) / 'selection.json'
                source.write_text(json.dumps(selected))
                folder = Path(work) / f'plan{n}'
                batch.make_plan(source, root, None, folder, priority='review')
                plan = folder / 'plan.txt'
                store = Path(work) / 'quarantine-store'
                preview = batch.apply_plan(root, store, plan)
                self.assertEqual(preview['ready'], 1)
                path = root / selected['findings'][0]['location']
                self.assertTrue(path.is_relative_to(root / row['location']))
                original = path.read_bytes()
                batch.apply_plan(root, store, plan, True, preview['plan_sha256'])
                self.assertFalse(path.exists())
                event = batch.read_receipt(plan)[0]
                finding = dict(source='file', location=event['path'], rule='quarantined', severity='review',
                               quarantine_id=event['id'], original_sha256=event['sha256'])
                source.write_text(json.dumps(dict(report, findings=[finding])))
                archive = Path(work) / f'custom{n}.zip'
                with zipfile.ZipFile(archive, 'w') as z:
                    z.writestr('custom/' + path.name, b'clean')
                    z.writestr('custom/extra.txt', b'unrelated')
                refs = [('plugin' if n == 0 else 'theme') + ':custom=' + str(archive)]
                clean = Path(work) / f'clean{n}'
                self.assertEqual(replace.make_plan(source, root, None, clean, refs)['to_put_back'], 1)
                cp = clean / 'plan.txt'
                checked = replace.apply_plan(root, store, cp)
                self.assertEqual(checked['ready'], 1)
                result = replace.apply_plan(root, store, cp, True, checked['plan_sha256'])
                self.assertEqual(result['replaced'], 1, result)
                self.assertEqual(path.read_bytes(), b'clean')
                self.assertFalse((path.parent / 'extra.txt').exists())
                self.assertFalse(replace.make_plan(source, root, None, Path(work) / f'repeat{n}', refs)['files_in_plan'])
                replace.undo_plan(root, store, cp, True, checked['plan_sha256'])
                self.assertFalse(path.exists())
                undo = batch.restore_plan(root, store, plan)
                result = batch.restore_plan(root, store, plan, True, undo['plan_sha256'])
                self.assertTrue(path.exists(), result)
                self.assertEqual(path.read_bytes(), original)
            inventory['entries']['wp-content/plugins/custom/main.php']['status'] = 'unreadable-or-changed'
            partial = sentinel.unverified_findings(checks, inventory)
            self.assertFalse(manage.reviewable(partial[0]))
            self.assertTrue(manage.reviewable(partial[1]))
            record = dict(finding_key=manage.finding_key(rows[0]), decision='benign',
                          created_utc='2026-01-01', sha256=rows[0]['sha256'])
            self.assertTrue(manage.review_status(rows[0], [record]).startswith('Reviewed'))
            with self.assertRaisesRegex(ValueError, 'marked safe'):
                remote['component_report'](run, report, [record], rows[0]['location'])
            (plugin / 'main.php').write_text('<?php // changed')
            updated, _, _ = scan('second')
            self.assertTrue(manage.review_status(updated[0], [record]).startswith('Changed'))
            self.assertEqual(updated[1], rows[1])


if __name__ == '__main__':
    unittest.main()
