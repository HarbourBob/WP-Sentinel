"""Exercise Windows review selection and persistence with disposable scan data."""
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
ui = runpy.run_path(str(ROOT / 'sentinel-app.py'))


class BulkReviews(unittest.TestCase):
    def test_review(self):
        with tempfile.TemporaryDirectory() as work:
            run = Path(work) / 'site' / '20261215T100000Z-abcdef'
            run.mkdir(parents=True)
            paths = [f'photos/{i}.JPG' for i in range(24)] + ['photos/x.jpeg', 'fake.jpg.php',
                     'wp-content/uploads/2026/a.ZIP', 'private/b.zip', 'php_errorlog', 'dir/error.log',
                     'error_log', 'nohash.jpg', 'info.jpg']
            rows = [dict(location=p, source='file', rule='test', severity='review',
                         sha256=hashlib.sha256(p.encode()).hexdigest()) for p in paths]
            rows[-2].pop('sha256')
            rows[-1]['severity'] = 'info'
            report = dict(site_root='/test', checks={}, findings=rows)
            raw = json.dumps(report).encode()
            (run / 'report.json').write_bytes(raw)
            (run / 'EVIDENCE.json').write_text(json.dumps(dict(files={'report.json': hashlib.sha256(raw).hexdigest()})))
            root = ui['tk'].Tk()
            self.addCleanup(root.destroy)
            root.withdraw()
            w = ui['ReviewWindow'](SimpleNamespace(root=root), run)
            w.top.withdraw()
            for group, count in [('ZIPs in uploads', 1), ('Error logs', 3), ('JPEG images', 25)]:
                w.group.set(group)
                w.filter_rows()
                w.select_visible(False)
                root.update()
                self.assertEqual(len(w.tree.selection()), count)
            w.query.set('x.jpeg')
            self.assertFalse(w.tree.selection())
            self.assertEqual(len(w.tree.get_children()), 1)
            w.query.set('')
            w.select_visible(False)
            with patch.object(ui['simpledialog'], 'askstring', return_value='Checked originals') as prompt:
                w.mark()
                prompt.assert_called_once()
            records = ui['remote'].read_review_records(run.parent)
            self.assertEqual(len(records), 25)
            self.assertEqual({r['note'] for r in records}, {'Checked originals'})
            self.assertEqual((run / 'report.json').read_bytes(), raw)
            rows[0]['sha256'] = '0' * 64
            ui['remote'].apply_reviews(report, records)
            self.assertTrue(rows[0]['review_changed'])
            self.assertEqual(sum('review' in f for f in rows), 24)
            w.select_visible(True)
            with patch.object(ui['messagebox'], 'askyesno', return_value=True):
                w.withdraw()
            self.assertFalse(any(f.get('review') for f in w.rows.values()))
            w.select_visible(False)
            (run / 'report.json').write_bytes(raw + b' ')
            with patch.object(ui['messagebox'], 'showwarning') as warning:
                self.assertFalse(w.save_selected(w.selected(False), 'benign', 'Check'))
                warning.assert_called_once()
            self.assertEqual(len(ui['remote'].read_review_records(run.parent)), 50)


if __name__ == '__main__':
    unittest.main()
