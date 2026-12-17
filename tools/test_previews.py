"""Offline Windows UI tests with a disposable evidence folder and simulated SSH."""
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ui = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'sentinel-app.py'))
remote = ui['remote']


class ReviewPreviews(unittest.TestCase):
    def test_history_and_preview(self):
        with tempfile.TemporaryDirectory() as work:
            evidence = Path(work).resolve()
            settings = dict(target='test@shared.example', root='/site', port='22', key='')
            args = evidence, settings['target'], settings['root']
            original = remote.site_directory(*args)
            run = original / '20261216T101010Z-abc123'
            run.mkdir(parents=True)
            data = b'first\n2\n3\n4\n5\n6\n7\n8\n9\npassword=hidden\nlast\n'
            finding = dict(source='file', location='wp-content/error_log', rule='example', severity='review',
                           sha256=hashlib.sha256(data).hexdigest())
            report = dict(findings=[finding], site_root='/site', checks={})
            (run / 'report.json').write_text(json.dumps(report))
            remote.seal(run, original, dict(host=settings['target'], root='/site'))
            exported = remote.review_list(run)
            folder = remote.label_site(*args, 'GRS')
            self.assertEqual(folder.name, 'GRS__' + original.name)
            self.assertEqual(folder, remote.site_directory(*args))
            self.assertNotEqual(folder, remote.site_directory(evidence, args[1], '/site2'))
            self.assertFalse(remote.verify_chain(folder)[0])
            run = folder / run.name
            self.assertEqual(remote.review_list_changes(run, exported), ([], 0))
            with self.assertRaises(ValueError):
                remote.label_site(*args, '../bad')
            for path in ['wp-config.php', 'a/.env', '../other.php', 'photo.jpg', 'secrets.txt']:
                self.assertFalse(remote.previewable(dict(finding, location=path)))
            self.assertTrue(remote.previewable(dict(finding, location='wp-content/index.php')))
            # Windows lacks POSIX dir_fd. Substitute a disposable file descriptor
            # for the host's open calls, leaving all hashing and excerpt logic intact.
            sample = evidence / 'sample'
            sample.write_bytes(data)
            def answer(host, argv, timeout):
                shim = """import os,sys
file=sys.argv.pop(1)
real=os.open
os.O_DIRECTORY=1
os.O_NOFOLLOW=os.O_NONBLOCK=0
os.open=lambda *a,**kw:real(file,os.O_RDONLY|os.O_BINARY)
"""
                return subprocess.run([sys.executable,'-I','-B','-c',shim+argv[4],str(sample),*argv[5:]],capture_output=True)
            with patch.object(remote.Host, 'answer', answer):
                root = ui['tk'].Tk()
                root.withdraw()
                self.addCleanup(root.destroy)
                w = ui['ReviewWindow'](SimpleNamespace(root=root), run, settings)
                w.top.withdraw()
                w.tree.selection_set('1')
                root.update()
                w.preview_button.invoke()
                end = time.monotonic()+8
                while w.preview_busy and time.monotonic()<end:
                    root.update()
                    time.sleep(.02)
                text = w.detail.get('1.0', 'end')
                self.assertIn('11  last', text)
                self.assertNotIn('first', text)
                self.assertNotIn('password=hidden', text)
                self.assertIn('sensitive information', text)
                sample.write_bytes(b'changed')
                with self.assertRaisesRegex(ValueError, 'changed'):
                    remote.file_preview(run, settings, 1, finding['sha256'])
            self.assertEqual(remote.label_site(*args,''),original)
            self.assertFalse(remote.verify_chain(original)[0])


if __name__ == '__main__':
    unittest.main()
