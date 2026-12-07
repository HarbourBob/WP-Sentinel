"""Build the standard distribution from verified release files, excluding all site data."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def build():
    subprocess.run([sys.executable, '-I', '-B', str(ROOT / 'verify-package.py')], check=True)
    manifest = json.loads((ROOT / 'package-manifest.json').read_text('utf-8'))
    names = [*manifest['files'], 'package-manifest.json', 'README.md', 'FEATURES.md',
             'tools/build_manifest.py', 'tools/build_windows.py', 'tools/build_source.py',
             'guide/Is-My-Website-Hacked.pdf']
    dist = ROOT / 'dist'
    dist.mkdir(exist_ok=True)
    output = dist / f"WP-Sentinel-{manifest['release']}.zip"
    # Create the file directly in dist so a Windows release inherits its readable ACL.
    with tempfile.NamedTemporaryFile(dir=dist, prefix='.wp-sentinel-', suffix='.tmp', delete=False) as handle:
        pending = Path(handle.name)
    try:
        with zipfile.ZipFile(pending, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            for name in sorted(names):
                archive.write(ROOT / name, 'wp-sentinel/' + name)
        with zipfile.ZipFile(pending) as archive:
            if archive.testzip() or len(archive.namelist()) != len(set(names)):
                raise ValueError('Incomplete source archive.')
        pending.replace(output)
    finally:
        pending.unlink(missing_ok=True)
    return output


if __name__ == '__main__':
    print(build())

