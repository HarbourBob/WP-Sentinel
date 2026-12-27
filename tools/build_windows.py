"""Build the x64 MSI or pass --portable for a standalone Windows ZIP."""
import argparse
import os
from pathlib import Path
import re
import shutil
import sys
import subprocess
import tempfile
import uuid
import zipfile

if sys.platform != 'win32' or sys.version_info[:2] != (3, 12) or 'AMD64' not in sys.version:
    raise SystemExit('Build with Windows x64 CPython 3.12, including Tcl/Tk.')

ROOT = Path(__file__).resolve().parents[1]
PYTHON = Path(sys.base_prefix)
UPGRADE_CODE = '{F62D9F30-968B-4EEA-BB89-D58EE0EC8368}'
# Only distribution files may enter the MSI. This tree can also contain real site data.
APP_FILES = (
    'sentinel-app.py', 'sentinel-remote.py', 'sentinel.py', 'rules.json',
    'file_changes.py', 'monitoring.py', 'timeline.py', 'vulns.py', 'checklist.py',
    'persistence.py', 'discover.py', 'manage.py', 'quarantine.py', 'batch.py',
    'replace.py', 'dbfix.py', 'database.php', 'db-fix.php', 'db-content.php',
    'db-content.py', 'routine.py', 'sentinelctl.py', 'changes.py', 'verify-package.py',
    'package-manifest.json', 'desktop_tools.py',
)


def signer(path):
    """Require a valid Authenticode signature and return its signer subject."""
    script = (r"Import-Module ($PSHOME + '\Modules\Microsoft.PowerShell.Security') -ErrorAction Stop; "
              "$s = Get-AuthenticodeSignature -LiteralPath $env:WPS_CHECK; "
              "if ($s.Status -eq 'Valid') { $s.SignerCertificate.Subject } "
              "else { throw $s.StatusMessage }")
    result = subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command', script],
                            capture_output=True, text=True, env={**os.environ, 'WPS_CHECK': str(path)})
    if result.returncode:
        raise SystemExit(result.stderr or 'PowerShell signature check failed')
    return result.stdout.strip()


def check_runtime():
    # Ship only python.org binaries. A Python bundled with another product (for
    # example a coding tool's private runtime) is signed by that vendor and may
    # carry its own patches, such as a custom certificate policy.
    for name in ('python.exe', 'pythonw.exe', 'python312.dll'):
        subject = signer(PYTHON / name)
        if 'Python Software Foundation' not in subject:
            raise SystemExit(f'{PYTHON / name} is signed by {subject or "nobody"}, not the '
                             'Python Software Foundation. Build with the python.org 3.12 x64 installer.')


def sign(path):
    """Authenticode-sign the MSI when signing is configured; otherwise warn.

    Azure Trusted Signing: set WPS_SIGN_DLIB (Azure.CodeSigning.Dlib.dll) and
    WPS_SIGN_METADATA (metadata.json with Endpoint, CodeSigningAccountName,
    CertificateProfileName). Certificate on a token or in the store: set
    WPS_SIGN_THUMBPRINT. WPS_SIGNTOOL overrides the signtool.exe path.
    """
    dlib, metadata = os.environ.get('WPS_SIGN_DLIB'), os.environ.get('WPS_SIGN_METADATA')
    thumbprint = os.environ.get('WPS_SIGN_THUMBPRINT')
    if not (dlib and metadata) and not thumbprint:
        print('WARNING: unsigned build. SmartScreen will block it on download.', file=sys.stderr)
        return
    signtool = os.environ.get('WPS_SIGNTOOL') or shutil.which('signtool')
    if not signtool:
        kits = sorted(Path(os.environ.get('ProgramFiles(x86)', r'C:\Program Files (x86)'),
                           'Windows Kits/10/bin').glob('*/x64/signtool.exe'))
        signtool = str(kits[-1]) if kits else None
    if not signtool:
        raise SystemExit('signtool.exe not found: install the Windows SDK or set WPS_SIGNTOOL.')
    command = [signtool, 'sign', '/v', '/fd', 'SHA256', '/td', 'SHA256',
               '/d', 'WP Sentinel']
    if dlib and metadata:
        command += ['/tr', 'http://timestamp.acs.microsoft.com', '/dlib', dlib, '/dmdf', metadata]
    else:
        command += ['/tr', 'http://timestamp.digicert.com', '/sha1', thumbprint]
    subprocess.run(command + [str(path)], check=True)
    subprocess.run([signtool, 'verify', '/pa', str(path)], check=True)


def payload(temp):
    for name in APP_FILES:
        yield Path(name), ROOT / name
    for path in sorted((ROOT / 'documentation').glob('*.txt')):
        yield Path('documentation', path.name), path
    runtime = Path('runtime')
    for name in ('python.exe', 'pythonw.exe', 'python3.dll', 'python312.dll',
                 'vcruntime140.dll', 'vcruntime140_1.dll', 'LICENSE.txt'):
        yield runtime / name, PYTHON / name
    for path in sorted((PYTHON / 'DLLs').iterdir()):
        if path.suffix in ('.dll', '.pyd') and '_test' not in path.stem:
            yield runtime / 'DLLs' / path.name, path
    for folder in ('tcl8', 'tcl8.6', 'tk8.6'):
        base = PYTHON / 'tcl' / folder
        if not base.is_dir():
            raise ValueError(f'Missing Tcl/Tk folder: {base}')
        for path in sorted(base.rglob('*')):
            if path.is_file():
                yield runtime / path.relative_to(PYTHON), path

    # A private search path keeps user and build-machine packages out of the app.
    config = temp / 'python312._pth'
    config.write_text('Lib\npython312.zip\nDLLs\n.\n', encoding='ascii')
    yield runtime / config.name, config
    # Some distributions load a certificate policy relative to ssl.__file__.
    # Keep the module and its data on disk so zipimport does not invent a nonexistent path.
    ssl_module = PYTHON / 'Lib/ssl.py'
    yield runtime / 'Lib/ssl.py', ssl_module
    policy = ssl_module.with_name('codex-rejected-cas.pem')
    if policy.name in ssl_module.read_text('utf-8'):
        if not policy.is_file():
            raise ValueError('Missing certificate policy required by the build Python: ' + policy.name)
        yield runtime / 'Lib' / policy.name, policy
    archive = temp / 'python312.zip'
    excluded = {'__pycache__', 'site-packages', 'test', 'tests', 'ensurepip', 'idlelib',
                'venv', 'turtledemo', 'msilib', 'lib2to3'}
    with zipfile.ZipFile(archive, 'w', zipfile.ZIP_STORED) as library:
        for folder, dirs, files in os.walk(PYTHON / 'Lib'):
            dirs[:] = sorted(set(dirs) - excluded)
            for name in sorted(files):
                if name.endswith('.py'):
                    path = Path(folder, name)
                    if path != PYTHON / 'Lib/ssl.py':
                        library.write(path, path.relative_to(PYTHON / 'Lib'))
    yield runtime / archive.name, archive


def portable(temp):
    guide = ROOT / 'dist' / 'Is-My-Website-Hacked-Windows-Portable-0.26.15.pdf'
    guide_name = 'Windows User Guide.pdf'
    if not guide.is_file():
        raise FileNotFoundError(f'Missing Windows User Guide: {guide}')
    subprocess.run([sys.executable, '-I', '-B', str(ROOT / 'verify-package.py')], check=True)
    release = re.search(r"^VERSION = '([^']+)'", (ROOT / 'sentinel.py').read_text('utf-8'), re.M)[1]
    output = ROOT / 'dist' / f'WP-Sentinel-{release}-windows-x64-portable.zip'
    output.parent.mkdir(exist_ok=True)
    launcher = r'''@echo off
setlocal DisableDelayedExpansion
if not exist "%~dp0app\runtime\pythonw.exe" goto missing
if not exist "%~dp0app\sentinel-app.py" goto missing
start "" /D "%~dp0app" "%~dp0app\runtime\pythonw.exe" -I -B "%~dp0app\sentinel-app.py"
if not errorlevel 1 exit /b 0
:missing
echo Could not start WP Sentinel. Extract the entire ZIP and keep the app folder beside this launcher.
pause
exit /b 1
'''
    with zipfile.ZipFile(temp / output.name, 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('Start WP Sentinel.bat', launcher.replace('\n', '\r\n'))
        archive.write(guide, guide_name)
        archive.writestr('Read me.txt', 'Extract all files, then double-click Start WP Sentinel.bat.\r\n'
                         'Open Windows User Guide.pdf here or choose About > User Guide (PDF) in the app.\r\n'
                         'Python is included. Remote scans need Windows OpenSSH Client.\r\n'
                         'See app\\documentation\\APP.txt for instructions. Settings and evidence\r\n'
                         'are stored in your Windows user profile. Keep this folder in place if you schedule scans.\r\n')
        for dest, source in payload(temp):
            archive.write(source, 'app/' + dest.as_posix())
    with zipfile.ZipFile(temp / output.name) as archive:
        if archive.testzip():
            raise ValueError('Corrupt portable ZIP')
        archive.extractall(temp / 'Portable test')
    app = temp / 'Portable test/app'
    if (app.parent / guide_name).read_bytes() != guide.read_bytes():
        raise ValueError('Packaged Windows User Guide does not match the original')
    python = app / 'runtime/python.exe'
    subprocess.run([str(python), '-I', '-B', 'verify-package.py'], cwd=app, check=True)
    subprocess.run([str(python), '-I', '-B', '-c',
                    'import runpy, ssl; ssl.create_default_context(); runpy.run_path("sentinel-app.py")'],
                   cwd=app, check=True)
    return publish(temp, output.name)


def build(temp):
    import msilib as msi
    from msilib import schema, sequence
    release = re.search(r"^VERSION = '([^']+)'", (ROOT / 'sentinel.py').read_text('utf-8'), re.M)[1]
    major, minor, patch, rc = re.fullmatch(r'(\d+)\.(\d+)\.(\d+)(?:-rc(\d+))?', release).groups()
    # Windows Installer accepts three numeric fields. Same-version replacement also permits RC-to-final upgrades.
    version = f'{major}.{minor}.{patch}'
    name = f'WP-Sentinel-{release}-windows-x64.msi'
    db = msi.init_database(str(temp / name), schema, 'WP Sentinel', msi.gen_uuid(), version, 'WP Sentinel')
    summary = db.GetSummaryInformation(1)
    summary.SetProperty(msi.PID_WORDCOUNT, 10)  # compressed, per-user, limited privileges
    summary.Persist()
    msi.add_data(db, 'Property', [('UpgradeCode', UPGRADE_CODE), ('ARPNOMODIFY', '1'),
                                  ('SecureCustomProperties', 'PREVIOUS;NEWER')])
    msi.add_data(db, 'Upgrade', [
        (UPGRADE_CODE, None, version, None, 512, None, 'PREVIOUS'),  # include same version
        (UPGRADE_CODE, version, None, None, 2, None, 'NEWER'),       # detect only
    ])
    msi.add_data(db, 'LaunchCondition', [('Installed OR NOT NEWER', 'A newer WP Sentinel is installed.')])
    for table in sequence.tables:
        rows = []
        for action, condition, order in getattr(sequence, table):
            if action in ('ExitDialog', 'FatalError', 'UserExit'):
                continue
            if action == 'RemoveExistingProducts':
                order = 1510  # inside the installation transaction, before replacing files
            if action == 'LaunchConditions':
                order = 300  # after FindRelatedProducts
            rows.append((action, condition, order))
        msi.add_data(db, table, rows)
    cab = msi.CAB('sentinel.cab')
    root = msi.Directory(db, cab, None, '', 'TARGETDIR', 'SourceDir')
    local = msi.Directory(db, cab, root, '', 'LocalAppDataFolder', '.')
    programs = msi.Directory(db, cab, local, '', 'UserPrograms', 'Programs')
    app = msi.Directory(db, cab, programs, '', 'INSTALLDIR', 'WPSENT~1|WP Sentinel')
    msi.Directory(db, cab, root, '', 'ProgramMenuFolder', '.')
    feature = msi.Feature(db, 'Desktop', 'WP Sentinel', None, 1)
    feature.set_current()
    folders = {Path('.'): app}

    def directory(path):
        if path not in folders:
            parent = directory(path.parent)
            folders[path] = msi.Directory(db, cab, parent, '', f'Dir{len(folders)}',
                                          parent.make_short(path.name) + '|' + path.name)
        return folders[path]

    files = {}
    for dest, source in payload(temp):
        if dest.parts[0] == 'runtime':
            copy = temp / 'smoke' / dest
            copy.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, copy)
        folder = directory(dest.parent)
        component = 'DesktopApp' if dest == Path('sentinel-app.py') else f'File{len(files)}'
        guid = uuid.uuid5(uuid.UUID(UPGRADE_CODE.strip('{}')), dest.as_posix())
        folder.start_component(component, feature, 0, dest.name, '{' + str(guid) + '}')
        files[dest] = folder.add_file(dest.name, str(source))
    isolated = temp / 'smoke' / 'runtime/python.exe'
    subprocess.run([str(isolated), '-I', '-B', '-c',
                    'import ssl, urllib.request; c=ssl.create_default_context(); '
                    'assert c.check_hostname and c.verify_mode == ssl.CERT_REQUIRED; '
                    'urllib.request.HTTPSHandler(context=c)'], check=True, cwd=isolated.parent)
    window_python = files[Path('runtime/pythonw.exe')]
    window_args = '-I -B "[#' + files[Path('sentinel-app.py')] + ']"'
    msi.add_data(db, 'Shortcut', [
        ('StartShortcut', 'ProgramMenuFolder', 'WPSENT~1|WP Sentinel', 'DesktopApp',
         '[#' + window_python + ']', window_args,
         'Scan and recover WordPress sites over SSH', None, None, None, 1, 'INSTALLDIR'),
    ])
    # Launch in the interactive user's session after ExecuteAction succeeds.
    # The UI session has directory paths but not the execute session's file states.
    # Type 34 uses INSTALLDIR as the working directory. Async + Continue frees setup.
    msi.add_data(db, 'CustomAction', [
        ('OpenWPSentinel', 34 | 128 | 64, 'INSTALLDIR',
         r'"[INSTALLDIR]runtime\pythonw.exe" -I -B "[INSTALLDIR]sentinel-app.py"'),
    ])
    msi.add_data(db, 'InstallUISequence', [
        ('OpenWPSentinel', 'UILevel = 5 AND NOT Installed AND NOT REMOVE AND NOT REINSTALL', 1400),
    ])
    cab.commit(db)
    # Close the database before publishing the completed file.
    del summary, folders, app, programs, local, root, folder, db
    sign(temp / name)
    return publish(temp, name)


def publish(temp, name):
    output = ROOT / 'dist' / name
    output.parent.mkdir(exist_ok=True)
    # A file moved out of TemporaryDirectory retains that private directory's ACL.
    # Create the distributable in dist so it inherits the project's normal permissions.
    pending = output.with_suffix(f'.{uuid.uuid4().hex}.tmp')
    try:
        with (temp / name).open('rb') as source, pending.open('xb') as target:
            shutil.copyfileobj(source, target)
        os.replace(pending, output)
    finally:
        pending.unlink(missing_ok=True)
    return output


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--portable', action='store_true')
    args = parser.parse_args()
    check_runtime()
    with tempfile.TemporaryDirectory(dir=ROOT) as work:
        print((portable if args.portable else build)(Path(work)))
