"""Local settings, daily scans and opening a report in the user's browser."""
import base64
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import sys
import webbrowser


def save_json(path, settings):
    path = Path(path)
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent,
                                     prefix='.sentinel-', delete=False) as stream:
        tmp = Path(stream.name)
    try:
        tmp.write_text(json.dumps(settings, indent=2) + '\n', encoding='utf-8')
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def browser_open(page):
    uri = page.resolve().as_uri()
    if os.name == 'nt':
        # Resolve the user's HTTPS handler, independent of the .html file association.
        from ctypes import wintypes
        query = ctypes.WinDLL('shlwapi').AssocQueryStringW
        query.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR,
                          wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
        size = wintypes.DWORD(32768)
        exe = ctypes.create_unicode_buffer(size.value)
        if query(0x1000, 2, 'https', 'open', exe, ctypes.byref(size)) == 0 and Path(exe.value).is_file():
            subprocess.Popen([exe.value, uri])
            return True
        return False
    if sys.platform == 'darwin':
        query = ("ObjC.import('AppKit'); ObjC.unwrap($.NSWorkspace.sharedWorkspace."
                 "URLForApplicationToOpenURL($.NSURL.URLWithString('https://example.org')).path)")
        found = subprocess.run(['/usr/bin/osascript', '-l', 'JavaScript', '-e', query],
                               capture_output=True, text=True, timeout=8)
        if found.returncode == 0 and found.stdout.strip():
            return subprocess.run(['/usr/bin/open', '-a', found.stdout.strip(), uri]).returncode == 0
    elif shutil.which('xdg-settings') and shutil.which('gio'):
        found = subprocess.run(['xdg-settings', 'get', 'default-web-browser'], capture_output=True, text=True, timeout=8)
        name = found.stdout.strip()
        if found.returncode == 0 and re.fullmatch(r'[\w.-]+\.desktop', name):
            roots = [os.getenv('XDG_DATA_HOME') or str(Path.home() / '.local/share'),
                     *(os.getenv('XDG_DATA_DIRS') or '/usr/local/share:/usr/share').split(':')]
            for root in roots:
                entry = Path(root) / 'applications' / name
                if entry.is_file():
                    return subprocess.run(['gio', 'launch', str(entry), uri]).returncode == 0
    return webbrowser.open_new_tab(uri)


def windows_task(name, clock, command):
    # Pass data separately from the fixed PowerShell program, including paths with quotes or spaces.
    if clock:
        action = """
$a = New-ScheduledTaskAction -Execute $c.exe -Argument $c.args
$t = New-ScheduledTaskTrigger -Daily -At ([datetime]::ParseExact($c.clock,'HH:mm',$null))
$s = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $c.name -Action $a -Trigger $t -Settings $s -User ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name) -Force | Out-Null
"""
    else:
        action = "Unregister-ScheduledTask -TaskName $c.name -Confirm:$false"
    data = dict(name=name, clock=clock, exe=command[0] if command else '',
                args=subprocess.list2cmdline(command[1:]))
    payload = base64.b64encode(json.dumps(data).encode()).decode()
    script = ("$ErrorActionPreference='Stop'; $c=[Text.Encoding]::UTF8.GetString("
              "[Convert]::FromBase64String([Console]::ReadLine())) | ConvertFrom-Json\n" + action)
    powershell = Path(os.environ['SystemRoot']) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
    run = subprocess.run([str(powershell), '-NoProfile', '-NonInteractive', '-Command', script],
                         input=payload + '\n', capture_output=True, text=True, errors='replace',
                         creationflags=subprocess.CREATE_NO_WINDOW, timeout=45)
    if run.returncode:
        raise ValueError(run.stderr.strip() or 'Windows Task Scheduler could not update this task.')


def task_name(target, site_root):
    return 'WP-Sentinel-' + hashlib.sha256((target + '\n' + site_root).encode()).hexdigest()[:20]


def daily_schedule(target, site_root, clock, command=()):
    """Install or remove only this site's task in the current user's scheduler."""
    if clock is not None and not re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d', clock):
        raise ValueError('Enter local time as HH:MM, for example 03:00.')
    name = task_name(target, site_root)
    if os.name == 'nt':
        windows_task(name, clock, command)
        return
    cron = shutil.which('crontab')
    if not cron:
        raise ValueError('The crontab command is required to schedule scans on this computer.')
    env = dict(os.environ, LC_ALL='C')
    def current():
        result = subprocess.run([cron, '-l'], env=env, capture_output=True, text=True, timeout=15)
        if result.returncode and not (result.returncode == 1 and 'no crontab for' in result.stderr.lower()):
            raise ValueError(result.stderr.strip() or 'Could not read your current schedule.')
        return result.stdout
    previous = current()
    marker = ' # ' + name
    lines = [line for line in previous.splitlines() if not line.endswith(marker)]
    if clock:
        if any(re.search(r'[\r\n%]', arg) for arg in command):
            raise ValueError('Cron cannot use these paths. Choose paths without newlines or percent signs.')
        hour, minute = map(int, clock.split(':'))
        # cron does not provide a login environment. Keep the current agent socket if present.
        agent = os.environ.get('SSH_AUTH_SOCK', '')
        if agent and not re.search(r'[\r\n%]', agent):
            command = ['env', 'SSH_AUTH_SOCK=' + agent, *command]
        lines.append(f'{minute} {hour} * * * ' + shlex.join(command) + marker)
    if lines == previous.splitlines():
        return
    if current() != previous:
        raise ValueError('The crontab changed while it was open. Try again.')
    result = subprocess.run([cron, '-'], input=''.join(line + '\n' for line in lines),
                            text=True, capture_output=True, env=env, timeout=15)
    if result.returncode:
        raise ValueError(result.stderr.strip() or 'Could not update your crontab.')

