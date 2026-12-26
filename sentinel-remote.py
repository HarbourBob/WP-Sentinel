#!/usr/bin/env python3
"""Run WordPress Sentinel on a host over SSH from your own computer and keep the evidence here.

Nothing is left installed on the host. Reports and inventories are copied back, recorded in a
hash chain, and compared with earlier runs held on this computer, which the host cannot alter.
A compromised host can still lie about what it sees. See documentation/REMOTE.txt.
"""
import argparse
import contextlib
import datetime
import hashlib
import html
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.parse

HERE = Path(__file__).resolve().parent
PROGRAM_FILES = ('sentinel.py', 'database.php', 'persistence.py', 'rules.json')
MAX_PULL_BYTES = 1024 * 1024 * 1024
MAX_PULL_FILES = 50
RUN_NAME = re.compile(r'\.sentinel-run-[A-Za-z0-9_]{6,}')
RUN_FOLDER = re.compile(r'\d{8}T\d{6}Z-[0-9a-f]{6}')
ACCOUNT_SUMMARY = re.compile(r'summary-\d{8}T\d{6}Z-[0-9a-f]{6}\.(?:json|html)')
CONTROL_TEXT = re.compile('[\x00-\x1f\x7f]')
LOCK_EXPIRY_SECONDS = 12 * 3600

# Small programs run on the host. They receive paths as arguments and never go through a shell pipeline.
# Hosts such as SiteGround name the home folder through a symlink, which the quarantine tools refuse,
# so folders are reported by their real path.
AGENT_MAKE = "import os,sys,tempfile;os.umask(0o077);print(os.path.realpath(tempfile.mkdtemp(prefix='.sentinel-run-',dir=os.path.expanduser(sys.argv[1]))))"
AGENT_RECEIVE = "import sys,tarfile;t=tarfile.open(fileobj=sys.stdin.buffer,mode='r|');[t.extract(m,sys.argv[1]) for m in t if m.isfile() and '/' not in m.name and not m.name.startswith('.')]"
AGENT_HASH = "import hashlib,json,os,sys;d=sys.argv[1];print(json.dumps({n:hashlib.sha256(open(os.path.join(d,n),'rb').read()).hexdigest() for n in sorted(os.listdir(d)) if os.path.isfile(os.path.join(d,n))}))"
AGENT_SEND = "import sys,tarfile;t=tarfile.open(fileobj=sys.stdout.buffer,mode='w|');t.add(sys.argv[1],arcname='report');t.close()"
AGENT_REMOVE = "import os,re,shutil,sys;p=sys.argv[1];assert re.fullmatch(r'\\.sentinel-run-[A-Za-z0-9_]{6,}',os.path.basename(p)) and not os.path.islink(p);shutil.rmtree(p)"
# Only the plain files at the top of a list's folder: its clean copies stay on the host.
AGENT_SEND_FILES = "import os,sys,tarfile;d=sys.argv[1];t=tarfile.open(fileobj=sys.stdout.buffer,mode='w|');[t.add(os.path.join(d,n),arcname='report/'+n) for n in sorted(os.listdir(d)) if os.path.isfile(os.path.join(d,n)) and not os.path.islink(os.path.join(d,n))];t.close()"
# Unpacks your review records, sent as one file, into a folder the list programs can read.
AGENT_REVIEWS = "import json,os,sys;d=sys.argv[1];r=os.path.join(d,'reviews');os.mkdir(r,0o700);[open(os.path.join(r,'%d.json'%i),'w').write(json.dumps(x)) for i,x in enumerate(json.load(open(os.path.join(d,'reviews.json'))))]"
AGENT_PRIVATE ="import os,sys;os.umask(0o077);p=os.path.abspath(os.path.expanduser(sys.argv[1]));os.makedirs(p,0o700,exist_ok=True);assert not os.path.islink(p);os.chmod(p,0o700);print(os.path.realpath(p))"
AGENT_PUT_PLAN = "import os,re,sys;d=sys.argv[1];assert re.fullmatch(r'(batch|replace|dbfix)-\\d{8}T\\d{6}Z-[0-9a-f]{6}',os.path.basename(d)) and os.path.isdir(d) and not os.path.islink(d);t=os.path.join(d,'plan.txt.tmp');f=open(t,'wb');f.write(sys.stdin.buffer.read());f.close();os.replace(t,os.path.join(d,'plan.txt'))"

def now():
    return datetime.datetime.now(datetime.timezone.utc)

def load_module(name):
    spec = importlib.util.spec_from_file_location('sentinel_remote_' + name, HERE / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def load_file_changes():
    return load_module('file_changes')

class Host:
    """Runs argument lists on the host through ssh. Host-key checking stays at ssh's own settings."""
    def __init__(self, args):
        self.ssh = shlex.split(args.ssh_command) + (['-p', str(args.port)] if args.port else []) + (['-i', str(args.identity)] if args.identity else [])
        # Fail rather than wait on a port that is not answering as SSH, such as FTP on 21.
        # Not on Windows: its ssh sits out the whole timeout on every connection, and hosts may drop it.
        if os.name != 'nt':
            self.ssh += ['-o', 'ConnectTimeout=30']
        if args.unattended:
            # Fail rather than wait forever for a passphrase or host-key answer nobody will give.
            self.ssh += ['-o', 'BatchMode=yes']
        self.target = args.host
        self.python = args.remote_python

    def command(self, argv, tty=False):
        return self.ssh + (['-t'] if tty else ['-T']) + [self.target, shlex.join(argv)]

    def agent(self, code, *values):
        return [self.python, '-I', '-S', '-c', code, *values]

    def answer(self, argv, payload=None, timeout=600):
        """Run a command and return its result, whatever its exit code, unless ssh itself failed."""
        try:
            result = subprocess.run(self.command(argv), input=payload, capture_output=True, timeout=timeout,
                                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f'SSH did not finish within {timeout // 60} minutes. Check --port (many hosts do not use 22; FTP is usually 21). See "IF IT WILL NOT CONNECT" in REMOTE.txt.') from None
        if result.returncode == 255:
            # ssh's own failure. Its reason is what the user needs, once made safe to print.
            lines = [CONTROL_TEXT.sub('?', line.strip())[:200] for line in result.stderr.decode('utf-8', 'replace').splitlines() if line.strip()]
            raise RuntimeError('SSH could not connect or log in (exit 255). ' + ('SSH said: ' + ' / '.join(lines[-3:]) + '. ' if lines else '')
                               + 'Check the login name, --port (many hosts do not use 22) and --identity. See "IF IT WILL NOT CONNECT" in REMOTE.txt.')
        return result

    def capture(self, argv, payload=None):
        result = self.answer(argv, payload)
        if result.returncode:
            # Only the exit code is reported: host output is untrusted and may carry terminal escapes.
            raise RuntimeError(f'A step on the host failed (exit {result.returncode}). Check that "{self.python}" exists there and that key-based SSH works.')
        return result.stdout

def package_tar(extra, names=PROGRAM_FILES):
    """Bundle the program files, and any reference ZIPs, for upload."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w') as tar:
        for name in names:
            tar.add(HERE / name, arcname=name)
        for name, path in extra.items():
            tar.add(path, arcname=name)
    return buffer.getvalue()

def file_hashes(names, extra):
    result = {name: hashlib.sha256((HERE / name).read_bytes()).hexdigest() for name in names}
    result.update({name: hashlib.sha256(Path(path).read_bytes()).hexdigest() for name, path in extra.items()})
    return result

def safe_extract(stream, destination):
    """Unpack only plain files under report/. The host is untrusted, so nothing else is accepted."""
    total, count = 0, 0
    with tarfile.open(fileobj=stream, mode='r|') as tar:
        for member in tar:
            parts = PurePosixPath(member.name).parts
            if member.isdir() and parts == ('report',):
                continue
            if not member.isfile() or len(parts) != 2 or parts[0] != 'report' or parts[1] in ('.', '..') or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,99}', parts[1]):
                raise ValueError('Unexpected entry in the evidence sent by the host; nothing further was accepted.')
            count += 1
            total += member.size
            if count > MAX_PULL_FILES or total > MAX_PULL_BYTES:
                raise ValueError('Evidence sent by the host exceeds the size limit.')
            source = tar.extractfile(member)
            with (destination / parts[1]).open('xb') as target:
                remaining = member.size
                while remaining:
                    chunk = source.read(min(1048576, remaining))
                    if not chunk:
                        raise EOFError('Evidence sent by the host was truncated.')
                    target.write(chunk)
                    remaining -= len(chunk)
    if not count:
        raise ValueError('The host sent no evidence.')

SITE_CODE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,15}')


def site_basename(host, root):
    identity = hashlib.sha256((host + '\0' + root).encode()).hexdigest()[:12]
    slug = re.sub(r'[^A-Za-z0-9.-]+', '-', host.split('@')[-1])[:40].strip('-') or 'site'
    return slug + '-' + identity


def site_directory(evidence, host, root):
    """Find the original or labelled folder, including for scheduled scans."""
    base = site_basename(host, root)
    matches = [p for p in evidence.glob('*__' + base)
               if SITE_CODE.fullmatch(p.name[:-len(base)-2]) and p.is_dir()]
    original = evidence / base
    if len(matches) > 1 or (matches and original.exists()):
        raise ValueError('More than one evidence folder matches this site. Check the folder names before continuing.')
    return matches[0] if matches else original


def label_site(evidence, host, root, code):
    if code and not SITE_CODE.fullmatch(code):
        raise ValueError('Use up to 16 letters, numbers, hyphens or underscores, starting with a letter or number.')
    current = site_directory(evidence, host, root)
    target = evidence / ((code + '__' if code else '') + site_basename(host, root))
    if current.is_symlink() or getattr(current, 'is_junction', lambda: False)():
        raise ValueError('Cannot rename a linked evidence folder.')
    if not current.exists() and not code:
        return current
    if not current.exists():
        target.mkdir(parents=True, mode=0o700)
    elif current.name != target.name:
        if (current / '.run-lock').exists():
            raise ValueError('A scan or clean-up may be running. Try again when it finishes.')
        if os.path.lexists(target) and target != current:
            raise ValueError('The destination already exists. No folders were merged.')
        current.rename(target)
    return target

def seal(run_dir, site_dir, metadata):
    """Record a hash of each file, linked to the previous run, so later edits can be detected."""
    chain_path = site_dir / 'chain.json'
    chain = json.loads(chain_path.read_text(encoding='utf-8')) if chain_path.exists() else {'format': 'sentinel-evidence-chain-1', 'runs': []}
    files = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(run_dir.iterdir()) if p.is_file() and p.name != 'EVIDENCE.json'}
    record = dict(metadata, format='sentinel-evidence-1', run=run_dir.name, sealed_utc=now().isoformat(), files=files,
                  previous_seal=chain['runs'][-1]['seal'] if chain['runs'] else None)
    body = json.dumps(record, indent=2, sort_keys=True).encode()
    (run_dir / 'EVIDENCE.json').write_bytes(body)
    chain['runs'].append({'run': run_dir.name, 'seal': hashlib.sha256(body).hexdigest()})
    write_chain(chain_path, chain)
    return chain['runs'][-1]['seal']

def write_chain(chain_path, chain):
    pending = chain_path.with_name('chain.json.tmp')
    pending.write_text(json.dumps(chain, indent=2), encoding='utf-8')
    os.replace(pending, chain_path)

def changed_files(run_dir, record):
    """Files a run's EVIDENCE.json lists that are missing or no longer match."""
    problems = []
    for name, digest in record.get('files', {}).items():
        path = run_dir / name
        if not path.is_file():
            problems.append(f'{run_dir.name}: {name} is missing')
        elif hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            problems.append(f'{run_dir.name}: {name} has changed since it was sealed')
    return problems

def verify_chain(site_dir, chain_name='chain.json'):
    """Check every sealed run against one chain file. Returns the problems, the run count and the runs it covers."""
    chain = json.loads((site_dir / chain_name).read_text(encoding='utf-8'))
    problems, previous = [], None
    for entry in chain['runs']:
        run_dir = site_dir / entry['run']
        if entry.get('pruned_utc'):
            # Removed on request. Its seal stays so the next run's link can still be checked.
            previous = entry['seal']
            continue
        try:
            body = (run_dir / 'EVIDENCE.json').read_bytes()
        except OSError:
            problems.append(entry['run'] + ': EVIDENCE.json is missing')
            previous = entry['seal']
            continue
        if hashlib.sha256(body).hexdigest() != entry['seal']:
            problems.append(entry['run'] + ': EVIDENCE.json does not match the chain')
        record = json.loads(body)
        if record.get('previous_seal') != previous:
            problems.append(entry['run'] + ': link to the previous run is wrong')
        previous = entry['seal']
        problems += changed_files(run_dir, record)
    return problems, len(chain['runs']), {entry['run'] for entry in chain['runs']}

def uncovered_runs(site_dir, covered):
    """Run folders that no chain lists, such as runs sealed into a chain.json that was later replaced."""
    notes = []
    for run_dir in sorted(p for p in site_dir.iterdir() if p.is_dir() and not p.is_symlink() and RUN_FOLDER.fullmatch(p.name) and p.name not in covered):
        try:
            record = json.loads((run_dir / 'EVIDENCE.json').read_text(encoding='utf-8'))
        except FileNotFoundError:
            notes.append(run_dir.name + ': never sealed, usually a scan that stopped early')
            continue
        except (OSError, ValueError) as error:
            notes.append(run_dir.name + ': EVIDENCE.json could not be read: ' + type(error).__name__)
            continue
        changed = changed_files(run_dir, record)
        # Its own record can still be checked, but nothing proves the record itself is the original.
        notes.append(run_dir.name + ': sealed, but not in any chain file here' + ('; ' + '; '.join(c.split(': ', 1)[1] for c in changed) if changed else '; its files match its own EVIDENCE.json'))
    return notes

def prune_site(site_dir, keep, apply):
    """Keep the first run and the newest runs. The chain records what was removed, and when."""
    monitoring = load_module('monitoring')
    chain_path = site_dir / 'chain.json'
    chain = json.loads(chain_path.read_text(encoding='utf-8'))
    live = [entry for entry in chain['runs'] if not entry.get('pruned_utc')]
    remove = live[1:-keep]
    oldest_kept = live[-keep]['run'] if len(live) >= keep else ''
    sealed = {entry['run'] for entry in chain['runs']}
    # Folders never sealed come from scans that failed; old ones hold nothing to check.
    # A folder with its own EVIDENCE.json was sealed into another chain, so it is kept.
    unsealed = [p for p in site_dir.iterdir() if p.is_dir() and not p.is_symlink() and RUN_FOLDER.fullmatch(p.name) and p.name not in sealed
                and p.name < oldest_kept and not (p / 'EVIDENCE.json').exists()]
    names = sorted([entry['run'] for entry in remove] + [p.name for p in unsealed])
    if not all(RUN_FOLDER.fullmatch(str(name)) for name in names):
        raise ValueError('Unexpected run name in chain.json; nothing was removed.')
    if apply and names:
        stamp = now().isoformat()
        for entry in remove:
            entry['pruned_utc'] = stamp
        write_chain(chain_path, chain)
        for name in names:
            if (site_dir / name).exists():
                monitoring.remove_folder(site_dir / name, site_dir)
    return names

def prune(args):
    if args.keep < 1:
        raise ValueError('--keep must be at least 1.')
    evidence = Path(os.path.abspath(args.evidence_dir))
    sites = [p for p in sorted(evidence.iterdir()) if (p / 'chain.json').is_file()] if evidence.is_dir() else []
    if not sites:
        print('No sealed evidence found in ' + str(evidence))
        return 2
    for site_dir in sites:
        # Names in chain.json are checked in prune_site before anything is removed.
        names = prune_site(site_dir, args.keep, args.apply)
        print(f'{site_dir.name}: {"removed" if args.apply else "would remove"} {len(names)} run folders')
        for name in names:
            print('  ' + name)
    for account_dir in sorted(p for p in evidence.iterdir() if p.is_dir() and p.name.startswith('account-')):
        names = prune_account(account_dir, args.keep, args.apply)
        print(f'{account_dir.name}: {"removed" if args.apply else "would remove"} {len(names)} account summaries')
    if not args.apply:
        print('Preview only. The first and newest ' + str(args.keep) + ' runs are kept. Add --apply to remove these folders permanently.')
    return 0

def alert_test(args):
    monitoring = load_module('monitoring')
    failures = monitoring.send_test(monitoring.load_config(args.alert_config), args.site_name)
    print('Test alert sent.' if not failures else 'Test alert failed: ' + '; '.join(failures))
    return 0 if not failures else monitoring.EXIT_ALERT_FAILED

def read_report(run_dir):
    try:
        report = json.loads((run_dir / 'report.json').read_text(encoding='utf-8'))
        if not isinstance(report, dict) or not isinstance(report.get('findings'), list) or not isinstance(report.get('checks'), dict):
            raise ValueError('not a report')
    except (OSError, ValueError):
        raise RuntimeError('The host sent a report that could not be read.') from None
    return report

def send_alerts(args, monitoring, config, site_dir, run_dir, comparison):
    """Returns True if an alert that was due could not be delivered."""
    outcome = monitoring.process_report(config, site_dir / 'alert-state.json', config.get('site_name') or args.host.split('@')[-1], read_report(run_dir),
                                        run_dir / 'report.html', comparison['counts'] if comparison else None)
    if outcome['failures']:
        print('WARNING: alert not delivered (' + '; '.join(outcome['failures']) + '). It will be tried again next run.', file=sys.stderr)
    elif outcome['sent']:
        print(f'Alert sent: {outcome["new"]} new, {outcome["changed"]} changed findings.')
    else:
        print('No alert needed: nothing new or changed since the last alert.')
    return bool(outcome['failures'])

def previous_run(site_dir, current):
    """Prefer recorded completion order; random folder suffixes are not chronological."""
    try:
        chain = json.loads((site_dir / 'chain.json').read_text(encoding='utf-8'))
        entries = chain['runs']
        current_index = next((i for i, item in enumerate(entries) if item.get('run') == current), len(entries))
        for item in reversed(entries[:current_index]):
            name = item.get('run', '')
            if RUN_FOLDER.fullmatch(name) and not item.get('pruned_utc'):
                path = site_dir / name
                if (path / 'file-inventory.json').is_file():
                    return path
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    candidates = [path for path in site_dir.iterdir()
                  if path.is_dir() and RUN_FOLDER.fullmatch(path.name) and path.name != current
                  and path.name[:16] <= current[:16] and (path / 'file-inventory.json').is_file()]
    return max(candidates, key=lambda path: (path.name[:16], (path / 'file-inventory.json').stat().st_mtime_ns), default=None)


def compare_with_previous(site_dir, run_dir):
    earlier = previous_run(site_dir, run_dir.name)
    if earlier is None:
        return None, 'First run for this site: nothing earlier to compare with.'
    fc = load_file_changes()
    try:
        before = json.loads((earlier / 'file-inventory.json').read_text(encoding='utf-8'))
        after = json.loads((run_dir / 'file-inventory.json').read_text(encoding='utf-8'))
        # The host reports its resolved path, which can differ from the --root given here.
        result = fc.compare(before, after, after['site_root'])
    except (OSError, ValueError, KeyError, TypeError) as error:
        return None, 'Could not compare with the previous run: ' + type(error).__name__
    result['before']['run'] = earlier.name
    (run_dir / 'file-changes.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    return result, None

def write_timeline(run_dir):
    """Build timeline.html from this run's inventory, before sealing so it is covered by the seal."""
    timeline = load_module('timeline')
    try:
        inventory = json.loads((run_dir / 'file-inventory.json').read_text(encoding='utf-8'))
        # The inventory came from the host, so it is checked before anything is built from it.
        timeline.fc.validate(inventory, inventory['site_root'])
        result = timeline.build(inventory)
        earlier = previous_run(run_dir.parent, run_dir.name)
        if earlier:
            try:
                before = read_report(earlier).get('software') or {}
                after = read_report(run_dir).get('software') or {}
                result['version_changes'] = timeline.version_changes(before, after)
            except (OSError, ValueError, TypeError, AttributeError, RuntimeError):
                result['limitations'].append('Software versions could not be compared with the previous scan.')
        timeline.write(result, run_dir)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        return 'Could not build the timeline: ' + type(error).__name__
    return None

def write_vulns(run_dir, evidence, args):
    """Check the host's software list against the vulnerability feed, on this computer, before sealing."""
    if args.no_vuln_check:
        return 'Vulnerability check skipped (--no-vuln-check).'
    vulns = load_module('vulns')
    cache = evidence / 'vuln-feed'
    try:
        key = vulns.read_key(args.vuln_key_file)
        if not key and not (cache / 'wordfence-index.json').is_file():
            return 'Vulnerability check skipped: no API key. See VULNERABILITIES.txt to set one up.'
        report = json.loads((run_dir / 'report.json').read_text(encoding='utf-8'))
        if not isinstance(report.get('software'), dict):
            return 'Vulnerability check skipped: the report has no software list.'
        feed, notes = vulns.load_feed(cache, key)
        result = vulns.check(report['software'], feed, notes)
        vulns.write(result, run_dir)
    except (OSError, ValueError, KeyError, TypeError) as error:
        # The key never appears here: errors are reported by type or by our own messages.
        return 'Vulnerability check failed: ' + (str(error) if isinstance(error, ValueError) else type(error).__name__)
    serious = sum(result['counts'][r] for r in ('Critical', 'High'))
    return (f'Vulnerabilities: {len(result["vulnerabilities"])} known in {result["affected_software"]} installed items, {serious} critical or high. '
            + str(run_dir / 'vulnerabilities.html'))

def make_checklist(args):
    checklist = load_module('checklist')
    run_dir = Path(os.path.abspath(args.run))
    if not RUN_FOLDER.fullmatch(run_dir.name) or not (run_dir / 'report.json').is_file():
        raise ValueError('--run must be a run folder holding report.json, such as sentinel-evidence/SITE/20261101T204908Z-c29d80')
    load = lambda name: json.loads((run_dir / name).read_text(encoding='utf-8')) if (run_dir / name).is_file() else None
    sealed = load('EVIDENCE.json') or {}
    scan_command = monitor_command = None
    if sealed.get('host') and sealed.get('root'):
        base = ['python', 'sentinel-remote.py', 'scan', '--host', sealed['host'], '--root', sealed['root'], '--core', '--plugins', '--themes', '--persistence']
        scan_command = shlex.join(base)
        monitor_command = shlex.join(base + ['--unattended', '--alert-config', 'alerts.json', '--prune-keep', '30'])
    result = checklist.build(load('report.json'), load('vulnerabilities.json'), load('timeline.json'), scan_command, monitor_command)
    output = run_dir.parent / ('checklist-' + run_dir.name)
    output.mkdir(mode=0o700)
    checklist.write(result, output)
    print('Checklist: ' + str(output / 'checklist.html'))
    return 0

# Quarantine and clean copies. The files and their store are on the host, so changes happen there. Each
# step uploads the programs for that step only, and brings the list and its receipt back here.

HEX = re.compile('[a-fA-F0-9]{64}')
LIST_NAME = re.compile(r'(batch|replace|dbfix)-\d{8}T\d{6}Z-[0-9a-f]{6}')
MAX_ONLY = 200
# Each kind of list: its folder name here, its program on the host, and the words used for it.
KINDS = {
    'quarantine': dict(prefix='batch', folder='quarantine', program='batch.py', files=('batch.py', 'quarantine.py', 'manage.py'), store='quarantine-store',
                       format='# sentinel-quarantine-plan-1', make='quarantine-plan', apply='quarantine', undo='restore'),
    'replace': dict(prefix='replace', folder='clean-copies', program='replace.py', files=('replace.py', 'sentinel.py', 'batch.py', 'quarantine.py', 'manage.py'),
                    store='quarantine-store', format='# sentinel-replace-plan-1', make='replace-plan', apply='replace', undo='replace-undo'),
    # Database fixes keep their saved originals apart from quarantined files.
    'dbfix': dict(prefix='dbfix', folder='database-fixes', program='dbfix.py', files=('dbfix.py', 'db-fix.php', 'sentinel.py', 'batch.py', 'quarantine.py', 'manage.py'),
                  store='db-fix-store', format='# sentinel-dbfix-plan-1', make='db-plan', apply='db-fix', undo='db-undo'),
}
# Each command: the kind of list, and the action name batch.py or replace.py uses for it.
STEPS = {'quarantine': ('quarantine', 'quarantine'), 'restore': ('quarantine', 'restore'), 'replace': ('replace', 'apply'), 'replace-undo': ('replace', 'undo'),
         'db-fix': ('dbfix', 'apply'), 'db-undo': ('dbfix', 'undo')}

def clean(value, limit=300):
    return CONTROL_TEXT.sub('?', str(value))[:limit]

def entry_parts(line):
    """A plan line's columns if it names a file, ticked or not: four in a quarantine plan, five in a replacement plan."""
    parts = line.lstrip('#').lstrip(' ').split('\t')
    if len(parts) == 4 and HEX.fullmatch(parts[0]):
        return parts
    if len(parts) == 5 and HEX.fullmatch(parts[1]) and (parts[0] == 'missing' or HEX.fullmatch(parts[0])):
        return parts
    return None

def plan_entries(text):
    """The files in a plan, with whether each is ticked. A line starting with # is left alone."""
    entries = []
    for line in text.splitlines():
        parts = entry_parts(line)
        if parts and len(parts) == 4:
            entries.append({'ticked': not line.startswith('#'), 'sha256': parts[0].lower(), 'priority': parts[1], 'rules': parts[2], 'path': parts[3]})
        elif parts:
            entries.append({'ticked': not line.startswith('#'), 'sha256': parts[0].lower(), 'clean_sha256': parts[1].lower(), 'source': parts[2],
                            'rules': parts[3], 'path': parts[4], 'priority': ''})
    return entries

def plan_sources(text):
    """The '# source:' lines of a replacement plan: where each clean copy comes from."""
    return [line[len('# source: '):] for line in text.splitlines() if line.startswith('# source: ')]

def tick(text, chosen):
    """The plan with only the files in chosen left in. The rest become # lines, so they can be ticked again."""
    lines = []
    for line in text.splitlines():
        parts = entry_parts(line)
        if parts:
            line = ('' if parts[-1] in chosen else '#') + '\t'.join(parts)
        lines.append(line)
    return '\n'.join(lines) + '\n'

def receipt_events(text):
    """What a list has done so far, oldest first. The receipt comes from the host, so odd lines are ignored."""
    events = []
    for line in text.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict) and isinstance(event.get('path'), str) and isinstance(event.get('event'), str):
            events.append(event)
    return events

def active_files(events):
    """What a list has moved, replaced or fixed and not yet undone, as the programs on the host see it."""
    current = {}
    for event in events:
        if event['event'] in ('quarantined', 'replaced', 'fixed'):
            current[event['path']] = event
        elif event['event'] in ('restored', 'undone'):
            current.pop(event['path'], None)
    return list(current.values())

def file_states(events):
    """The latest thing that happened to each file in a list."""
    names = {'quarantined': 'moved', 'restored': 'put back', 'replaced': 'swapped', 'fixed': 'removed', 'undone': 'changed back', 'failed': 'failed'}
    return {event['path']: names.get(event['event'], clean(event['event'], 20)) for event in events}

def batch_files(folder):
    """A list's plan and receipt as they are now, and their hashes, which a check is tied to."""
    plan = (folder / 'plan.txt').read_bytes()
    receipt_path = folder / 'receipt.jsonl'
    receipt = receipt_path.read_bytes() if receipt_path.is_file() else b''
    return plan, receipt, hashlib.sha256(plan).hexdigest(), hashlib.sha256(receipt).hexdigest()

def valid_host_folder(path):
    """An absolute folder path on the host. Drive letters are accepted for Windows test hosts."""
    return (path.startswith('/') or re.match(r'[A-Za-z]:[\\/]', path) is not None) and '..' not in re.split(r'[\\/]', path) and not CONTROL_TEXT.search(path)

def private_folder(host, args):
    """The host folder for lists and moved files, made private if needed. It must be outside the website."""
    path = host.capture(host.agent(AGENT_PRIVATE, args.private_dir)).decode('utf-8', 'replace').strip()
    root = args.root.rstrip('/')
    if not valid_host_folder(path):
        raise RuntimeError('The host returned an unexpected private folder name; stopping.')
    if path == root or path.startswith(root + '/'):
        raise ValueError('--private-dir must be outside the website, such as ~/wp-sentinel-private.')
    return path

def load_batch(args, kind):
    """The list folder named by --plan, checked against --host and --root."""
    folder = Path(os.path.abspath(args.plan))
    if folder.name == 'plan.txt':
        folder = folder.parent
    made_by = KINDS[kind]['make']
    try:
        meta = json.loads((folder / 'batch.json').read_text(encoding='utf-8'))
        remote_folder = str(meta['remote_folder'])
    except (OSError, ValueError, KeyError, TypeError):
        raise ValueError(f'--plan must be a list folder made by {made_by}, holding batch.json and plan.txt.') from None
    if not LIST_NAME.fullmatch(folder.name) or not folder.name.startswith(KINDS[kind]['prefix'] + '-') or folder.parent.name != KINDS[kind]['folder'] \
            or meta.get('format') != 'sentinel-remote-batch-1' or meta.get('kind', 'quarantine') != kind \
            or not valid_host_folder(remote_folder) or remote_folder.rsplit('/', 1)[-1] != folder.name:
        raise ValueError(f'The folder {folder} is not a list made by {made_by}.')
    if meta.get('host') != args.host or meta.get('root') != args.root:
        raise ValueError('This list is for ' + clean(meta.get('host')) + ' ' + clean(meta.get('root')) + ', not the --host and --root given.')
    return folder, remote_folder

def clean_answer(data):
    """Keep only the counts, hashes and short messages expected from batch.py or replace.py. The host is untrusted."""
    if not isinstance(data, dict) or not isinstance(data.get('status'), str):
        raise RuntimeError('The host sent an answer that could not be read.')
    result = {}
    for key, value in data.items():
        if isinstance(value, bool):
            continue
        if isinstance(value, int):
            result[key] = value
        elif key in ('status', 'plan_sha256') and isinstance(value, str):
            result[key] = clean(value, 80)
        elif key in ('problems', 'failed') and isinstance(value, list):
            result[key] = [{'file': clean(item.get('file'), 300), 'problem': clean(item.get('problem'), 300)} for item in value[:100] if isinstance(item, dict)]
        elif key in ('by_priority', 'skipped') and isinstance(value, dict):
            result[key] = {clean(name, 120): count for name, count in list(value.items())[:50] if isinstance(count, int) and not isinstance(count, bool)}
    return result

def run_batch(host, run_path, program, action, tail):
    """Run batch.py or replace.py on the host and return its exit code and checked answer."""
    result = host.answer([host.python, '-B', '-I', '-S', run_path + '/' + program, action] + tail, timeout=3600)
    if result.returncode == 2:
        lines = [clean(line.strip()) for line in result.stderr.decode('utf-8', 'replace').splitlines() if line.strip()]
        raise RuntimeError('On the host: ' + (re.sub('^Stopped: ', '', lines[0]) if lines else 'no reason was given.'))
    if result.returncode not in (0, 3):
        raise RuntimeError(f'A step on the host failed (exit {result.returncode}). Check that "{host.python}" exists there.')
    try:
        return result.returncode, clean_answer(json.loads(result.stdout))
    except ValueError:
        raise RuntimeError('The host sent an answer that could not be read.') from None

def sync_receipt(host, remote_folder, folder, plan):
    """Bring back the host's receipt, which records every file changed or undone."""
    incoming = folder / ('.incoming-' + os.urandom(4).hex())
    incoming.mkdir(mode=0o700)
    try:
        pull_folder(host, remote_folder, incoming, AGENT_SEND_FILES)
        if not (incoming / 'plan.txt').is_file() or (incoming / 'plan.txt').read_bytes() != plan:
            print('WARNING: the list on the host differs from the one sent. The host may be altering files.', file=sys.stderr, flush=True)
        if (incoming / 'receipt.jsonl').is_file():
            os.replace(incoming / 'receipt.jsonl', folder / 'receipt.jsonl')
    finally:
        shutil.rmtree(incoming, ignore_errors=True)

def next_command(args, action, folder, *more):
    connection = ['--host', args.host] + (['--port', str(args.port)] if args.port else []) + (['--identity', str(args.identity)] if args.identity else [])
    return shlex.join(['python', 'sentinel-remote.py', action] + connection + ['--root', args.root, '--plan', str(folder), *more])

def sealed_run(path):
    """A run folder whose report is sealed and unchanged since, so it can be acted on."""
    run_dir = Path(os.path.abspath(path))
    if not RUN_FOLDER.fullmatch(run_dir.name) or not (run_dir / 'report.json').is_file():
        raise ValueError('--run must be a run folder holding report.json, such as sentinel-evidence/SITE/20261101T204908Z-c29d80')
    try:
        record = json.loads((run_dir / 'EVIDENCE.json').read_text(encoding='utf-8'))
    except (OSError, ValueError):
        raise ValueError('That scan was never sealed, so it cannot be used for this. Scan again.') from None
    changed = changed_files(run_dir, record)
    if changed or 'report.json' not in record.get('files', {}):
        raise ValueError('That scan has changed since it was sealed, so it cannot be used for this. ' + '; '.join(changed[:3]))
    return run_dir

def component_report(run_dir, report, reviews, location):
    """Derive a single-component file list from a sealed scan without editing it."""
    rows = [f for f in report['findings'] if f.get('source') == 'software' and f.get('location') == location]
    if len(rows) != 1 or not re.fullmatch(r'wp-content/(plugins|themes)/[^/]+', location):
        raise ValueError('Choose one unverified plugin or theme from this scan.')
    finding = rows[0]
    kind = location.split('/')[1][:-1]
    if finding.get('rule') != 'unverified-' + kind or not finding.get('content_complete'):
        raise ValueError('Incomplete component scan. Check the scan limitations and scan again.')
    if load_module('manage').review_status(finding, reviews).startswith('Reviewed benign'):
        raise ValueError('Already marked safe. Withdraw that review first.')
    inventory = json.loads((run_dir / 'file-inventory.json').read_bytes())
    if inventory.get('site_root') != report.get('site_root') or inventory.get('status') != 'finished':
        raise ValueError('The inventory does not match this site or is incomplete.')
    batch = load_module('batch')
    files = []
    for path, entry in inventory['entries'].items():
        if path != location and not path.startswith(location + '/'):
            continue
        if (not batch.plain_name(path) or any(part in ('', '.', '..') for part in path.split('/'))
                or '\\' in path or ':' in path):
            raise ValueError('Unsupported file path in this component. No list was made.')
        if entry['status'] == 'directory':
            continue
        digest = entry.get('sha256', '')
        if entry['status'] != 'hashed' or not re.fullmatch('[a-f0-9]{64}', digest):
            raise ValueError('Some files were not fully scanned. No list was made.')
        files.append((path, digest))
    if not files or len(files) > batch.MAX_ENTRIES:
        raise ValueError(f'A list needs between 1 and {batch.MAX_ENTRIES} files.')
    snapshot = json.dumps(sorted(files), separators=(',', ':')).encode('ascii')
    if hashlib.sha256(snapshot).hexdigest() != finding.get('sha256'):
        raise ValueError('The file inventory does not match the reviewed component. Scan again.')
    return dict(site_root=report['site_root'], created_utc=report['created_utc'], checks={},
                findings=[dict(source='file', location=path, severity='review', rule=finding['rule'],
                               sha256=digest, content_complete=True) for path, digest in files])


def quarantined_groups(site_dir, host, root):
    """Active receipt entries, grouped by list and plugin, theme or individual file."""
    groups = {}
    for folder in sorted((site_dir / 'quarantine').glob('batch-*'), reverse=True):
        receipt = folder / 'receipt.jsonl'
        if not LIST_NAME.fullmatch(folder.name) or not receipt.is_file():
            continue
        meta = json.loads((folder / 'batch.json').read_text(encoding='utf-8'))
        if (meta.get('host'), meta.get('root'), meta.get('kind')) != (host, root, 'quarantine'):
            continue
        if not RUN_FOLDER.fullmatch(meta.get('run', '')):
            raise ValueError('Invalid scan name in quarantine list.')
        for event in active_files(receipt_events(receipt.read_text(encoding='utf-8'))):
            if event['event'] != 'quarantined':
                continue
            path = event['path']
            if (not HEX.fullmatch(event.get('sha256', '')) or not re.fullmatch('[a-f0-9]{32}', event.get('id', ''))
                    or CONTROL_TEXT.search(path) or '\\' in path or ':' in path or any(p in ('', '.', '..') for p in path.split('/'))):
                raise ValueError('Invalid file entry in quarantine receipt.')
            match = re.match(r'wp-content/(plugins|themes)/([^/]+)/', path)
            group = match[0][:-1] if match else path
            target = match[1][:-1] + ':' + match[2] if match else None
            row = groups.setdefault((folder.name, group), dict(run=meta['run'], target=target, files=[]))
            row['files'].append(event)
    return groups


def quarantine_replacements(site_dir, host, root, batch_name, group):
    row = quarantined_groups(site_dir, host, root).get((batch_name, group))
    if not row:
        raise ValueError('No active quarantine for this selection. Refresh the list.')
    original = sealed_run(site_dir / row['run'])
    scan = read_report(original)
    if scan.get('site_root') != root:
        raise ValueError('Quarantine scan belongs to another website.')
    inventory = json.loads((original / 'file-inventory.json').read_bytes())
    findings = []
    for event in row['files']:
        entry = inventory['entries'].get(event['path'], {})
        if entry.get('status') != 'hashed' or entry.get('sha256') != event['sha256']:
            raise ValueError('Quarantine receipt does not match the original scan.')
        findings.append(dict(source='file', location=event['path'], severity='review', rule='quarantined',
                             quarantine_id=event['id'], original_sha256=event['sha256']))
    return row['target'], dict(site_root=root, created_utc=scan['created_utc'], checks=scan['checks'], findings=findings)


def make_list(args, kind):
    """Make a list from one saved scan: files to move out, or to swap for clean copies. Nothing on the website changes."""
    run_dir = sealed_run(args.run)
    site_dir = run_dir.parent
    if site_dir != site_directory(site_dir.parent, args.host, args.root):
        raise ValueError('That scan is of another site, or of another --host or --root.')
    report = read_report(run_dir)
    reviews = review_records_for(report, site_dir)
    component = getattr(args, 'component', None)
    quarantine = getattr(args, 'from_quarantine', None)
    archive = getattr(args, 'trusted_zip', None)
    if archive and not quarantine:
        raise ValueError('Select a quarantined plugin or theme before choosing a ZIP.')
    if component:
        report = component_report(run_dir, report, reviews, component)
        args.priority = 'review'
    spec = KINDS[kind]
    host = Host(args)
    name = spec['prefix'] + '-' + now().strftime('%Y%m%dT%H%M%SZ') + '-' + os.urandom(3).hex()
    folder = site_dir / spec['folder'] / name
    with run_lock(site_dir):
        if quarantine:
            target, report = quarantine_replacements(site_dir, args.host, args.root, *quarantine)
            if args.quarantined_file:
                report['findings'] = [f for f in report['findings'] if f['location'] == args.quarantined_file]
                if not report['findings']:
                    raise ValueError('This file is no longer in the selected quarantine list.')
            reviews = []
            if archive and (not target or not re.fullmatch(r'(plugin|theme):[A-Za-z0-9][A-Za-z0-9._-]{0,99}', target)
                            or archive.is_symlink() or not archive.is_file() or archive.suffix.lower() != '.zip'
                            or archive.stat().st_size > 100 * 1024 * 1024):
                raise ValueError('Choose a trusted plugin or theme ZIP of up to 100 MiB.')
        remote_folder = private_folder(host, args) + '/' + name
        extra = {'report.json': run_dir / 'report.json'}
        if archive:
            extra['trusted.zip'] = archive
        if reviews:
            bundle = site_dir / ('.reviews-' + os.urandom(4).hex() + '.json')
            bundle.write_text(json.dumps(reviews), encoding='utf-8')
            extra['reviews.json'] = bundle
        selection = site_dir / ('.component-' + os.urandom(8).hex() + '.json')
        try:
            if component or quarantine:
                selection.write_text(json.dumps(report), encoding='utf-8')
                extra['report.json'] = selection
            with host_folder(host, args, spec['files'], extra) as (run_path, _):
                tail = ['--root', args.root, '--report', run_path + '/report.json', '--output', remote_folder]
                if reviews:
                    # Files you reviewed as harmless are left out of the list, as with a hosted install.
                    host.capture(host.agent(AGENT_REVIEWS, run_path))
                    tail += ['--reviews', run_path + '/reviews']
                if kind == 'quarantine':
                    print('Making the list on the host. Nothing on the website changes.', flush=True)
                    tail += ['--priority', args.priority] + (['--include-critical'] if args.include_critical else [])
                elif kind == 'dbfix':
                    print('Reading the flagged database entries on the host. Nothing on the website changes.', flush=True)
                    tail += ['--php', args.php]
                else:
                    print('Downloading and checking clean copies on the host. Nothing on the website changes.', flush=True)
                    if archive:
                        tail += ['--reference', target + '=' + run_path + '/trusted.zip']
                    tail += ['--locale', args.locale] + (['--core-version', args.core_version] if args.core_version else [])
                _, answer = run_batch(host, run_path, spec['program'], 'plan', tail)
                folder.mkdir(parents=True, mode=0o700)
                pull_folder(host, remote_folder, folder, AGENT_SEND_FILES)
        finally:
            if component or quarantine:
                selection.unlink(missing_ok=True)
            if reviews:
                bundle.unlink(missing_ok=True)
        if not (folder / 'plan.txt').is_file() or not (folder / 'plan.txt').read_bytes().startswith(spec['format'].encode()):
            raise RuntimeError('The host sent back something that is not a list of this kind.')
        if quarantine:
            allowed = {f['location'] for f in report['findings']}
            proposed = plan_entries((folder / 'plan.txt').read_text(encoding='utf-8'))
            if any(e['path'] not in allowed or e['sha256'] != 'missing' for e in proposed):
                raise ValueError('Unexpected replacement outside the missing quarantined files.')
        if component:
            expected = sorted((f['location'], f['sha256']) for f in report['findings'])
            proposed = plan_entries((folder / 'plan.txt').read_text(encoding='utf-8'))
            if sorted((e['path'], e['sha256']) for e in proposed) != expected:
                raise ValueError('The returned list does not match the selected plugin or theme. No files were moved.')
        meta = {'format': 'sentinel-remote-batch-1', 'kind': kind, 'host': args.host, 'root': args.root, 'remote_folder': remote_folder, 'run': run_dir.name,
                'created_utc': now().isoformat()}
        meta.update({'priority': args.priority, 'include_critical': args.include_critical} if kind == 'quarantine' else {'locale': args.locale} if kind == 'replace' else {})
        (folder / 'batch.json').write_text(json.dumps(meta, indent=2), encoding='utf-8')
    text = (folder / 'plan.txt').read_text(encoding='utf-8', errors='replace')
    entries = plan_entries(text)
    if kind == 'quarantine':
        counts = {level: sum(entry['priority'] == level for entry in entries) for level in ('high', 'medium', 'review')}
        print(f'Made a list of {len(entries)} files to move out of the website: ' + ', '.join(f'{count} {level}' for level, count in counts.items() if count) + '.' if entries else 'No files qualify for the list.')
    elif kind == 'dbfix':
        where = len({entry['path'].rsplit('#', 1)[0] for entry in entries})
        print(f'Made a list of {len(entries)} pieces of code to remove, in {where} database entries.' if entries else 'No database findings can be fixed this way.')
    else:
        missing = sum(entry['sha256'] == 'missing' for entry in entries)
        print(f'Made a list of {len(entries)} files to swap for clean copies' + (f', {missing} of them missing and to be put back' if missing else '') + '.' if entries else 'No files need a clean copy.')
        for source in plan_sources(text):
            print('  Clean copies from: ' + clean(source))
    print(f'{sum(answer.get("skipped", {}).values())} findings were left out. Choose "What was left out" to see why.')
    print('Skipped findings: ' + str(folder / 'skipped.txt'))
    print('Nothing on the website has changed.')
    print('List: ' + str(folder))
    if entries:
        print('Read plan.txt there. To spare a line, start it with #. Then check the list:')
        print('  ' + next_command(args, spec['apply'], folder))
    return 0

def batch_step(args, command):
    """Check a list on the host, or with --apply carry it out, or undo it."""
    kind, action = STEPS[command]
    spec = KINDS[kind]
    folder, remote_folder = load_batch(args, kind)
    store = remote_folder.rsplit('/', 1)[0] + '/' + spec['store']
    only = getattr(args, 'only', [])
    if len(only) > MAX_ONLY:
        raise ValueError(f'Use --only for at most {MAX_ONLY} files at a time, or leave it out for every file.')
    if getattr(args, 'limit', None) is not None and args.limit < 1:
        raise ValueError('--limit must be at least 1.')
    host = Host(args)
    with run_lock(folder.parent.parent):
        plan, _, plan_sha, _ = batch_files(folder)
        if args.apply and (args.plan_sha256 or '').lower() != plan_sha:
            raise ValueError('--apply needs --plan-sha256 from checking this exact list. The list has changed, or the hash is wrong: check it again. Nothing was changed.')
        with host_folder(host, args, spec['files'], {}) as (run_path, _):
            try:
                host.capture(host.agent(AGENT_PUT_PLAN, remote_folder), plan)
            except RuntimeError:
                raise RuntimeError('This list\'s folder was not found on the host (' + remote_folder + '). Make a new list.') from None
            tail = ['--root', args.root, '--store', store, '--plan', remote_folder + '/plan.txt'] + (['--apply', '--plan-sha256', plan_sha] if args.apply else [])
            if command in ('quarantine', 'replace', 'db-fix'):
                tail += (['--limit', str(args.limit)] if args.limit else []) + (['--skip-problems'] if args.skip_problems else [])
            if kind == 'dbfix':
                tail += ['--php', args.php]
            for path in only:
                tail += ['--only', path]
            doing = {'quarantine': 'Moving files out of the website...', 'restore': 'Putting files back...', 'replace': 'Swapping in clean copies...',
                     'replace-undo': 'Changing files back to the originals...', 'db-fix': 'Removing the chosen code from the database...',
                     'db-undo': 'Putting the original database values back...'}
            print(doing[command] if args.apply else 'Checking the list on the host. Nothing on the website changes.', flush=True)
            try:
                code, answer = run_batch(host, run_path, spec['program'], action, tail)
            finally:
                # Whatever happened, the receipt is wanted here: it records every file changed so far.
                try:
                    sync_receipt(host, remote_folder, folder, plan)
                except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
                    print('WARNING: could not copy back the receipt: ' + clean(error), file=sys.stderr, flush=True)
        if answer.get('plan_sha256') != plan_sha:
            raise RuntimeError('The host worked from a different list from the one sent. It may be altering files; stop and investigate.')
        check = folder / 'last-check.json'
        check.unlink(missing_ok=True)
        if not args.apply:
            receipt_sha = batch_files(folder)[3]
            check.write_text(json.dumps(dict(answer, action=command, only=sorted(only), receipt_sha256=receipt_sha, checked_utc=now().isoformat()), indent=2), encoding='utf-8')
    show_step(args, command, folder, answer)
    return code

def show_step(args, command, folder, answer):
    get = lambda key: answer.get(key, 0)
    for item in answer.get('problems', []) + answer.get('failed', []):
        print(f'  {item["file"]}: {item["problem"]}')
    status = answer.get('status', '')
    forward = command in ('quarantine', 'replace', 'db-fix')
    undo = {'quarantine': 'restore', 'replace': 'replace-undo', 'db-fix': 'db-undo'}.get(command, command)
    database = command in ('db-fix', 'db-undo')
    if forward and not args.apply:
        done = get('already_in_store') if command == 'quarantine' else get('already_done')
        ready = {'quarantine': 'files ready to move', 'replace': 'files ready to swap for clean copies', 'db-fix': 'database entries ready to fix'}[command]
        print(f'Checked: {get("ready")} {ready}, {done} already done, {get("problem_count")} with problems.')
        if get('problem_count'):
            print('Files with problems stop the whole list. Usually they have changed since the scan, which needs a look. Spare them (start their line with #), or add --skip-problems to leave them where they are.')
        print('Nothing on the website has changed.')
        if get('ready'):
            print('To go ahead: ' + next_command(args, command, folder, '--apply', '--plan-sha256', answer['plan_sha256']))
    elif forward:
        if status == 'stopped-before-changes':
            print(f'Nothing was changed: {get("problem_count")} files differ from the list. Check the list again.')
        else:
            did = {'quarantine': f'Moved {get("moved")} files out of the website.', 'replace': f'Swapped {get("replaced")} files for clean copies.',
                   'db-fix': f'Removed the chosen code from {get("fixed")} database entries.'}[command]
            print(did + f' {get("failed_count")} failed.' + (f' {get("still_to_do")} still to do: check the list again and do the next ones.' if get('still_to_do') else ''))
            if status == 'stopped-after-repeated-failures':
                print('Stopped after 5 failures in a row, which usually means a problem such as a full disk.')
            if database:
                print('Clear every cache now: the page cache, the object cache (Memcached) and any page-builder cache. Until then the old content can still be served.')
            print('Check the site now, then scan again. This does not clear caches, end logins or close the way in.')
            print('To undo: ' + next_command(args, undo, folder))
    elif not args.apply:
        back = {'restore': 'files ready to put back', 'replace-undo': 'files ready to change back to the originals', 'db-undo': 'database entries ready to put back as they were'}[command]
        print(f'Checked: {get("ready")} {back}, {get("problem_count")} with problems. Nothing on the website has changed.')
        if get('ready'):
            print('This makes the originals active again, including any malware among them.')
            print('To go ahead: ' + next_command(args, command, folder, *[item for path in getattr(args, 'only', []) for item in ('--only', path)], '--apply', '--plan-sha256', answer['plan_sha256']))
    else:
        did = {'restore': f'Put back {get("restored")} files.', 'replace-undo': f'Changed {get("undone")} files back to the originals.',
               'db-undo': f'Put {get("undone")} database entries back as they were. Clear every cache.'}[command]
        print(did + f' {get("failed_count")} failed. Their copies stay in the private folder on the host.')

# Reviews. Kept on this computer beside the site's runs, in the hosted install's record format. A review covers
# one finding at one exact file hash, so it lapses as soon as the file changes.

def read_review_records(site_dir):
    folder = site_dir / 'review-notes'
    records = []
    for path in sorted(folder.glob('*.json')) if folder.is_dir() else []:
        try:
            record = json.loads(path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            continue
        batch = record.get('records') if isinstance(record, dict) and record.get('format') == 'sentinel-review-batch-1' else [record]
        if isinstance(batch, list):
            records.extend(r for r in batch if isinstance(r, dict) and r.get('format') == 'sentinel-review-1' and isinstance(r.get('created_utc'), str))
    return records

def review_records_for(report, site_dir):
    """The records that belong to this report's site, as the host names it."""
    return [record for record in read_review_records(site_dir) if record.get('site_root') == report.get('site_root')]

def apply_reviews(report, records):
    """Mark each finding reviewed, or changed since its review, as the hosted install judges it."""
    manage = load_module('manage')
    for finding in report['findings']:
        if not isinstance(finding, dict):
            continue
        state = manage.review_status(finding, records)
        if state.startswith('Reviewed benign'):
            latest = max((r for r in records if tuple(r.get('finding_key', [])) == manage.finding_key(finding)), key=lambda r: r['created_utc'])
            finding['review'] = {'note': str(latest.get('note', '')), 'utc': latest['created_utc']}
        elif state.startswith('Changed since'):
            finding['review_changed'] = True
    return report

def compare_saved(args):
    """Compare local reports without contacting the site or writing into either run."""
    scanner = load_module('sentinel')
    before, after, output = (path.resolve() for path in (args.baseline, args.current, args.output))
    if before == after:
        raise ValueError('Choose two different scans.')
    if any(folder == output or folder in output.parents for folder in (before, after)):
        raise ValueError('Save comparisons outside both scan folders.')

    def read(folder):
        sealed = (folder / 'EVIDENCE.json').exists() or RUN_FOLDER.fullmatch(folder.name)
        if sealed:
            record = json.loads((folder / 'EVIDENCE.json').read_bytes())
            files = record['files']
            if not {'report.json', 'file-inventory.json'} <= files.keys() or any(
                    Path(name).name != name or name in ('', '.', '..') for name in files):
                raise ValueError('The evidence seal does not cover both report and inventory.')
            sealed_run(folder)
        scan = scanner.load_baseline(folder, None)
        if scan['inventory'] is None:
            raise ValueError('Both scans need a file inventory. Select a complete scan folder: ' + str(folder))
        if scan['report']['checks'].get('baseline'):
            raise ValueError('Use the original scans, before baseline comparison.')
        return scan, (record['host'], record['root']) if sealed else None

    try:
        base, first_site = read(before)
        current, second_site = read(after)
        if first_site != second_site:
            raise ValueError('Choose two sealed scans of the same site, or two standalone backup reports.')
        if first_site and before.name[:16] > after.name[:16]:
            raise ValueError('Choose the earlier scan as the trusted baseline.')
        report, inventory = current['report'], current['inventory']
        warnings = []
        if not first_site:
            warnings.append('Standalone reports have no Windows evidence seal. Check that both copies belong to the same site.')
        if base['report']['rules_version'] != report['rules_version']:
            warnings.append('These scans used different rules. A new finding can be caused by a rule change.')
        if not all(s['inventory'].get('traversal_complete') and not any(s['inventory'].get('skipped_counts', {}).values())
                   for s in (base, current)):
            warnings.append('Some paths were skipped. Check coverage in both original reports.')
        findings = report['findings']
        if first_site:
            apply_reviews(report, review_records_for(report, after.parent))
        output.mkdir(mode=0o700, parents=True)
        result = scanner.apply_baseline(findings, base, inventory, output)
        if result['unknown_total']:
            warnings.append(f"{result['unknown_total']} files could not be compared against the earlier inventory.")
        result.update(desktop=str(after), warnings=warnings)
        report['checks']['baseline'] = result
        findings.sort(key=lambda f: scanner.SEVERITIES.index(f['severity']))
        report['priority_counts'] = {level: sum(f['severity'] == level for f in findings) for level in scanner.SEVERITIES}
        html = scanner.render_report(report, after / 'report.json', None, show_commands=False)
        scanner.write_atomic(output / 'comparison.html', html)
    except (KeyError, TypeError, AttributeError, IndexError) as error:
        raise ValueError('Invalid scan data. Choose the original complete report folders.') from error
    print(f"Compared locally. {result['known_findings']} repeated findings moved to Info. "
          f"{result['changed_code_total'] + result['changed_other_total']} new or changed files.")
    print('Comparison saved in ' + str(output))
    return 0

def render_view(run_dir):
    """The report page for one run, built here from its sealed report.json with your reviews applied. It is kept
    in a views folder, outside the run, so the sealed evidence never changes. Falls back to the host's own page."""
    try:
        report = read_report(run_dir)
        apply_reviews(report, review_records_for(report, run_dir.parent))
        page = load_module('sentinel').render_report(report, run_dir / 'report.json', None, show_commands=False)
    except (RuntimeError, KeyError, TypeError, ValueError, AttributeError):
        return run_dir / 'report.html'
    views = run_dir.parent / 'views'
    views.mkdir(mode=0o700, exist_ok=True)
    path = views / (run_dir.name + '.html')
    path.write_text(page, encoding='utf-8')
    return path

def previewable(finding):
    path = str(finding.get('location', ''))
    parts = path.casefold().split('/')
    name = parts[-1]
    return bool(finding.get('source') == 'file' and HEX.fullmatch(str(finding.get('sha256', '')))
                and finding.get('content_complete', True) is True
                and not CONTROL_TEXT.search(path) and '\\' not in path and ':' not in path
                and all(p and not p.startswith('.') for p in parts)
                and not re.search(r'config|credential|password|secret|private[-_]?key|auth\.json', name)
                and (name.endswith(('.php', '.phtml', '.log', '.txt', '.js', '.css', '.html', '.htm', '.svg'))
                     or re.fullmatch(r'(php[-_.]?)?error[-_.]?log(\.\d+)?', name)))


# Read through directory descriptors on the SSH host. No site code is executed.
PREVIEW_AGENT = r"""
import hashlib, io, itertools, json, os, re, stat, sys
root, path, digest, line = sys.argv[1:]
parts = path.split('/')
if any(p in ('', '.', '..') for p in parts):
    sys.exit(2)
flags = os.O_RDONLY | os.O_NOFOLLOW
fd = os.open(root, flags | os.O_DIRECTORY)
for part in parts[:-1]:
    child = os.open(part, flags | os.O_DIRECTORY, dir_fd=fd)
    os.close(fd)
    fd = child
with os.fdopen(os.open(parts[-1], flags | os.O_NONBLOCK, dir_fd=fd), 'rb') as stream:
    if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
        sys.exit(2)
    data = stream.read(50 * 1024 * 1024 + 1)
if len(data) > 50 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != digest:
    sys.exit(3)
if b'\x00' in data or data.startswith((b'PK\x03\x04', b'\x1f\x8b', b'\xff\xd8')):
    sys.exit(4)
if b'PRIVATE KEY-----' in data:
    sys.exit(4)
focus = int(line)
log = re.search(r'(?:error[-_.]?log|\.log)(?:\.\d+)?$', path, re.I)
count = data.count(b'\n') + int(bool(data) and not data.endswith(b'\n'))
start = max(0, min(focus - 4, count - 8)) if focus else max(0,count-8) if log else 0
result = []
for i, raw in enumerate(itertools.islice(io.BytesIO(data), start, start+8), start+1):
    text = raw[:2048].rstrip(b'\r\n').decode('utf-8', 'replace')
    if re.search(r'password|passwd|secret|token|cookie|authorization|api[-_ ]?key|db_user|salt|://[^/ ]+:[^/ ]+@', text, re.I):
        text = '[possible sensitive information hidden]'
    result.append([i, text[:300] + ('...' if len(text)>300 else '')])
print(json.dumps(result))
"""


def file_preview(run_dir, settings, number, expected):
    run_dir = sealed_run(run_dir)
    root = settings['root']
    if not valid_remote_root(root) or run_dir.parent != site_directory(run_dir.parent.parent, settings['target'], root):
        raise ValueError('The selected site does not match this scan.')
    report = read_report(run_dir)
    if not 1 <= number <= len(report['findings']):
        raise ValueError('Select a finding from this scan.')
    finding = report['findings'][number - 1]
    if not previewable(finding) or finding['sha256'] != expected or report.get('site_root') != root:
        raise ValueError('This finding cannot be previewed. Check the site folder and scan again.')
    focus = finding.get('line')
    if type(focus) is not int or not 1 <= focus <= 50000000:
        focus = 0
    host = Host(argparse.Namespace(host=settings['target'], port=settings['port'], identity=settings['key'],
                                   ssh_command='ssh', remote_python='python3', unattended=True))
    response = host.answer(host.agent(PREVIEW_AGENT, root, finding['location'], expected.lower(), str(focus)), timeout=60)
    if response.returncode == 3:
        raise ValueError('The file has changed since this scan. Scan again before reviewing it.')
    if response.returncode == 4:
        raise ValueError('Preview unavailable for binary or sensitive content.')
    if response.returncode or len(response.stdout) > 65536:
        raise ValueError('Could not read this file. It may have moved or been quarantined.')
    rows = json.loads(response.stdout)
    if not isinstance(rows, list) or len(rows) > 8:
        raise ValueError('Invalid preview response.')
    lines = []
    for row in rows:
        if not isinstance(row, list) or len(row) != 2 or type(row[0]) is not int or not isinstance(row[1], str):
            raise ValueError('Invalid preview line.')
        text = ''.join(c if c.isprintable() else ' ' for c in row[1][:303])
        lines.append(('> ' if row[0] == focus else '  ') + str(row[0]) + '  ' + text)
    return '\n'.join(lines) or '(Empty file)'


def record_review(args):
    """Record that you checked one finding and it is harmless, or withdraw that. Nothing on the host changes."""
    run_dir = sealed_run(args.run)
    report = read_report(run_dir)
    if not 1 <= args.finding <= len(report['findings']):
        raise ValueError('--finding is out of range: findings are numbered from 1, as in the report.')
    finding = report['findings'][args.finding - 1]
    manage = load_module('manage')
    if not isinstance(finding, dict) or not manage.reviewable(finding):
        raise ValueError('This finding has no fingerprint of its complete content, so it cannot be reviewed. This happens with files or database entries too large to read in full.')
    if args.sha256.lower() != str(finding['sha256']).lower():
        raise ValueError('--sha256 does not match that finding. Nothing was recorded.')
    note = args.note.strip()
    if not note or len(note) > 2000:
        raise ValueError('Give a note of 1 to 2000 characters saying what you checked.')
    folder = run_dir.parent / 'review-notes'
    folder.mkdir(mode=0o700, exist_ok=True)
    record = {'format': 'sentinel-review-1', 'site_root': report.get('site_root'), 'created_utc': now().isoformat(), 'finding_key': list(manage.finding_key(finding)),
              'sha256': str(finding['sha256']).lower(), 'decision': args.decision, 'note': note, 'source_report': str(run_dir / 'report.json'),
              'original_finding_index': args.finding}
    with (folder / (os.urandom(16).hex() + '.json')).open('x', encoding='utf-8') as stream:
        json.dump(record, stream, indent=2)
    print(('Recorded as reviewed: ' if args.decision == 'benign' else 'Review withdrawn: ') + clean(finding.get('location')) + ' (' + clean(finding.get('rule'), 80) + ')')
    print('This covers the file exactly as it is now. If it changes, it counts as a finding again.')
    print('Open the report: ' + str(render_view(run_dir)))
    return 0

def review_list(run_dir):
    run_dir = sealed_run(run_dir)
    report = read_report(run_dir)
    apply_reviews(report, review_records_for(report, run_dir.parent))
    manage = load_module('manage')
    entries = []
    for finding in report['findings']:
        if isinstance(finding, dict) and manage.reviewable(finding):
            key = manage.finding_key(finding)
            entries.append(dict(source=key[0], location=key[1], rule=key[2], sha256=finding['sha256'],
                                decision='benign' if finding.get('review') else 'skip',
                                note=(finding.get('review') or {}).get('note', '')))
    return dict(format='sentinel-review-list-1', site=run_dir.parent.name, site_root=report.get('site_root'), entries=entries)


def review_list_changes(run_dir, value):
    current = review_list(run_dir)
    # The optional client code can change between exporting and importing notes.
    if (not isinstance(value, dict) or any(value.get(k) != current[k] for k in ('format', 'site_root'))
            or str(value.get('site')).rsplit('__', 1)[-1] != current['site'].rsplit('__', 1)[-1]):
        raise ValueError('Choose a review list exported for this site.')
    if not isinstance(value.get('entries'), list):
        raise ValueError('Expected a list of findings.')
    manage = load_module('manage')
    lookup = {manage.finding_key(f): f for f in current['entries']}
    changes, skipped, seen = [], 0, set()
    for entry in value['entries']:
        if not isinstance(entry, dict) or entry.get('decision') not in ('skip', 'benign', 'withdraw'):
            raise ValueError('Each entry needs a decision of skip, benign or withdraw.')
        decision = entry['decision']
        if decision == 'skip':
            continue
        key = manage.finding_key(entry)
        match = lookup.get(key)
        if not match or entry.get('sha256') != match['sha256']:
            skipped += 1
            continue
        if key in seen:
            raise ValueError('The list includes duplicate decisions for one finding.')
        seen.add(key)
        note = entry.get('note', '')
        if not isinstance(note, str) or not 1 <= len(note.strip()) <= 2000:
            raise ValueError('Add a note of 1 to 2000 characters for each decision.')
        if (decision == 'withdraw' and match['decision'] == 'skip') or (decision == match['decision'] and note.strip() == match['note']):
            continue
        changes.append(dict(format='sentinel-review-1', site_root=current['site_root'], finding_key=list(key),
                            sha256=match['sha256'], decision=decision, note=note.strip(), created_utc=now().isoformat(),
                            source_report=str(run_dir / 'report.json')))
    return changes, skipped


def open_report(args):
    print('Open the report: ' + str(render_view(Path(os.path.abspath(args.run)))))
    return 0

def remote_scan_arguments(args, run_path, references):
    tail = [args.remote_python, '-I', '-S', run_path + '/sentinel.py', '--root', args.root, '--output', run_path + '/report',
            '--file-inventory', '--max-file-mb', str(args.max_file_mb)]
    if getattr(args, 'progress', False):
        tail.append('--progress')
    if args.core:
        tail += ['--core-version', args.core_version, '--locale', args.locale]
    for flag in ('database', 'db_from_wp_config', 'plugins', 'themes', 'persistence', 'account_cron'):
        if getattr(args, flag):
            tail.append('--' + flag.replace('_', '-'))
    for flag in ('db_credentials', 'max_files', 'db_row_limit', 'db_value_limit', 'php', 'fail_on'):
        value = getattr(args, flag)
        if value is not None:
            tail += ['--' + flag.replace('_', '-'), str(value)]
    for target, name in references:
        tail += ['--reference', f'{target}={run_path}/{name}']
    for relative in getattr(args, 'separate_sites', ()):
        tail += ['--separate-site', relative]
    return tail

def valid_remote_root(root):
    return root.startswith('/') and '..' not in root.split('/')

def valid_run_path(path):
    return RUN_NAME.fullmatch(re.split(r'[\\/]', path)[-1]) is not None

@contextlib.contextmanager
def run_lock(site_dir):
    """Scheduled runs can overlap, and two writers would damage the chain. A crash's lock expires."""
    site_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock = site_dir / '.run-lock'
    try:
        if time.time() - lock.stat().st_mtime > LOCK_EXPIRY_SECONDS:
            lock.unlink()
    except FileNotFoundError:
        pass
    try:
        lock.open('x').close()
    except FileExistsError:
        raise RuntimeError('Another run for this site is still going, or crashed in the last 12 hours. If none is running, delete ' + str(lock)) from None
    try:
        yield
    finally:
        lock.unlink(missing_ok=True)

def scan(args):
    """Run a scan, with alerts if asked for. Failures become an alert too: silence must not hide them."""
    monitoring = load_module('monitoring') if args.alert_config else None
    config = monitoring.load_config(args.alert_config) if monitoring else None
    if args.unattended and args.database:
        raise ValueError('--database prompts for details, which an unattended run cannot answer. Use --db-from-wp-config or --db-credentials.')
    if args.database and (args.db_from_wp_config or args.db_credentials):
        raise ValueError('Use only one way of giving database details.')
    if args.db_from_wp_config and args.db_credentials:
        raise ValueError('Use only one of --db-from-wp-config and --db-credentials.')
    if args.prune_keep is not None and args.prune_keep < 1:
        raise ValueError('--prune-keep must be at least 1.')
    site_dir = site_directory(Path(os.path.abspath(args.evidence_dir)), args.host, args.root)
    try:
        with run_lock(site_dir):
            code, run_dir, comparison = run_scan(args)
            alert_failed = send_alerts(args, monitoring, config, site_dir, run_dir, comparison) if config else False
            if args.prune_keep is not None:
                names = prune_site(site_dir, args.prune_keep, True)
                if names:
                    print(f'Removed {len(names)} older run folders; the first and newest {args.prune_keep} are kept.')
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        if config:
            site_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            outcome = monitoring.process_failure(config, site_dir / 'alert-state.json', config.get('site_name') or args.host.split('@')[-1], error)
            if outcome['failures']:
                print('WARNING: failure alert not delivered (' + '; '.join(outcome['failures']) + ').', file=sys.stderr)
        raise
    return monitoring.EXIT_ALERT_FAILED if alert_failed else code

def scan_progress(args, stage):
    if getattr(args, 'progress', False):
        print(f'WPS-PROGRESS {stage} 0 0', flush=True)


@contextlib.contextmanager
def host_folder(host, args, names, extra):
    """A temporary folder on the host holding these program files, checked after upload and removed afterwards."""
    print('Creating a temporary folder on the host...', flush=True)
    run_path = host.capture(host.agent(AGENT_MAKE, args.remote_temp)).decode('ascii', 'replace').strip()
    if not valid_run_path(run_path):
        raise RuntimeError('The host returned an unexpected temporary folder name; stopping.')
    try:
        scan_progress(args, 'prepare')
        print('Uploading Sentinel ' + str(len(names)) + ' program files...', flush=True)
        host.capture(host.agent(AGENT_RECEIVE, run_path), package_tar(extra, names))
        reported = json.loads(host.capture(host.agent(AGENT_HASH, run_path)))
        expected = file_hashes(names, extra)
        if reported != expected:
            raise RuntimeError('Uploaded files do not match on the host; stopping before anything ran. The host may be altering files.')
        yield run_path, expected
    finally:
        try:
            host.capture(host.agent(AGENT_REMOVE, run_path))
            print('Temporary folder removed from the host.', flush=True)
        except (RuntimeError, OSError, subprocess.TimeoutExpired):
            print('WARNING: could not remove the temporary folder on the host: ' + run_path, file=sys.stderr, flush=True)

def pull_folder(host, remote_path, destination, agent=AGENT_SEND):
    """Copy the plain files in one host folder into destination, which must not already hold them.
    Some hosts' connections now and then cut a copy short, so a cut-off copy is tried once more."""
    before = set(destination.iterdir())
    for attempt in (1, 2):
        process = subprocess.Popen(host.command(host.agent(agent, remote_path)), stdout=subprocess.PIPE)
        try:
            try:
                safe_extract(process.stdout, destination)
                process.stdout.read()
            finally:
                process.stdout.close()
                sent = process.wait(timeout=120)
            if not sent:
                return
            problem = f'exit {sent}'
        except (tarfile.TarError, EOFError) as error:
            problem = str(error)
        for path in set(destination.iterdir()) - before:
            path.unlink()
        if attempt == 1:
            print('Copying back was cut off part way; trying once more...', flush=True)
    raise RuntimeError(f'Copying the files back was cut off twice ({clean(problem, 120)}). Run it again.')

def run_scan(args):
    if not valid_remote_root(args.root):
        raise ValueError('--root must be an absolute path on the host.')
    host = Host(args)
    extra, references = {}, []
    for number, value in enumerate(args.reference):
        target, separator, path = value.partition('=')
        if not separator or not re.fullmatch(r'(plugin|theme):[A-Za-z0-9][A-Za-z0-9._-]{0,99}', target) or not Path(path).is_file():
            raise ValueError('Use --reference plugin:folder=LOCAL.zip or theme:folder=LOCAL.zip with an existing file.')
        name = f'reference-{number}.zip'
        extra[name] = path
        references.append((target, name))
    evidence = Path(os.path.abspath(args.evidence_dir))
    site_dir = site_directory(evidence, args.host, args.root)
    site_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    started = now()
    run_dir = site_dir / (started.strftime('%Y%m%dT%H%M%SZ') + '-' + os.urandom(3).hex())
    run_dir.mkdir(mode=0o700)
    print('Evidence folder: ' + str(run_dir), flush=True)
    with host_folder(host, args, PROGRAM_FILES, extra) as (run_path, expected):
        print('Scanning. Output from here on comes from the host.', flush=True)
        # A terminal is only needed for the hidden database password prompt.
        code = subprocess.run(host.command(remote_scan_arguments(args, run_path, references), tty=args.database)).returncode
        if code not in (0, 3, 4):
            raise RuntimeError(f'The scan on the host stopped (exit {code}).')
        scan_progress(args, 'transfer')
        print('Copying the evidence back...', flush=True)
        pull_folder(host, run_path + '/report', run_dir)
    scan_progress(args, 'timeline')
    comparison, note = compare_with_previous(site_dir, run_dir)
    timeline_problem = write_timeline(run_dir)
    scan_progress(args, 'vulnerabilities')
    vuln_line = write_vulns(run_dir, evidence, args)
    if timeline_problem or vuln_line.startswith('Vulnerability check failed'):
        scan_progress(args, 'partial')
    scan_progress(args, 'seal')
    seal_value = seal(run_dir, site_dir, {'host': args.host, 'root': args.root, 'started_utc': started.isoformat(), 'scan_exit_code': code,
                                          'program_sha256': expected, 'note': 'Records what this computer received. It cannot prove the host reported honestly.'})
    print('Sealed run ' + run_dir.name + ' (' + seal_value[:16] + '...)')
    if comparison:
        print('Changes since ' + comparison['before']['run'] + ': ' + json.dumps({k: v for k, v in comparison['counts'].items() if v and k != 'unchanged'}))
    else:
        print(note)
    print(timeline_problem or 'Timeline: ' + str(run_dir / 'timeline.html'))
    print(vuln_line)
    page = render_view(run_dir)
    report = read_report(run_dir)
    unavailable = []
    for kind in ('plugins', 'themes'):
        rows = report['checks'].get(kind)
        if isinstance(rows, list):
            unavailable.extend(clean(row.get(kind[:-1], 'unknown'), 100) for row in rows
                               if isinstance(row, dict) and row.get('reference_unavailable'))
    if unavailable:
        scan_progress(args, 'unverified')
        print('WordPress.org had no reference copy for these installed versions: ' + ', '.join(unavailable) + '.')
        print('Their files were included in the file scan. Review them against trusted copies from the supplier.')
    reviewed = sum(1 for finding in apply_reviews(report, review_records_for(report, site_dir))['findings'] if isinstance(finding, dict) and finding.get('review'))
    if reviewed:
        print(f'{reviewed} findings you reviewed as harmless are counted apart in the report.')
    print('Open the report: ' + str(page))
    return code, run_dir, comparison

def account_directory(evidence, host):
    site = site_directory(evidence, host, 'account')
    return site.with_name('account-' + site.name)

def prune_account(account_dir, keep, apply):
    """Account summaries are only an overview, so just the newest are kept."""
    stamps = sorted({p.name[:-5] for p in account_dir.iterdir() if p.is_file() and ACCOUNT_SUMMARY.fullmatch(p.name)})
    remove = stamps[:-keep]
    if apply:
        for stamp in remove:
            for suffix in ('.json', '.html'):
                (account_dir / (stamp + suffix)).unlink(missing_ok=True)
    return remove

def discover_installs(args):
    """Ask the host for its installs. The discovery program is sent for this one command; nothing is stored."""
    host = Host(args)
    raw = host.capture(host.agent((HERE / 'discover.py').read_text(encoding='utf-8'), *args.start))
    try:
        data = json.loads(raw)
        installs = data['installs']
        if not isinstance(installs, list) or not all(isinstance(i, dict) and isinstance(i.get('path'), str) and valid_remote_root(i['path']) and not CONTROL_TEXT.search(i['path']) for i in installs):
            raise ValueError('bad list')
        for key in ('config_without_core', 'unreadable'):
            if not isinstance(data.get(key), list) or not all(isinstance(item, str) for item in data[key]):
                raise ValueError('bad list')
    except (ValueError, KeyError, TypeError):
        raise RuntimeError('The host sent a list of installs that could not be read.') from None
    return data

def show_discovery(data, clean, write=print):
    for install in data['installs']:
        write(f'  {clean(install["path"], 300)}  WordPress {clean(install.get("version") or "unknown", 40)}' + ('  (inside wp-content: unusual)' if install.get('inside_wp_content') else '') + ('' if install.get('has_config') else '  (no wp-config.php here)'))
    for path in data['config_without_core']:
        write(f'  wp-config.php without WordPress core: {clean(path, 300)}')
    for path in data['unreadable']:
        write(f'  Could not read: {clean(path, 300)}')
    if data.get('truncated'):
        write('  The search hit its depth or size limit, so this list may be incomplete. Use --start to narrow it.')

def discover(args):
    monitoring = load_module('monitoring')
    data = discover_installs(args)
    print(f'{len(data["installs"])} WordPress installs found under ' + ', '.join(monitoring.clean(item, 300) for item in args.start))
    show_discovery(data, monitoring.clean)
    return 3 if data.get('truncated') else 0

def excluded(path, exclusions):
    return any(path == item or path.startswith(item + '/') for item in exclusions)

def scan_one_install(args, monitoring, config, evidence, install, nested, first):
    """Scan one install. A failure here must not stop the others, so it comes back as a row."""
    path = install['path']
    site_dir = site_directory(evidence, args.host, path)
    site_args = argparse.Namespace(**vars(args))
    # The crontab belongs to the account, so one site's report is enough.
    site_args.root, site_args.separate_sites, site_args.account_cron = path, nested, args.account_cron and first
    site_args.database, site_args.db_credentials, site_args.core_version, site_args.reference = False, None, 'auto', []
    row = {'path': path, 'version': install.get('version'), 'inside_wp_content': bool(install.get('inside_wp_content')), 'separate_sites': nested}
    try:
        with run_lock(site_dir):
            code, run_dir, comparison = run_scan(site_args)
            report = read_report(run_dir)
            counts = comparison['counts'] if comparison else None
            prepared = monitoring.prepare_report(config, site_dir / 'alert-state.json', path, report, run_dir / 'report.html', counts) if config else None
            if args.prune_keep is not None:
                prune_site(site_dir, args.prune_keep, True)
        row.update(status='scanned with gaps' if code == 3 or monitoring.failed_checks(report) else 'scanned', exit_code=code, report=str(run_dir / 'report.html'),
                   priority_counts=report.get('priority_counts', {}), file_changes={k: counts[k] for k in ('added', 'changed', 'missing')} if counts else None,
                   gaps=monitoring.failed_checks(report))
        return row, prepared
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        print('This site failed: ' + monitoring.clean(error, 400), file=sys.stderr, flush=True)
        row.update(status='failed', exit_code=2, reason=monitoring.clean(error, 400))
        return row, monitoring.prepare_failure(site_dir / 'alert-state.json', path, error) if config else None

def account_changes(account_dir, monitoring, data, coverage):
    """What changed about the account itself since it was last recorded. Nothing is claimed on a first run."""
    path = account_dir / 'installs.json'
    installs = {item['path']: item for item in data['installs']}
    try:
        known = json.loads(path.read_text(encoding='utf-8'))
        previous, previous_coverage = set(known['installs']), set(known['coverage'])
    except (OSError, ValueError, KeyError, TypeError):
        previous, previous_coverage = None, set()
    lines = []
    if previous is not None:
        for name in sorted(set(installs) - previous):
            note = ' It is inside wp-content, which is unusual: attackers sometimes plant a copy there.' if installs[name].get('inside_wp_content') else ''
            lines.append('New WordPress install: ' + monitoring.clean(name, 300) + '.' + note)
        # A cut-short search cannot say something has gone.
        if not data.get('truncated'):
            lines += ['WordPress install no longer found: ' + monitoring.clean(name, 300) for name in sorted(previous - set(installs))]
    lines += [monitoring.clean(item, 400) for item in coverage if item not in previous_coverage]
    def commit():
        pending = path.with_name('installs.json.tmp')
        pending.write_text(json.dumps({'installs': sorted(installs), 'coverage': coverage}, indent=1), encoding='utf-8')
        os.replace(pending, path)
    return {'due': bool(lines), 'account': True, 'subject': None, 'body': '\n'.join(lines), 'commit': commit}, lines

def render_account_summary(summary):
    """A self-contained overview page. Every value from the host is escaped."""
    escape = lambda value: html.escape(str(value), quote=True)
    page = ['<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">',
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
            '<title>Sentinel account summary</title><style>',
            ':root{--ink:#182433;--muted:#566476;--line:#d5dce5;--panel:#f3f6f9;--bad:#a4161a;--warn:#b45309;--link:#1d4ed8;--bg:#fff}',
            '@media (prefers-color-scheme:dark){:root{--ink:#e6ebf1;--muted:#a3afbd;--line:#3a4654;--panel:#222b35;--bad:#ff8f8f;--warn:#f0b35a;--link:#8ab4ff;--bg:#151b22}}',
            'body{font:16px/1.5 system-ui,sans-serif;margin:0 auto;padding:2em 1em;max-width:1400px;color:var(--ink);background:var(--bg)}a{color:var(--link)}h1{margin:0 0 .2em}',
            '.meta{color:var(--muted);font-size:.9em;overflow-wrap:anywhere}.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:.5em .7em;border-bottom:1px solid var(--line);vertical-align:top}',
            'th{background:var(--panel);font-size:.85em}td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}.path{overflow-wrap:anywhere;min-width:16em;font-weight:600}.note{display:block;font-weight:400;color:var(--muted);font-size:.9em}',
            '.bad{color:var(--bad);font-weight:600}.warn{color:var(--warn);font-weight:600}li{margin:.4em 0;overflow-wrap:anywhere}',
            '</style><h1>Account summary</h1>',
            f'<p class="meta">{escape(summary["host"])} · {escape(summary["created_utc"])} · Sentinel account scan</p>',
            f'<p>{summary["scanned"]} of {len(summary["sites"])} WordPress installs scanned. Findings need review and are not malware verdicts. No findings would not mean a site is clean.</p>']
    if summary['account_changes']:
        page.append('<h2>Changes on the account</h2><ul>' + ''.join(f'<li>{escape(line)}</li>' for line in summary['account_changes']) + '</ul>')
    page.append('<h2>Sites</h2><div class="scroll"><table><tr><th>Site</th><th>WordPress</th><th>Status</th><th class="n">High</th><th class="n">Medium</th><th class="n">Review</th><th class="n">Info</th><th>Files since last run</th></tr>')
    for row in summary['sites']:
        counts = row.get('priority_counts') or {}
        status_class = {'failed': 'bad', 'scanned with gaps': 'warn', 'not scanned: limit reached': 'bad'}.get(row['status'], '')
        notes = ['Inside wp-content: unusual location.'] if row.get('inside_wp_content') else []
        if row.get('separate_sites'):
            notes.append('Scanned separately: ' + ', '.join(row['separate_sites']))
        if row.get('reason'):
            notes.append(row['reason'])
        notes += row.get('gaps') or []
        name = escape(row['path'])
        if row.get('report'):
            href = urllib.parse.quote(os.path.relpath(row['report'], summary['_folder']).replace(os.sep, '/'), safe='/')
            name = f'<a href="{escape(href)}">{name}</a>'
        changes = row.get('file_changes')
        changed = 'First run' if row.get('report') and not changes else ', '.join(f'{v} {k}' for k, v in changes.items() if v) or 'None' if changes else ''
        cells = ''.join(f'<td class="n{" bad" if level == "high" and counts.get(level) else ""}">{escape(counts.get(level, "")) }</td>' for level in ('high', 'medium', 'review', 'info'))
        page.append(f'<tr><td class="path">{name}' + ''.join(f'<span class="note">{escape(note)}</span>' for note in notes) + f'</td><td>{escape(row.get("version") or "")}</td><td class="{status_class}">{escape(row["status"])}</td>{cells}<td>{escape(changed)}</td></tr>')
    page.append('</table></div>')
    for title, key in (('wp-config.php without WordPress core', 'config_without_core'), ('Folders that could not be read', 'unreadable')):
        if summary[key]:
            page.append(f'<h2>{title}</h2><ul>' + ''.join(f'<li>{escape(item)}</li>' for item in summary[key]) + '</ul>')
    page.append(f'<h2>What was searched</h2><p class="meta">{escape(", ".join(summary["starts"]))}. Only WordPress installs under these folders were scanned. Other software and other accounts were not.' + (' The search hit its limit, so it may be incomplete.' if summary['truncated'] else '') + '</p>')
    return ''.join(page)

def scan_account(args, monitoring, config, evidence, account_dir, label):
    data = discover_installs(args)
    if not data['installs']:
        raise RuntimeError('No WordPress installs were found under: ' + ', '.join(args.start))
    exclusions = [item.rstrip('/') for item in args.exclude]
    chosen = [item for item in data['installs'] if not excluded(item['path'], exclusions)]
    over_limit, chosen = chosen[args.max_sites:], chosen[:args.max_sites]
    print(f'{len(data["installs"])} WordPress installs found; scanning {len(chosen)}.', flush=True)
    show_discovery(data, monitoring.clean, lambda line: print(line, flush=True))
    paths = [item['path'] for item in chosen]
    rows, prepared = [], []
    for number, install in enumerate(chosen, 1):
        print(f'\n=== [{number}/{len(chosen)}] {monitoring.clean(install["path"], 300)}', flush=True)
        # Only skip a nested install that really is being scanned on its own.
        nested = [other[len(install['path']) + 1:] for other in paths if other.startswith(install['path'] + '/')]
        row, item = scan_one_install(args, monitoring, config, evidence, install, nested, number == 1)
        rows.append(row)
        if item:
            prepared.append(item)
    for install in data['installs']:
        if excluded(install['path'], exclusions):
            rows.append({'path': install['path'], 'version': install.get('version'), 'status': 'excluded by --exclude', 'inside_wp_content': bool(install.get('inside_wp_content'))})
    rows += [{'path': item['path'], 'version': item.get('version'), 'status': 'not scanned: limit reached', 'inside_wp_content': bool(item.get('inside_wp_content'))} for item in over_limit]
    coverage = []
    if data.get('truncated'):
        coverage.append('The search for installs hit its limit, so some may have been missed.')
    coverage += [f'Not scanned because --max-sites is {args.max_sites}: {item["path"]}' for item in over_limit]
    account_item, change_lines = account_changes(account_dir, monitoring, data, coverage)
    stamp = 'summary-' + now().strftime('%Y%m%dT%H%M%SZ') + '-' + os.urandom(3).hex()
    summary = {'format': 'sentinel-account-summary-1', 'host': args.host, 'created_utc': now().isoformat(), 'starts': data.get('starts', []), 'truncated': bool(data.get('truncated')),
               'scanned': sum(row['status'].startswith('scanned') for row in rows), 'account_changes': change_lines, 'sites': rows,
               'config_without_core': data['config_without_core'], 'unreadable': data['unreadable'], 'excluded': exclusions,
               'note': 'Overview of the scans below. Not a verdict on any site.'}
    (account_dir / (stamp + '.json')).write_text(json.dumps(summary, indent=2), encoding='utf-8')
    (account_dir / (stamp + '.html')).write_text(render_account_summary(dict(summary, _folder=str(account_dir))), encoding='utf-8')
    location = account_dir / (stamp + '.html')
    alert_failed = False
    if config:
        prepared.append(monitoring.prepare_report(config, account_dir / 'alert-state.json', label, {'findings': [], 'checks': {}}, location))
        prepared.append(account_item)
        outcome = monitoring.send_digest(config, label, prepared, len(chosen), location)
        alert_failed = bool(outcome['failures'])
        if alert_failed:
            print('WARNING: alert not delivered (' + '; '.join(outcome['failures']) + '). It will be tried again next run.', file=sys.stderr)
        else:
            print('Alert sent.' if outcome['sent'] else 'No alert needed: nothing new or changed since the last alert.')
    else:
        account_item['commit']()
    if args.prune_keep is not None:
        prune_account(account_dir, args.prune_keep, True)
    print('\nSite results:')
    for row in rows:
        print(f'  {monitoring.clean(row["path"], 300)}: {row["status"]}' + (' ' + json.dumps(row['priority_counts']) if row.get('priority_counts') else ''))
    for line in change_lines:
        print('  ' + line)
    print('Open the account summary: ' + str(location))
    codes = [row['exit_code'] for row in rows if 'exit_code' in row]
    if 2 in codes:
        return 2
    if alert_failed:
        return monitoring.EXIT_ALERT_FAILED
    if 4 in codes:
        return 4
    return 3 if 3 in codes or coverage else 0

def scan_all(args):
    """Scan every install found. One failing site does not stop the rest, and a failed search still alerts."""
    monitoring = load_module('monitoring')
    config = monitoring.load_config(args.alert_config) if args.alert_config else None
    if args.prune_keep is not None and args.prune_keep < 1:
        raise ValueError('--prune-keep must be at least 1.')
    if args.max_sites < 1:
        raise ValueError('--max-sites must be at least 1.')
    evidence = Path(os.path.abspath(args.evidence_dir))
    account_dir = account_directory(evidence, args.host)
    label = (config or {}).get('site_name') or args.host.split('@')[-1]
    try:
        with run_lock(account_dir):
            return scan_account(args, monitoring, config, evidence, account_dir, label)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        if config:
            outcome = monitoring.process_failure(config, account_dir / 'alert-state.json', label, error)
            if outcome['failures']:
                print('WARNING: failure alert not delivered (' + '; '.join(outcome['failures']) + ').', file=sys.stderr)
        raise

def verify(args):
    evidence = Path(os.path.abspath(args.evidence_dir))
    status = 0
    sites = [p for p in sorted(evidence.iterdir()) if (p / 'chain.json').is_file()] if evidence.is_dir() else []
    if not sites:
        print('No sealed evidence found in ' + str(evidence))
        return 2
    for site_dir in sites:
        covered = set()
        # chain.json is the live chain. Earlier chains kept alongside it, such as chain-2026-11-02.json, are checked too.
        for chain_path in [site_dir / 'chain.json'] + sorted(p for p in site_dir.glob('chain-*.json') if re.fullmatch(r'chain-[A-Za-z0-9._-]{1,60}\.json', p.name)):
            try:
                problems, runs, runs_covered = verify_chain(site_dir, chain_path.name)
                covered |= runs_covered
            except (OSError, ValueError, KeyError, TypeError) as error:
                problems, runs = [chain_path.name + ' could not be read: ' + type(error).__name__], 0
            label = site_dir.name + ('' if chain_path.name == 'chain.json' else ' (' + chain_path.name + ')')
            print(f'{label}: {runs} runs, ' + ('all match' if not problems else f'{len(problems)} problems'))
            for problem in problems:
                print('  ' + problem)
                status = 1
        notes = uncovered_runs(site_dir, covered)
        if notes:
            # Not counted as problems: these runs have no chain to check against, which is a gap, not a mismatch.
            print(f'  {len(notes)} run folders not covered by a chain:')
            for note in notes:
                print('    ' + note)
    return status

def parser():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    sub = p.add_subparsers(dest='action', required=True)
    compare = sub.add_parser('compare-saved', help='Compare two local scan folders offline')
    for option in ('baseline', 'current', 'output'):
        compare.add_argument('--' + option, required=True, type=Path)
    def connection(c):
        c.add_argument('--host', required=True, help='SSH target, such as user@example.com')
        c.add_argument('--port', type=int)
        c.add_argument('--identity', type=Path, help='SSH private key file')
        c.add_argument('--ssh-command', default='ssh', help='SSH program to use')
        c.add_argument('--remote-python', default='python3')
        c.add_argument('--unattended', action='store_true', help='For scheduled runs: fail rather than wait for any answer')
    def scanning(c):
        c.add_argument('--evidence-dir', default='sentinel-evidence', help='Folder on this computer for evidence')
        c.add_argument('--remote-temp', default='~', help='Host folder for the temporary run folder. Must be outside every website.')
        c.add_argument('--core', action='store_true')
        c.add_argument('--locale', default='auto', help='Language edition for --core, such as en_GB. Default: read from the site')
        for flag in ('plugins', 'themes', 'persistence', 'account-cron'):
            c.add_argument('--' + flag, action='store_true')
        c.add_argument('--db-from-wp-config', action='store_true', help='Check the database without prompting, reading its details from wp-config.php on the host as text')
        c.add_argument('--alert-config', type=Path, help='Alert settings on this computer: tell you about new or changed findings and failures')
        c.add_argument('--prune-keep', type=int, help='After a successful run, permanently remove older runs, keeping the first and this many newest')
        c.add_argument('--max-file-mb', type=int, default=20)
        c.add_argument('--max-files', type=int)
        c.add_argument('--db-row-limit', type=int)
        c.add_argument('--db-value-limit', type=int)
        c.add_argument('--php')
        c.add_argument('--fail-on', choices=['high', 'medium', 'review', 'info'])
        c.add_argument('--vuln-key-file', type=Path, help='File holding your Wordfence Intelligence API key, for the vulnerability check; or set WORDFENCE_API_KEY')
        c.add_argument('--no-vuln-check', action='store_true', help='Skip checking installed versions for known vulnerabilities')
    def search(c):
        c.add_argument('--start', action='append', help='Host folder to search; repeatable. Default: your home folder')
    c = sub.add_parser('scan', allow_abbrev=False, help='Run a scan on the host and bring the evidence back')
    c.add_argument('--progress', action='store_true', help=argparse.SUPPRESS)
    connection(c)
    scanning(c)
    c.add_argument('--root', required=True, help='Absolute path of the WordPress site on the host')
    c.add_argument('--core-version', default='auto')
    c.add_argument('--database', action='store_true')
    c.add_argument('--db-credentials', help='Check the database without prompting, using this private JSON file on the host')
    c.add_argument('--reference', action='append', default=[], help='plugin:folder=LOCAL.zip or theme:folder=LOCAL.zip; uploaded for this run only')
    c = sub.add_parser('discover', allow_abbrev=False, help='List the WordPress installs on the account without scanning them')
    connection(c)
    search(c)
    c = sub.add_parser('scan-all', allow_abbrev=False, help='Find every WordPress install on the account and scan each one')
    connection(c)
    scanning(c)
    search(c)
    c.add_argument('--exclude', action='append', default=[], help='Absolute host path to leave out, with anything inside it; repeatable')
    c.add_argument('--max-sites', type=int, default=50, help='Scan at most this many installs; any others are reported as not scanned')
    c = sub.add_parser('verify', allow_abbrev=False, help='Check that saved evidence has not changed since it was sealed')
    c.add_argument('--evidence-dir', default='sentinel-evidence')
    c = sub.add_parser('prune', allow_abbrev=False, help='Preview or remove older runs, keeping the first and the newest')
    c.add_argument('--evidence-dir', default='sentinel-evidence')
    c.add_argument('--keep', type=int, required=True, help='How many of the newest runs to keep for each site')
    c.add_argument('--apply', action='store_true', help='Permanently remove the folders listed in the preview')
    c = sub.add_parser('checklist', allow_abbrev=False, help='Build a post-incident checklist from one run')
    c.add_argument('--run', type=Path, required=True, help='A run folder inside the evidence folder')
    def quarantining(c):
        connection(c)
        c.add_argument('--root', required=True, help='Absolute path of the WordPress site on the host')
        c.add_argument('--remote-temp', default='~', help='Host folder for the temporary run folder. Must be outside every website.')
    for name, text in (('quarantine-plan', 'Make a list of files to move out of the website, from a saved scan. Changes nothing'),
                       ('replace-plan', 'Make a list of core, plugin and theme files to swap for verified clean copies, from a saved scan. Changes nothing'),
                       ('db-plan', 'Make a list of flagged code to remove from database entries, from a saved scan. Changes nothing')):
        c = sub.add_parser(name, allow_abbrev=False, help=text)
        quarantining(c)
        c.add_argument('--run', type=Path, required=True, help='A run folder inside the evidence folder')
        c.add_argument('--private-dir', default='~/wp-sentinel-private', help='Private folder on the host, outside every website, for lists and moved files')
        if name == 'quarantine-plan':
            c.add_argument('--component', help='Make a separate list for one unverified plugin or theme path')
            c.add_argument('--priority', choices=('high', 'medium', 'review'), default='high', help='Include findings at this priority or higher')
            c.add_argument('--include-critical', action='store_true', help='Allow files WordPress needs in order to run')
        elif name == 'db-plan':
            c.add_argument('--php', default='php', help='PHP command on the host')
        else:
            c.add_argument('--from-quarantine', nargs=2, metavar=('LIST', 'GROUP'))
            c.add_argument('--quarantined-file', help='Limit a quarantine group to this one file')
            c.add_argument('--trusted-zip', type=Path, help='Trusted local ZIP for a quarantined plugin or theme')
            c.add_argument('--locale', default='auto', help='Language edition of the WordPress core copy, such as en_GB. Default: read from the site')
            c.add_argument('--core-version', help='WordPress version of the core copy. Default: read from the site')
    for name, text in (('quarantine', 'Check a list, or with --apply move its files out of the website'), ('restore', 'Check, or with --apply put back, files a list moved'),
                       ('replace', 'Check a list, or with --apply swap its files for clean copies'), ('replace-undo', 'Check, or with --apply change back, files a list swapped'),
                       ('db-fix', 'Check a list, or with --apply remove its flagged code from the database'),
                       ('db-undo', 'Check, or with --apply put back, database entries a list changed')):
        c = sub.add_parser(name, allow_abbrev=False, help=text)
        quarantining(c)
        c.add_argument('--plan', type=Path, required=True, help='The list folder made by quarantine-plan, replace-plan or db-plan')
        if name.startswith('db-'):
            c.add_argument('--php', default='php', help='PHP command on the host')
        c.add_argument('--apply', action='store_true')
        c.add_argument('--plan-sha256', help='From checking this exact list')
        if name in ('quarantine', 'replace', 'db-fix'):
            c.add_argument('--limit', type=int, help='Change at most this many files now; check again and repeat for the rest')
            c.add_argument('--skip-problems', action='store_true', help='Leave files that differ from the list where they are, and do the rest')
        else:
            c.add_argument('--only', action='append', default=[], help='Undo only this file, relative to the site; repeatable')
    c = sub.add_parser('review', allow_abbrev=False, help='Record that you checked a finding and it is harmless. Kept on this computer; it lapses if the file changes')
    c.add_argument('--run', type=Path, required=True, help='A run folder inside the evidence folder')
    c.add_argument('--finding', type=int, required=True, help='The finding number, as shown in the report (#1, #2, ...)')
    c.add_argument('--sha256', required=True, help="The finding's SHA-256, as shown in the report")
    c.add_argument('--note', required=True, help='What you checked, and why it is harmless')
    c.add_argument('--decision', choices=('benign', 'withdraw'), default='benign', help='withdraw cancels an earlier review')
    c = sub.add_parser('report', allow_abbrev=False, help='Rebuild a run\'s report page with your reviews applied, and print where it is')
    c.add_argument('--run', type=Path, required=True, help='A run folder inside the evidence folder')
    c = sub.add_parser('alert-test', allow_abbrev=False, help='Send a test alert')
    c.add_argument('--alert-config', type=Path, required=True)
    c.add_argument('--site-name', default='test')
    return p

def elevated():
    """Whether this is a Windows administrator window, whose new folders the normal account cannot open."""
    if os.name != 'nt':
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (OSError, AttributeError):
        return False

ADMIN_WARNING = ('WARNING: this window is running as administrator. Evidence folders made from here can only be opened '
                 'from administrator windows, so reports may show as blank pages. Use a normal PowerShell window. '
                 'See "RUN AS ADMINISTRATOR" in REMOTE.txt to unlock folders already made.')

def main(argv=None):
    args = parser().parse_args(argv)
    os.umask(0o077)
    if args.action in ('scan', 'scan-all', 'checklist', 'quarantine-plan', 'replace-plan', 'db-plan') and elevated():
        print(ADMIN_WARNING, file=sys.stderr, flush=True)
    if getattr(args, 'start', False) is None:
        args.start = ['~']
    try:
        return {'scan': scan, 'compare-saved': compare_saved, 'discover': discover, 'scan-all': scan_all, 'verify': verify, 'prune': prune, 'checklist': make_checklist, 'alert-test': alert_test,
                'review': record_review, 'report': open_report, 'quarantine-plan': lambda a: make_list(a, 'quarantine'), 'replace-plan': lambda a: make_list(a, 'replace'), 'db-plan': lambda a: make_list(a, 'dbfix'),
                **{name: lambda a, name=name: batch_step(a, name) for name in STEPS}}[args.action](args)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        print('Stopped: ' + str(error), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print('Interrupted. The temporary folder is removed when possible; evidence may be incomplete.', file=sys.stderr)
        return 130

if __name__ == '__main__':
    raise SystemExit(main())
