#!/usr/bin/env python3
"""WordPress Sentinel command line."""
import argparse
import datetime
import importlib.util
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import uuid

# Leave no __pycache__ folders behind on the host.
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('sentinel_paths', HERE / 'quarantine.py')
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
FORMAT = 'sentinel-profile-1'
FIELDS = {'format', 'root', 'private_dir', 'core_version', 'locale'}

def validate(profile, filename):
    if not isinstance(profile, dict) or set(profile) not in (FIELDS, FIELDS | {'references'}) or profile.get('format') != FORMAT:
        raise ValueError('Unsupported profile fields. Credentials are not supported in profiles.')
    if not all(isinstance(profile[k], str) for k in FIELDS):
        raise ValueError('Profile values must be strings.')
    if not Path(profile['root']).is_absolute() or not Path(profile['private_dir']).is_absolute():
        raise ValueError('Profile paths must be absolute.')
    root, private = q.setup(Path(profile['root']), Path(profile['private_dir']), allow_backup=True)
    filename = q.no_links(filename)
    if root == filename or root in filename.parents:
        raise ValueError('Keep profiles outside the website root.')
    if not private.is_dir():
        raise ValueError('Private directory must already exist.')
    if os.name == 'posix' and private.stat().st_mode & 0o077:
        raise ValueError('Private directory must have permissions 700. Use a dedicated folder outside the site. On Linux, create one with mkdir -m 700 FOLDER.')
    refs = profile.get("references", [])
    if not isinstance(refs, list) or len(refs) > 100:
        raise ValueError("Expected at most 100 saved references")
    targets = set()
    for ref in refs:
        target, path = reference_parts(ref, root)
        if not Path(ref.split('=', 1)[1]).is_absolute() or target in targets:
            raise ValueError("Saved reference paths must be absolute and targets unique")
        targets.add(target)
    return root, private

def reference_parts(value, root):
    if not isinstance(value, str) or '=' not in value:
        raise ValueError('Use plugin:directory=ZIP or theme:directory=ZIP')
    target, path = value.split('=', 1)
    if not re.fullmatch(r'(plugin|theme):[A-Za-z0-9][A-Za-z0-9._-]{0,99}', target) or not path:
        raise ValueError('Invalid reference target/path')
    safe = q.no_links(path)
    if safe == root or root in safe.parents:
        raise ValueError('Keep reference ZIPs outside the website')
    return target, str(safe)


def read_profile(filename):
    filename = q.no_links(filename)
    if filename.stat().st_size > 16384:
        raise ValueError('Profile too large.')
    if os.name == 'posix' and filename.stat().st_mode & 0o077:
        raise ValueError('Profile must have permissions 600.')
    raw, _ = q.read_regular(filename)
    profile = json.loads(raw)
    validate(profile, filename)
    return profile

def parser():
    version = re.search(r"^VERSION = '([^']+)'", (HERE / 'sentinel.py').read_text('utf-8'), re.M)[1]
    p = argparse.ArgumentParser(description=f'WordPress Sentinel {version}: one entry point, explicit operations.', allow_abbrev=False)
    p.add_argument('--version', action='version', version='WP Sentinel ' + version)
    p.add_argument('--profile', required=True, type=Path)
    sub = p.add_subparsers(dest='command', required=True)
    c = sub.add_parser('init', allow_abbrev=False)
    c.add_argument('--root', required=True, type=Path, help='WordPress root or unpacked backup folder containing wp-content')
    c.add_argument('--private-dir', required=True, type=Path)
    c.add_argument('--core-version', default='')
    c.add_argument('--locale', default='en_US')
    sub.add_parser('show')
    c = sub.add_parser('file-summary', allow_abbrev=False, help='Print coarse local text indicators without file contents, paths or hashes')
    c.add_argument('--file', required=True, help='Site-relative file in this profile')
    c = sub.add_parser('save-references', allow_abbrev=False)
    c.add_argument('--output', type=Path, required=True)
    c.add_argument('--reference', action='append', required=True)
    c = sub.add_parser('changes', allow_abbrev=False)
    c.add_argument('--before', type=Path, required=True)
    c.add_argument('--after', type=Path, required=True)
    c = sub.add_parser('file-changes', allow_abbrev=False)
    c.add_argument('--before', type=Path, required=True)
    c.add_argument('--after', type=Path, required=True)
    c = sub.add_parser('timeline', allow_abbrev=False)
    c.add_argument('--inventory', type=Path, required=True)
    c.add_argument('--since', help='List only entries modified or changed on or after this UTC date, such as 2026-10-01')
    c.add_argument('--limit', type=int, help='Rows per table in the HTML page')
    c = sub.add_parser('vulns', allow_abbrev=False)
    c.add_argument('--report', type=Path, required=True)
    c.add_argument('--key-file', type=Path, help='File holding your Wordfence Intelligence API key, permissions 600; or set WORDFENCE_API_KEY')
    c = sub.add_parser('checklist', allow_abbrev=False)
    c.add_argument('--report', type=Path, required=True)
    c.add_argument('--vulns', type=Path, help='vulnerabilities.json from the vulns command')
    c.add_argument('--timeline', type=Path, help='timeline.json from the timeline command')
    for scan_name in ('scan', 'routine-check'):
        c = sub.add_parser(scan_name, allow_abbrev=False)
        c.add_argument('--file-inventory', action='store_true')
        c.add_argument('--watch-file', action='append', default=[], help='Flag an exact relative path whenever present. Repeat for multiple files.')
        c.add_argument('--no-saved-references', action='store_true')
        c.add_argument('--max-file-mb', type=int, default=20)
        c.add_argument('--max-files', type=int)
        c.add_argument('--db-row-limit', type=int)
        c.add_argument('--db-value-limit', type=int)
        c.add_argument('--php')
        c.add_argument('--fail-on', choices=['high', 'medium', 'review', 'info'])
        for flag in ['database', 'plugins', 'themes', 'persistence', 'account-cron', 'core']:
            c.add_argument('--' + flag, action='store_true')
        c.add_argument('--db-from-wp-config', action='store_true', help='Check the database without prompting, reading its details from wp-config.php as text')
        c.add_argument('--db-credentials', type=Path, help='Check the database without prompting, using this private JSON file')
        c.add_argument('--reference', action='append', default=[])
        if scan_name == 'scan':
            c.add_argument('--baseline', type=Path, help='Report folder from an earlier scan of a copy you trust')
        if scan_name == 'routine-check':
            c.add_argument('--before', type=Path, help='Optional explicit earlier inventory; otherwise select newest valid finished inventory')
            c.add_argument('--alert-config', type=Path, help='Alert settings: tell you about new or changed findings and failures')
            c.add_argument('--prune-keep', type=int, help='After a successful run, permanently remove older report folders, keeping the first and this many newest')
    c = sub.add_parser('prune', allow_abbrev=False)
    c.add_argument('--keep', type=int, required=True)
    c.add_argument('--apply', action='store_true')
    c = sub.add_parser('alert-test', allow_abbrev=False)
    c.add_argument('--alert-config', type=Path, required=True)
    sub.add_parser('summary')
    sub.add_parser('inventory')
    sub.add_parser('db-inventory')
    for name in ['file-quarantine', 'file-restore', 'db-replace', 'db-restore', 'db-verify']:
        c = sub.add_parser(name, allow_abbrev=False)
        if name == 'file-quarantine':
            c.add_argument('--file', required=True)
        elif name == 'db-replace':
            c.add_argument('--post-id', type=int, required=True)
            c.add_argument('--replacement', type=Path, required=True)
        else:
            c.add_argument('--id', required=True)
        if name != 'db-verify':
            c.add_argument('--apply', action='store_true')
            c.add_argument('--sha256')
        if name in ['db-replace', 'db-restore']:
            c.add_argument('--row-sha256')
            c.add_argument('--replacement-sha256')
            c.add_argument('--maintenance-window', action='store_true')
        if name.startswith('db-'):
            c.add_argument('--php')
    c = sub.add_parser('batch-plan', allow_abbrev=False, help='Make a reviewable list of files to quarantine from a report. Changes nothing.')
    c.add_argument('--report', type=Path, required=True)
    c.add_argument('--priority', choices=['high', 'medium', 'review'], default='high', help='Include findings at this priority or higher')
    c.add_argument('--rule', action='append', default=[], help='Only this rule; repeatable')
    c.add_argument('--path', action='append', default=[], help='Only this file or folder, relative to the site; repeatable')
    c.add_argument('--include-critical', action='store_true', help='Allow files WordPress needs in order to run')
    for name in ['batch-quarantine', 'batch-restore']:
        c = sub.add_parser(name, allow_abbrev=False)
        c.add_argument('--plan', type=Path, required=True)
        c.add_argument('--apply', action='store_true')
        c.add_argument('--plan-sha256')
        if name == 'batch-quarantine':
            c.add_argument('--limit', type=int, help='Move at most this many files now; run again for the rest')
            c.add_argument('--skip-problems', action='store_true', help='Leave files that differ from the plan where they are, and move the rest')
        else:
            c.add_argument('--only', action='append', default=[], help='Restore only this file; repeatable')
    c = sub.add_parser('replace-plan', allow_abbrev=False, help='Fetch verified clean copies for a report, and list what would be replaced. Changes nothing on the site.')
    c.add_argument('--report', type=Path, required=True)
    c.add_argument('--rule', action='append', default=[], help='Only this rule; repeatable')
    c.add_argument('--path', action='append', default=[], help='Only this file or folder, relative to the site; repeatable')
    c.add_argument('--reference', action='append', default=[], help='Your own trusted copy: plugin:folder=/path/file.zip or theme:folder=/path/file.zip')
    c.add_argument('--no-saved-references', action='store_true')
    for name in ['replace-apply', 'replace-undo']:
        c = sub.add_parser(name, allow_abbrev=False)
        c.add_argument('--plan', type=Path, required=True)
        c.add_argument('--apply', action='store_true')
        c.add_argument('--plan-sha256')
        if name == 'replace-apply':
            c.add_argument('--limit', type=int, help='Replace at most this many files now; run again for the rest')
            c.add_argument('--skip-problems', action='store_true', help='Leave files that differ from the plan alone, and replace the rest')
        else:
            c.add_argument('--only', action='append', default=[], help='Undo only this file; repeatable')
    c = sub.add_parser('review', allow_abbrev=False)
    c.add_argument('--report', type=Path, required=True)
    c.add_argument('--finding-index', type=int, required=True)
    c.add_argument('--sha256', required=True)
    c.add_argument('--note', required=True)
    c.add_argument('--decision', choices=['benign', 'withdraw'], default='benign')
    return p

def command(args, profile):
    root, private = validate(profile, args.profile)
    common = ['--root', str(root)]
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:8]
    name = args.command
    if not (root / 'wp-includes').is_dir() and name not in ('scan', 'changes', 'file-changes', 'timeline', 'vulns', 'checklist'):
        raise ValueError('This operation needs a full WordPress installation. Use scan for a wp-content backup.')
    if name == 'scan':
        tail = common + ['--output', str(private / ('report-' + stamp)), '--max-file-mb', str(args.max_file_mb)]
        if args.file_inventory:
            tail += ['--file-inventory']
        for path in getattr(args, 'watch_file', []):
            tail.append('--watch-file=' + path)
        if args.core:
            if not (root / 'wp-includes').is_dir():
                raise ValueError('Cannot check core in a backup without wp-includes. Omit --core.')
            if not profile['core_version']:
                raise ValueError('Profile has no core version. Create a new profile with a reviewed version, or --core-version auto.')
            tail += ['--core-version', profile['core_version'], '--locale', profile['locale']]
        for flag in ['database', 'db-from-wp-config', 'plugins', 'themes', 'persistence', 'account-cron']:
            if getattr(args, flag.replace('-', '_')):
                tail.append('--' + flag)
        for flag in ['db-credentials', 'max-files', 'db-row-limit', 'db-value-limit', 'php', 'fail-on', 'baseline']:
            value = getattr(args, flag.replace('-', '_'), None)
            if value is not None:
                tail += ['--' + flag, str(value)]
        tail += ['--command-profile', str(args.profile)]
        refs = [] if args.no_saved_references else list(profile.get('references', []))
        refs += args.reference
        targets = set()
        for reference in refs:
            target, path = reference_parts(reference, root)
            if target in targets:
                raise ValueError('Duplicate reference target; use --no-saved-references to replace saved mappings')
            targets.add(target)
            if not Path(path).is_file():
                raise ValueError('Reference ZIP is missing: ' + path)
            reference = target + '=' + path
            tail += ['--reference', reference]
        script = 'sentinel.py'
    elif name == 'file-changes':
        script = 'file_changes.py'
        tail = common + ['--before', str(args.before), '--after', str(args.after), '--output', str(private / ('file-changes-' + stamp))]
    elif name == 'timeline':
        script = 'timeline.py'
        tail = common + ['--inventory', str(args.inventory), '--output', str(private / ('timeline-' + stamp))]
        for flag in ['since', 'limit']:
            if getattr(args, flag) is not None:
                tail += ['--' + flag, str(getattr(args, flag))]
    elif name == 'vulns':
        script = 'vulns.py'
        tail = ['--report', str(args.report), '--output', str(private / ('vulns-' + stamp)), '--cache', str(private / 'vuln-feed')]
        if args.key_file:
            tail += ['--key-file', str(args.key_file)]
    elif name == 'checklist':
        script = 'checklist.py'
        scan = 'python3 -I -S sentinelctl.py --profile ' + str(args.profile) + ' scan --file-inventory --core --plugins --themes --persistence'
        tail = ['--report', str(args.report), '--output', str(private / ('checklist-' + stamp)), '--scan-command', scan,
                '--monitor-command', 'python3 -I -S sentinelctl.py --profile ' + str(args.profile) + ' routine-check --core --plugins --persistence --alert-config ../alerts.json']
        for flag in ['vulns', 'timeline']:
            if getattr(args, flag):
                tail += ['--' + flag, str(getattr(args, flag))]
    elif name == 'changes':
        script = 'changes.py'
        tail = common + ['--before', str(args.before), '--after', str(args.after),
                         '--reviews', str(private / 'review-notes'),
                         '--output', str(private / ('changes-' + stamp))]
    elif name in ['summary', 'inventory', 'db-inventory', 'review']:
        script = 'manage.py'
        tail = [{'summary': 'consolidate', 'db-inventory': 'database-inventory'}.get(name, name)] + common
        if name in ['summary', 'inventory']:
            tail += ['--store', str(private / 'quarantine-store')]
        if name in ['summary', 'db-inventory']:
            tail += ['--db-store', str(private / 'db-quarantine-store')]
        if name in ['summary', 'review']:
            tail += ['--reviews', str(private / 'review-notes')]
        if name == 'summary':
            tail += ['--reports-dir', str(private), '--output', str(private / ('summary-' + stamp))]
        if name == 'review':
            for key in ['report', 'finding_index', 'sha256', 'note', 'decision']:
                tail += ['--' + key.replace('_', '-'), str(getattr(args, key))]
    elif name == 'batch-plan':
        script = 'batch.py'
        tail = ['plan'] + common + ['--report', str(args.report), '--reviews', str(private / 'review-notes'), '--output', str(private / ('batch-' + stamp)), '--priority', args.priority]
        for item in args.rule:
            tail += ['--rule', item]
        for item in args.path:
            tail += ['--path', item]
        if args.include_critical:
            tail.append('--include-critical')
    elif name in ['batch-quarantine', 'batch-restore']:
        script = 'batch.py'
        tail = [name.split('-')[1]] + common + ['--store', str(private / 'quarantine-store'), '--plan', str(args.plan)]
        if args.plan_sha256:
            tail += ['--plan-sha256', args.plan_sha256]
        for flag in ['apply', 'skip_problems']:
            if getattr(args, flag, False):
                tail.append('--' + flag.replace('_', '-'))
        if getattr(args, 'limit', None) is not None:
            tail += ['--limit', str(args.limit)]
        for item in getattr(args, 'only', []):
            tail += ['--only', item]
    elif name == 'replace-plan':
        script = 'replace.py'
        tail = ['plan'] + common + ['--report', str(args.report), '--reviews', str(private / 'review-notes'), '--output', str(private / ('replace-' + stamp)), '--locale', profile['locale']]
        if profile['core_version'] not in ('', 'auto'):
            tail += ['--core-version', profile['core_version']]
        for item in args.rule:
            tail += ['--rule', item]
        for item in args.path:
            tail += ['--path', item]
        for reference in ([] if args.no_saved_references else list(profile.get('references', []))) + args.reference:
            target, path = reference_parts(reference, root)
            if not Path(path).is_file():
                raise ValueError('Reference ZIP is missing: ' + path)
            tail += ['--reference', target + '=' + path]
    elif name in ['replace-apply', 'replace-undo']:
        script = 'replace.py'
        tail = [name.split('-')[1]] + common + ['--store', str(private / 'quarantine-store'), '--plan', str(args.plan)]
        if args.plan_sha256:
            tail += ['--plan-sha256', args.plan_sha256]
        for flag in ['apply', 'skip_problems']:
            if getattr(args, flag, False):
                tail.append('--' + flag.replace('_', '-'))
        if getattr(args, 'limit', None) is not None:
            tail += ['--limit', str(args.limit)]
        for item in getattr(args, 'only', []):
            tail += ['--only', item]
    else:
        database = name.startswith('db-')
        script = 'db-content.py' if database else 'quarantine.py'
        tail = [name.split('-', 1)[1]] + common + ['--store', str(private / ('db-quarantine-store' if database else 'quarantine-store'))]
        for key in ['file', 'id', 'post_id', 'replacement', 'sha256', 'row_sha256', 'replacement_sha256', 'php']:
            value = getattr(args, key, None)
            if value is not None:
                tail += ['--' + key.replace('_', '-'), str(value)]
        for key in ['apply', 'maintenance_window']:
            if getattr(args, key, False):
                tail.append('--' + key.replace('_', '-'))
    return [sys.executable, '-B', '-I', '-S', str(HERE / script)] + tail

def file_summary(root, relative):
    """Return a closed set of buckets. Never copy strings from the file into output."""
    try:
        data, _ = q.read_regular(q.target_path(root, relative))
    except (OSError, ValueError):
        raise ValueError('Choose a readable, regular file within the profile root, up to 50 MiB, without links.') from None
    spec = importlib.util.spec_from_file_location('summary_scanner', HERE / 'sentinel.py')
    scanner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scanner)
    patterns = {
        'php_openings': rb'<\?(?:php\b|=)',
        'request_variables': rb'\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b',
        'variable_calls': rb'\$[a-z_]\w{0,127}\s*\(',
        'decoding_calls': rb'\b(?:base64_decode|gzinflate|gzdecode|gzuncompress|hex2bin|str_rot13)\s*\(',
        'escaped_bytes': rb'\\(?:x[0-9a-f]{2}|[0-7]{2,3})',
        'jumps': rb'\bgoto\s+\w+\s*;',
        'wp_hooks': rb'\b(?:add_action|add_filter|register_rest_route)\s*\(',
        'file_writes': rb'\b(?:file_put_contents|fwrite|move_uploaded_file)\s*\(',
        'long_lines': rb'[^\r\n]+',
    }
    result = {'format': 'sentinel-file-summary-1', 'data_layout': scanner.rule_data_layout(data)}
    for key, pattern in patterns.items():
        count = 0
        for match in re.finditer(pattern, data, re.I):
            if key == 'long_lines' and match.end() - match.start() < 5000:
                continue
            count += 1
            if count >= 10:
                break
        result[key] = '10+' if count >= 10 else '2-9' if count >= 2 else str(count)
    return result

def main(argv=None):
    args = parser().parse_args(argv)
    os.umask(0o077)
    try:
        if args.command == 'init':
            profile = dict(format=FORMAT, root=str(q.no_links(args.root)), private_dir=str(q.no_links(args.private_dir)), core_version=args.core_version, locale=args.locale)
            validate(profile, args.profile)
            q.write_exclusive(q.no_links(args.profile), (json.dumps(profile, indent=2) + '\n').encode())
            print('Created password-free profile: ' + str(args.profile))
            return 0
        profile = read_profile(args.profile)
        if args.command == 'file-summary':
            print(json.dumps(file_summary(Path(profile['root']), args.file), indent=2))
            return 0
        if args.command == 'save-references':
            root, _ = validate(profile, args.profile)
            profile['references'] = ['='.join(reference_parts(ref, root)) for ref in args.reference]
            validate(profile, args.output)
            for ref in profile['references']:
                if not Path(ref.split('=', 1)[1]).is_file():
                    raise ValueError('Missing reference ZIP: ' + ref)
            q.write_exclusive(q.no_links(args.output), (json.dumps(profile, indent=2) + '\n').encode())
            print('Created profile with saved reference mappings: ' + str(args.output))
            return 0
        if args.command in ('prune', 'alert-test'):
            spec = importlib.util.spec_from_file_location('sentinel_monitoring', HERE / 'monitoring.py')
            monitoring = importlib.util.module_from_spec(spec); spec.loader.exec_module(monitoring)
            root, private = validate(profile, args.profile)
            if args.command == 'alert-test':
                failures = monitoring.send_test(monitoring.load_config(args.alert_config), root.name)
                print('Test alert sent.' if not failures else 'Test alert failed: ' + '; '.join(failures))
                return monitoring.EXIT_ALERT_FAILED if failures else 0
            result = monitoring.prune_hosted(private, args.keep, args.apply)
            print(json.dumps(result, indent=2))
            if not args.apply:
                print('Preview only. Add --apply to remove these folders permanently. Quarantine stores and review notes are never touched.')
            return 0
        if args.command == 'routine-check':
            spec = importlib.util.spec_from_file_location('sentinel_routine', HERE / 'routine.py')
            routine = importlib.util.module_from_spec(spec); spec.loader.exec_module(routine)
            return routine.run(args, profile, command, validate)
        if args.command == 'show':
            print(json.dumps(profile, indent=2))
            return 0
        # Inherit the terminal for hidden password prompts. Never use a shell.
        return subprocess.run(command(args, profile)).returncode
    except (OSError, ValueError, TypeError) as error:
        print('Stopped: ' + str(error), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print('Interrupted. If applying a change, inspect recovery evidence and live state before retrying.', file=sys.stderr)
        return 130

if __name__ == '__main__':
    raise SystemExit(main())
