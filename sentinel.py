#!/usr/bin/env python3
"""WordPress Sentinel: bounded, read-only triage. Python standard library only."""
import argparse
import datetime
import getpass
import hashlib
import html
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import struct
import sys
import tempfile
import zlib
import zipfile
import stat
import importlib.util
import urllib.parse
import urllib.request
import urllib.error

VERSION = '0.26.17'

def progress(stage, done=0, total=0):
    print(f'WPS-PROGRESS {stage} {done} {total}', flush=True)


def counted(items, stage, report, step=1):
    """Count completed iterations, including early continues."""
    total = len(items)
    if report:
        report(stage, 0, total)
    for number, item in enumerate(items, 1):
        yield item
        if report and (number % step == 0 or number == total):
            report(stage, number, total)


def component_entries(base, report, empty):
    entries = sorted(base.iterdir())
    if not report:
        yield from entries
        return
    def included(path):
        if f'wp-content/{base.name}/{path.name}' in empty:
            return False
        return (path.is_symlink() or not path.is_file() or
                (base.name == 'plugins' and path.suffix.lower() == '.php' and path.name.lower() != 'index.php'))
    selected = {p for p in entries if included(p)}
    done = 0
    if not selected:
        report(base.name + 'empty')
    else:
        report(base.name, done, len(selected))
    for path in entries:
        yield path
        if path in selected:
            done += 1
            report(base.name, done, len(selected))
SEVERITIES = ('high', 'medium', 'review', 'info')
PHP_SUFFIXES = {'.php', '.phtml', '.php3', '.php4', '.php5', '.php7', '.php8', '.phar', '.pht', '.phtm', '.phps'}
SCRIPT_SUFFIXES = {'.js', '.html', '.htm', '.svg'}
TEXT_EXTENSIONS = PHP_SUFFIXES | SCRIPT_SUFFIXES | {'.inc', '.txt', '.css', '.ini', '.conf'}
ROOT_PHP_FILES = {'index.php', 'wp-activate.php', 'wp-blog-header.php', 'wp-comments-post.php', 'wp-config.php', 'wp-config-sample.php',
                  'wp-cron.php', 'wp-links-opml.php', 'wp-load.php', 'wp-login.php', 'wp-mail.php', 'wp-settings.php', 'wp-signup.php',
                  'wp-trackback.php', 'xmlrpc.php'}
WP_CONTENT_PHP_FILES = {'index.php', 'advanced-cache.php', 'db.php', 'db-error.php', 'install.php', 'maintenance.php', 'object-cache.php',
                        'php-error.php', 'fatal-error-handler.php', 'sunrise.php', 'blog-deleted.php', 'blog-inactive.php', 'blog-suspended.php'}
STRING_TRICK = re.compile(r'''\\x[0-9a-fA-F]|\\[0-7]{2}|['"]\s*\.\s*['"]''')
COMMENT_ONLY_PHP = re.compile(rb'\s*<\?php(?=\s|\?>|$)(?:\s|(?://|#(?!\[))(?=(?P<line>(?:(?!\?>)[^\r\n])*))(?P=line)|/\*(?:[^*]|\*(?!/))*\*/)*(?:\?>\s*)?')
_rule_pack = None

# Use the exact same byte patterns for file-summary and multi-indicator rules.
INDICATORS = {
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

def indicator_count(data, key, limit=10):
    count = 0
    for match in re.finditer(INDICATORS[key], data, re.I):
        if key == 'long_lines' and match.end() - match.start() < 5000:
            continue
        count += 1
        if count >= limit:
            break
    return count


def load_rules(path=None):
    """Read and compile the rule pack. Rules are data; nothing in the pack is executed."""
    global _rule_pack
    path = Path(path) if path else Path(__file__).resolve().with_name('rules.json')
    pack = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(pack, dict) or pack.get('format') != 'sentinel-rules-1' or not isinstance(pack.get('version'), str):
        raise ValueError('Unsupported rule pack format')
    macros = pack.get('macros', {})
    expand = lambda text: re.sub(r'\{([a-z]+)\}', lambda m: macros.get(m.group(1), m.group(0)), text)
    compiled = []
    seen = set()
    for rule in pack['file_rules']:
        if rule['id'] in seen or rule['severity'] not in SEVERITIES or not set(rule['applies_to']) <= {'php', 'js', 'htaccess'} or not rule['all']:
            raise ValueError('Invalid rule: ' + str(rule.get('id')))
        seen.add(rule['id'])
        if 'minimum_indicators' in rule:
            minimum = rule['minimum_indicators']
            if (not isinstance(minimum, dict) or not minimum or
                    any(k not in INDICATORS or type(n) is not int or not 1 <= n <= 10 for k, n in minimum.items())):
                raise ValueError('Invalid indicator thresholds: ' + rule['id'])
        flags = re.I | (re.M if 'm' in rule.get('flags', '') else 0)
        entry = dict(rule, patterns=[re.compile(expand(item), flags) for item in rule['all']])
        if rule.get('starts'):
            if len(rule['all']) != 1:
                raise ValueError('Rule with starts needs exactly one pattern: ' + rule['id'])
            entry['anchor'] = re.compile('|'.join(re.escape(item) for item in rule['starts']))
        compiled.append(entry)
    for rule in pack['database_rules']:
        if rule['severity'] not in SEVERITIES or not isinstance(rule['pattern'], str):
            raise ValueError('Invalid database rule: ' + str(rule.get('id')))
    _rule_pack = dict(version=pack['version'], file_rules=compiled, database_rules=pack['database_rules'], by_kind={})
    return _rule_pack

def normalize_php(text):
    """Undo simple string tricks so names hidden by them can be matched. Never evaluated."""
    def unescape(match):
        return chr(int(match.group(1), 16)) if match.group(1) else chr(int(match.group(2), 8) & 255)
    text = re.sub(r'\\x([0-9a-fA-F]{1,2})|\\([0-7]{1,3})', unescape, text)
    return re.sub(r'''['"]\s*\.\s*['"]''', '', text)

def find_from_anchor(rule, text, lowered):
    """The first match, trying the pattern only where one of the rule's opening words occurs."""
    pattern, found = rule['patterns'][0], rule['anchor'].search(lowered)
    while found:
        match = pattern.match(text, found.start())
        if match:
            return match
        found = rule['anchor'].search(lowered, found.start() + 1)
    return None

def detect(text, kinds=('php', 'js', 'htaccess'), location='', *, data=None):
    findings = []
    normalized = None
    lowered = text.lower()
    pack = _rule_pack or load_rules()
    key = frozenset(kinds)
    if key not in pack['by_kind']:
        pack['by_kind'][key] = [r for r in pack['file_rules'] if not key.isdisjoint(r['applies_to'])]
    for rule in pack['by_kind'][key]:
        if 'exclude_paths' in rule and location.startswith(tuple(rule['exclude_paths'])):
            continue
        if 'only_paths' in rule and not location.startswith(tuple(rule['only_paths'])):
            continue
        # A plain text check first: far quicker than running a pattern over a whole file.
        if 'literals' in rule and not any(item in lowered for item in rule['literals']):
            continue
        if 'also_literals' in rule and not all(any(item in lowered for item in group) for group in rule['also_literals']):
            continue
        if 'minimum_indicators' in rule:
            if data is None:
                data = text.encode('utf-8', errors='replace')
            if not all(indicator_count(data, k, n) >= n for k, n in rule['minimum_indicators'].items()):
                continue
        if rule.get('scope') == 'normalized':
            if len(text) > 5242880 or ('\\' not in text and '.' not in text) or not STRING_TRICK.search(text):
                continue
            if normalized is None:
                # Compare each string expression independently; a plain name elsewhere
                # must not suppress a different, obfuscated function name.
                quoted = r"(?:'(?:(?:\\.)|[^'\\])*'|\"(?:(?:\\.)|[^\"\\])*\")"
                expressions = re.finditer(quoted + r'(?:\s*\.\s*' + quoted + r')*', text)
                normalized = [(item.group(), normalize_php(item.group())) for item in expressions if STRING_TRICK.search(item.group())]
            if any(before != after and rule['patterns'][0].search(after) and not rule['patterns'][0].search(before)
                   for before, after in normalized):
                findings.append(dict(rule=rule['id'], severity=rule['severity'], reason=rule['reason'], line=None))
            continue
        # Lower-casing can lengthen a few characters; positions then differ, so search normally.
        if 'anchor' in rule and len(lowered) == len(text):
            matches = [find_from_anchor(rule, text, lowered)]
        else:
            matches = [pattern.search(text) for pattern in rule['patterns']]
        if all(matches):
            findings.append(dict(rule=rule['id'], severity=rule['severity'], reason=rule['reason'], line=text.count('\n', 0, matches[0].start()) + 1))
    return findings

_WPINC_TEST = rb"""defined\s*\(\s*(?:'WPINC'|"WPINC")\s*\)"""
_STOP = rb"""(?:die|exit)\s*(?:\(\s*(?:'[^'\\]*'|"[^"\\$]*")?\s*\))?\s*;"""
_GUARD = re.compile(
    rb'(?:if\s*\(\s*!\s*' + _WPINC_TEST + rb'\s*\)\s*(?:\{\s*' + _STOP + rb'\s*\}|' + _STOP + rb')'
    rb'|' + _WPINC_TEST + rb'\s*(?:\|\||or\b)\s*' + _STOP + rb')', re.I)
_JSON_RETURN = re.compile(rb"\s*return\s+\\?json_decode\s*\(\s*'", re.I)

def guarded_json_return(data, prefix):
    """Accept only a WPINC guard and one literal JSON return. Never parse the body as PHP."""
    # Avoid a multi-megabyte backtracking expression and bound JSON parsing.
    if len(data) > 20 * 1024 * 1024:
        return False
    start = re.match(rb'(?:\xef\xbb\xbf)?\s*<\?php\s+', prefix, re.I)
    if not start:
        return False
    guard = _GUARD.match(prefix, start.end())
    if not guard:
        return False
    opening = _JSON_RETURN.match(prefix, guard.end())
    if not opening:
        return False
    end = data.rfind(b"'")
    if end <= opening.end() or len(data) - end > 4096:
        return False
    if not re.fullmatch(rb'\s*(?:,\s*(?:true|false)\s*)?\)\s*;\s*(?:\?>\s*)?', data[end+1:], re.I):
        return False
    # PHP single-quoted literals only unescape paired backslashes and quoted
    # apostrophes. An actual quote boundary or an escaped closing quote rejects
    # the entire wrapper, even if valid JSON occurs elsewhere in the file.
    literal = data[opening.end():end]
    unpaired = literal.replace(b'\\\\', b'')
    if unpaired.endswith(b'\\') or b"'" in unpaired.replace(b"\\'", b''):
        return False
    payload = literal.replace(b'\\\\', b'\\').replace(b"\\'", b"'")
    # Reject excessive container counts before allocating untrusted JSON objects.
    if payload.count(b'[') + payload.count(b'{') > 250000 or payload.count(b',') > 1000000:
        return False
    def invalid_constant(value):
        raise ValueError('Invalid JSON constant')
    try:
        return isinstance(json.loads(payload.decode('utf-8'), parse_constant=invalid_constant), (dict, list))
    except (ValueError, RecursionError):
        return False

def rule_data_layout(data):
    """Recognise only narrow, data-only wrappers. No PHP is evaluated."""
    prefix = data[:4096]
    if re.match(rb'\s*<\?php\s+__halt_compiler\s*\(\s*\)\s*;', prefix, re.I):
        return 'compiler-halt'
    stub = re.match(rb'\s*<\?php\s+(?:exit|die)\s*(?:\(\s*\))?\s*;\s*\?>', prefix, re.I)
    if stub and data.find(b'<?', stub.end()) < 0 and data.find(b'<%', stub.end()) < 0:
        return 'exit-before-data'
    if guarded_json_return(data, prefix):
        return 'wpinc-json-return'
    return 'unconfirmed'

def annotate_rule_data(matches, data):
    layout = rule_data_layout(data)
    for item in matches:
        if (layout != 'unconfirmed' and item['rule'] in ('eval-of-variable', 'admin-account-creation')
                and item['severity'] in ('medium', 'review')):
            item.update(original_severity=item['severity'], severity='info', rule_data_layout=layout)
            where = 'inside a literal JSON return' if layout == 'wpinc-json-return' else 'after a PHP stop marker'
            item['reason'] = f'Matched a pattern {where} in the Imunify rules file. Verify the file with your host.'
        else:
            item['reason'] += ' Imunify may store detection patterns here. Check this file with the host before taking action.'

def nested_empty_mu(path, suffix):
    if path.rpartition('/')[0].startswith('wp-content/mu-plugins/') and suffix in PHP_SUFFIXES:
        return dict(rule='empty-mu-plugin', severity='medium', line=None,
                    reason='Zero-byte PHP file in a must-use plugin subfolder. Nested files are not loaded automatically. Check whether a host scanner emptied it and compare with a trusted copy.')

def path_findings(rel, name, suffix, data):
    """Checks that need only a file's location. These do not depend on its contents matching a rule."""
    results = []
    def add(rule, severity, reason):
        results.append(dict(rule=rule, severity=severity, reason=reason, line=None))
    executable_name = suffix in PHP_SUFFIXES or re.search(r'\.(?:php\d?|phtml|phar|pht)\.[a-z0-9]+$', name, re.I) is not None
    if '/' not in rel and suffix in PHP_SUFFIXES and name not in ROOT_PHP_FILES:
        add('unexpected-root-php', 'medium', 'PHP file in the site root that is not part of WordPress. A common place for backdoors; some hosts and tools add legitimate ones.')
    parent, _, _ = rel.rpartition('/')
    if data == b'':
        empty = nested_empty_mu(rel, suffix)
        if empty:
            results.append(empty)
    if parent == 'wp-content' and suffix in PHP_SUFFIXES and name not in WP_CONTENT_PHP_FILES:
        add('unexpected-wp-content-php', 'review', 'PHP file directly in wp-content that is not a known WordPress drop-in.')
    if re.search(r'\.(?:php\d?|phtml|phar|pht)\.[a-z0-9]+$', name, re.I) and suffix not in {'.pubkey', '.asc', '.sig', '.sha256', '.md5'}:
        add('double-extension', 'medium', 'File name contains a PHP extension before its final extension, which some servers will still run as PHP.')
    if name.startswith('.') and suffix in PHP_SUFFIXES:
        add('hidden-php-file', 'medium', 'PHP file with a hidden name.')
    if rel != 'wp-config.php' and name == 'wp-config.php':
        add('config-name-outside-root', 'medium', 'A wp-config.php outside the site root. It can be a copied secrets file or a payload using a trusted name.')
    if '/' in rel and (name == '.env' or name.startswith('.env.')):
        add('config-name-outside-root', 'medium' if suffix in PHP_SUFFIXES else 'review', 'An .env-style file below the site root. It can be a stray secrets file, or a payload using that name.')
    if rel.startswith('wp-content/uploads/') and executable_name:
        if data is not None and ((name == 'index.php' and not data.strip()) or (len(data) <= 4096 and COMMENT_ONLY_PHP.fullmatch(data))):
            add('placeholder-php', 'info', 'Empty or comment-only PHP file in uploads, usually a directory-listing placeholder.')
        else:
            add('executable-in-uploads', 'high', 'Executable file type in uploads, whatever it contains. Uploads should hold media, not code. Some plugins do write PHP here; review it.')
    if rel == 'malcare-waf.php':
        for item in results:
            item['reason'] += ' MalCare uses this filename. Verify the file against your installed firewall.'
    return results

def inside(path, root):
    return path == root or root in path.parents

def image_payload_ranges(data):
    """Return compressed payload spans only for bounded, structurally checked containers.

    This validates container framing, not image decoding or absence of malware.
    """
    ranges = []
    if data.startswith(b'\x89PNG\r\n\x1a\n'):
        pos = 8
        first = True
        while pos + 12 <= len(data):
            size = struct.unpack('>I', data[pos:pos + 4])[0]
            end = pos + size + 12
            if end > len(data):
                return []
            kind = data[pos + 4:pos + 8]
            if first and (kind != b'IHDR' or size != 13):
                return []
            first = False
            crc = struct.unpack('>I', data[end - 4:end])[0]
            if zlib.crc32(data[pos + 4:end - 4]) != crc:
                return []
            if kind == b'IDAT':
                ranges.append((pos + 8, end - 4))
            if kind == b'IEND':
                return ranges if size == 0 and end == len(data) else []
            pos = end
        return []
    if len(data) >= 12 and data[:4] == b'RIFF' and data[8:12] == b'WEBP':
        if struct.unpack('<I', data[4:8])[0] + 8 != len(data):
            return []
        pos = 12
        while pos + 8 <= len(data):
            size = struct.unpack('<I', data[pos + 4:pos + 8])[0]
            end = pos + 8 + size
            if end + size % 2 > len(data):
                return []
            if data[pos:pos + 4] in {b'VP8 ', b'VP8L'}:
                ranges.append((pos + 8, end))
            pos = end + size % 2
        return ranges if pos == len(data) else []
    return []

def upload_marker_finding(data, suffix, execution_matches):
    markers = list(re.finditer(rb'<\?(?:php\b|=)', data, re.I))
    if not markers or (len(data) <= 4096 and COMMENT_ONLY_PHP.fullmatch(data)):
        return None
    ranges = image_payload_ranges(data)
    image_suffix = suffix in {'.png', '.webp'}
    if image_suffix and not execution_matches and ranges and all(
        m.group() == b'<?=' and any(start <= m.start() and m.end() <= end for start, end in ranges)
        for m in markers
    ):
        return dict(rule='image-binary-marker', severity='info', line=None,
                    reason='Short PHP-like bytes occur only inside compressed image payloads in a structurally checked container. Likely incidental bytes, not evidence of PHP code. Image contents were not decoded.')
    if suffix in {'.html', '.htm', '.js', '.txt'} and not execution_matches:
        return dict(rule='php-marker-in-text', severity='review', line=None,
                    reason='PHP opening marker in a text asset. May be generated source code or an example; context and server handling need review. A marker alone does not demonstrate execution.')
    executable = suffix in {'.php', '.phtml', '.php3', '.php4', '.php5', '.php7', '.php8', '.phar'}
    first = markers[0]
    marker = first.group().decode('ascii')
    explanation = f'Found the PHP opening marker {marker!r} at byte offset {first.start()} in uploads.'
    if suffix in {'.jpg', '.jpeg', '.zip', '.webp', '.png', '.gif'}:
        explanation += ' Compressed data can contain these bytes by chance. Compare with the original file.'
    return dict(rule='php-in-uploads', severity='high' if executable or execution_matches else 'medium', line=None,
                reason=explanation + ' This marker alone does not establish execution.')

def file_kinds(suffix, name, data):
    kinds = []
    # JavaScript, stylesheets, text and images only get PHP rules if they contain a PHP marker.
    # Minified bundles are the bulk of a typical site and PHP cannot run from them otherwise.
    if (suffix in PHP_SUFFIXES or suffix in {'.inc', '.ini', '.conf'} or name == '.htaccess'
            or (b'<?' in data and (b'<?=' in data or b'<?php' in data.lower()))):
        kinds.append('php')
    if suffix in SCRIPT_SUFFIXES or suffix in PHP_SUFFIXES:
        kinds.append('js')
    if name == '.htaccess':
        kinds.append('htaccess')
    return kinds

def oversized_findings(path, rel, name, max_bytes):
    """Padding a file past the limit should not hide it: note it and check both ends."""
    suffix = path.suffix.lower()
    results = [dict(item, source='file', location=rel, content_complete=False) for item in path_findings(rel, name, suffix, None)]
    if suffix not in TEXT_EXTENSIONS:
        return results
    if suffix in PHP_SUFFIXES:
        results.append(dict(source='file', location=rel, severity='review', rule='oversized-php', line=None, content_complete=False,
                            reason='PHP file larger than the scan size limit. Unusually large PHP can be padding used to avoid scanners.'))
    sample = min(max_bytes, 2097152)
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        head = stream.read(sample)
        stream.seek(max(0, os.fstat(stream.fileno()).st_size - sample))
        tail = stream.read(sample)
    seen = set()
    for chunk in (head, tail):
        for item in detect(chunk.decode('utf-8', errors='replace'), file_kinds(suffix, name, chunk), rel):
            if item['rule'] not in seen:
                seen.add(item['rule'])
                results.append(dict(item, source='file', location=rel, line=None, content_complete=False,
                                    reason=item['reason'] + ' Seen in the start or end of an oversized file; the middle was not inspected.'))
    return results

def utc_stamp(ns):
    try:
        return datetime.datetime.fromtimestamp(ns // 1000000000, datetime.timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None

def file_metadata(st):
    """Permissions, owner and times for a timeline. Owner, mode and status-change time only mean something on POSIX."""
    details = dict(mtime_utc=utc_stamp(st.st_mtime_ns))
    if os.name == 'posix':
        details.update(mode=format(stat.S_IMODE(st.st_mode), '04o'), uid=st.st_uid, gid=st.st_gid, ctime_utc=utc_stamp(st.st_ctime_ns))
    return details

def lstat_or_none(path):
    try:
        return os.lstat(path)
    except OSError:
        return None

def owner_names(entries):
    """Account names for the owners seen, so a timeline can show which account wrote a file."""
    try:
        import pwd
    except ImportError:
        return {}
    names = {}
    for uid in {e['uid'] for e in entries.values() if type(e.get('uid')) is int}:
        try:
            names[str(uid)] = pwd.getpwuid(uid).pw_name
        except (KeyError, OverflowError):
            pass
    return names

def scan_files(root, max_bytes, max_files, inventory=None, separate_sites=(), coverage=None, empty_components=None, report=None):
    findings, files, limitations = [], {}, []
    # Quarantine leaves the directory tree in place for restoration. Only
    # exclude trees we actually traversed and found completely empty.
    empty = set()
    scope_known = True
    if inventory is not None:
        inventory.update(format='sentinel-file-inventory-1', site_root=str(root), status='in-progress',
                         started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                         max_bytes=max_bytes, max_files=max_files, traversal_complete=True, entries={},
                         uninspected_directories=[], file_limit_reached=False, traversal_scope_known=True,
                         metadata_fields=['mtime_utc'] + (['mode', 'uid', 'gid', 'ctime_utc'] if os.name == 'posix' else []))
    def observed(path, status, st=None, **details):
        if inventory is not None:
            inventory['entries'][str(path)] = dict(status=status, **details, **(file_metadata(st) if st is not None else {}))
    def directory_gap(relative):
        empty.discard('/'.join(relative.split('/')[:3]))
        # Keep the gap specific so one skipped folder does not blind comparisons elsewhere.
        if inventory is not None:
            inventory['traversal_complete'] = False
            inventory['uninspected_directories'].append(relative)
    def symlink_finding(path, rel):
        try:
            target = Path(os.path.realpath(path))
        except OSError:
            return
        if not inside(target, root):
            findings.append(dict(source='file', location=rel, severity='medium', rule='symlink-leaves-site', line=None,
                                 reason='Symbolic link points outside the site, and its target was not inspected. It can be hosting layout, or a way to reach other files.'))
    skipped = dict(symlinks=0, oversized=0, unreadable=0, changed=0, nonregular=0)
    visited = 0
    stopped = False
    def walk_error(error):
        nonlocal scope_known
        skipped['unreadable'] += 1
        try:
            directory_gap(Path(error.filename).relative_to(root).as_posix())
        except (TypeError, ValueError):
            scope_known = False
            if inventory is not None:
                inventory['traversal_complete'] = False
                inventory['traversal_scope_known'] = False
    for folder, dirs, names in os.walk(root, followlinks=False, onerror=walk_error):
        parts = Path(folder).relative_to(root).parts
        if len(parts) >= 3 and parts[0] == 'wp-content' and parts[1] in ('plugins', 'themes'):
            component = '/'.join(parts[:3])
            if names:
                empty.discard(component)
            elif len(parts) == 3:
                empty.add(component)
        safe_dirs = []
        for name in dirs:
            directory = Path(folder, name)
            relative = '/'.join((*parts, name))
            details = lstat_or_none(directory)
            if details is None:
                skipped['unreadable'] += 1
                directory_gap(relative)
                continue
            observed(relative, 'directory', details)
            if stat.S_ISLNK(details.st_mode):
                skipped['symlinks'] += 1
                observed(relative, 'symlink-directory', details)
                directory_gap(relative)
                symlink_finding(directory, relative)
            elif relative in separate_sites:
                # Its own scan covers it. The gap keeps comparisons honest about this folder.
                directory_gap(relative)
                limitations.append('Not inspected here because it is scanned as its own site: ' + relative)
            else:
                safe_dirs.append(name)
        dirs[:] = sorted(safe_dirs)
        for name in sorted(names):
            if visited >= max_files:
                stopped = True
                break
            visited += 1
            path = Path(folder, name)
            rel = '/'.join((*parts, name))
            observed(rel, 'unreadable-or-changed')
            try:
                before = path.lstat()
                if stat.S_ISLNK(before.st_mode):
                    observed(rel, 'symlink', before)
                    skipped['symlinks'] += 1
                    symlink_finding(path, rel)
                    continue
                if not stat.S_ISREG(before.st_mode):
                    skipped['nonregular'] += 1
                    observed(rel, 'nonregular', before)
                    continue
                if before.st_size > max_bytes:
                    skipped['oversized'] += 1
                    observed(rel, 'oversized', before)
                    limitations.append(f'Oversized file not fully inspected: {rel} ({before.st_size} bytes).')
                    findings.extend(oversized_findings(path, rel, name, max_bytes))
                    continue
                flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NONBLOCK', 0)
                with os.fdopen(os.open(path, flags), 'rb') as stream:
                    opened = os.fstat(stream.fileno())
                    if not stat.S_ISREG(opened.st_mode):
                        skipped['nonregular'] += 1
                        continue
                    data = stream.read(max_bytes + 1)
                    after = os.fstat(stream.fileno())
                if len(data) > max_bytes:
                    skipped['oversized'] += 1
                    observed(rel, 'oversized')
                    limitations.append(f'File grew beyond scan size limit: {rel}.')
                    continue
                stable = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
                if stable(before) != stable(opened) or stable(opened) != stable(after) or (os.name == 'posix' and opened.st_ctime_ns != after.st_ctime_ns) or len(data) != after.st_size:
                    skipped['changed'] += 1
                    observed(rel, 'changed-during-read', after)
                    continue
                digest = None
                if inventory is not None:
                    digest = hashlib.sha256(data).hexdigest()
                    observed(rel, 'hashed', opened, bytes=len(data), sha256=digest)
                files[rel] = hashlib.md5(data).hexdigest()
                if report and (len(files) == 1 or len(files) % 100 == 0):
                    report('files', len(files))
                # Contents stay in memory: only rule names, line numbers and hashes are recorded,
                # which is what makes it safe to include configuration files holding secrets.
                kinds = file_kinds(path.suffix.lower(), name, data)
                # Most of a site is images and styles that no rule applies to, so leave those as bytes.
                text = data.decode('utf-8', errors='replace') if kinds or name in {'.user.ini', 'php.ini'} else ''
                matches = detect(text, kinds, rel, data=data) if kinds else []
                if matches and rel == 'wp-content/imunify-security/rules.php':
                    annotate_rule_data(matches, data)
                if rel.startswith('wp-content/uploads/'):
                    marker = upload_marker_finding(data, path.suffix.lower(), matches)
                    if marker:
                        matches.append(marker)
                matches.extend(path_findings(rel, name, path.suffix.lower(), data))
                if name in {'.htaccess', '.user.ini', 'php.ini'} and re.search(r'auto_(?:prepend|append)_file', text, re.I):
                    matches.append(dict(rule='php-auto-load', severity='medium', reason='Configuration automatically loads a PHP file. May be a legitimate firewall; verify its target.', line=None))
                for item in matches:
                    if rel.startswith('wp-content/wflogs/'):
                        item['reason'] += ' Wordfence keeps firewall data here. Check this file against your Wordfence installation.'
                    if rel.endswith('/admin-site-enhancements-pro/includes/premium/code-snippets-manager/code-snippets-manager.php'):
                        item['reason'] += ' This plugin runs saved snippets. Compare the file with the same release from its publisher.'
                    if digest is None:
                        digest = hashlib.sha256(data).hexdigest()
                    findings.append(dict(item, source='file', location=rel, sha256=digest))
            except (OSError, ValueError):
                skipped['unreadable'] += 1
        if stopped:
            limitations.append('File count limit reached; remaining files were not inspected.')
            if inventory is not None:
                inventory['file_limit_reached'] = True
            break
    if empty_components is not None and not stopped and scope_known:
        empty_components.update(empty)
    # WordPress also accepts wp-config.php one directory above the site root.
    outer = root.parent / 'wp-config.php'
    if (root / 'wp-includes').is_dir() and not (root / 'wp-config.php').exists() and outer.is_file() and not outer.is_symlink() and outer.stat().st_size <= max_bytes:
        try:
            for item in detect(outer.read_bytes().decode('utf-8', errors='replace'), ('php',), '../wp-config.php'):
                findings.append(dict(item, source='file', location='../wp-config.php'))
        except OSError:
            limitations.append('wp-config.php above the site root could not be read.')
    limitations.append('wp-config.php and .env files are scanned in memory. Their contents are never saved; only rule names, line numbers and hashes are recorded.')
    for key, count in skipped.items():
        if count:
            limitations.append(f'{count} file/directory entries skipped: {key}.')
    if inventory is not None:
        inventory.update(status='finished', traversal_complete=inventory['traversal_complete'] and not stopped,
                         finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                         limitations=list(limitations), skipped_counts=skipped, owner_names=owner_names(inventory['entries']))
    if coverage is not None:
        coverage.update(status='partial' if stopped or any(skipped.values()) else 'completed',
                        skipped_counts=dict(skipped), file_limit_reached=stopped)
    return findings, files, limitations, visited

def core_manifest(version, locale):
    if not re.fullmatch(r'\d+\.\d+(?:\.\d+)?', version):
        raise ValueError('Use an explicit stable WordPress version, such as 6.8.3.')
    if not re.fullmatch(r'[A-Za-z_]{2,20}', locale):
        raise ValueError('Invalid locale.')
    url = 'https://api.wordpress.org/core/checksums/1.0/?' + urllib.parse.urlencode({'version': version, 'locale': locale})
    with urllib.request.urlopen(url, timeout=30) as response:
        body = response.read(4_000_001)
    if len(body) > 4_000_000:
        raise ValueError('Checksum response too large.')
    manifest = json.loads(body).get('checksums')
    if not isinstance(manifest, dict) or not manifest:
        raise ValueError('No official checksum manifest returned.')
    for name, digest in manifest.items():
        parts = name.split('/')
        if name.startswith('/') or '\\' in name or any(p in {'', '.', '..'} for p in parts) or not re.fullmatch('[a-fA-F0-9]{32}', str(digest)):
            raise ValueError('Invalid official manifest entry.')
    return manifest

def download(url, path, limit):
    """Fetch over HTTPS into a new file. Certificates are checked by urllib's defaults."""
    with urllib.request.urlopen(url, timeout=60) as response, open(path, 'xb') as stream:
        if not response.geturl().startswith('https://'):
            raise ValueError('Download left HTTPS.')
        total = 0
        while True:
            chunk = response.read(65536)
            if not chunk:
                return
            total += len(chunk)
            if total > limit:
                raise ValueError('Download is larger than expected.')
            stream.write(chunk)

def mark_verified(findings, verified):
    """A file matching its official copy is not malware that was added, so stop ranking it as a risk."""
    heuristics = {rule['id'] for rule in (_rule_pack or load_rules())['file_rules'] if not rule.get('only_paths')}
    for finding in findings:
        if (finding.get('source') == 'file' and finding.get('location') in verified
                and finding.get('rule') in heuristics and finding.get('severity') in ('high', 'medium', 'review')):
            finding.update(original_severity=finding['severity'], severity='info', verified_official=True,
                           reason='Verified official: this file matches the official copy, so the match below is the original code, not an addition. ' + finding.get('reason', ''))

def load_baseline(path, root):
    """Read an earlier report, and its inventory when there is one, to compare this scan with."""
    path = path.resolve()
    if root is not None and inside(path, root):
        raise ValueError('Keep the baseline report outside the website')
    folder = path if path.is_dir() else path.parent
    if path != folder and path.name != 'report.json':
        raise ValueError('Choose the report folder or report.json')
    def read(name):
        file = folder / name
        details = file.lstat()
        if not stat.S_ISREG(details.st_mode):
            raise ValueError(name + ' must be a regular file')
        if details.st_size > 256 * 1024 * 1024:
            raise ValueError(name + ' exceeds 256 MiB')
        value = json.loads(file.read_text(encoding='utf-8-sig'))
        if not isinstance(value, dict):
            raise ValueError(name + ' is not a Sentinel file')
        return value
    report = read('report.json')
    if not isinstance(report.get('findings'), list) or not isinstance(report.get('rules_version'), str):
        raise ValueError('report.json is not a Sentinel scan report')
    seen = {}
    for item in report['findings']:
        if not isinstance(item, dict) or not item.get('sha256') or item.get('content_complete') is False:
            continue
        severity = item.get('original_severity', item.get('severity'))
        if severity in SEVERITIES:
            key = tuple(str(item.get(name)) for name in ('source', 'location', 'rule', 'sha256'))
            seen[key] = min(SEVERITIES.index(severity), seen.get(key, len(SEVERITIES)))
    inventory = read('file-inventory.json') if report.get('file_inventory') is not None else None
    if inventory is not None and (inventory.get('format') != 'sentinel-file-inventory-1' or inventory.get('status') != 'finished'
                                  or not isinstance(inventory.get('entries'), dict) or not isinstance(inventory.get('uninspected_directories', []), list)
                                  or not all(isinstance(entry, dict) for entry in inventory['entries'].values())):
        raise ValueError('file-inventory.json is not a finished Sentinel inventory')
    gaps = set()
    if inventory is not None:
        metadata = report['file_inventory']
        if (not isinstance(metadata, dict) or inventory.get('site_root') != report.get('site_root')
                or not report.get('site_root') or metadata.get('filename') != 'file-inventory.json'
                or not all(isinstance(gap, str) for gap in inventory.get('uninspected_directories', []))):
            raise ValueError('Inventory does not match the baseline report')
        gaps.update(inventory.get('uninspected_directories', []))
        hashed = 0
        for entry in inventory['entries'].values():
            if entry.get('status') == 'hashed':
                hashed += 1
                if not re.fullmatch('[0-9a-f]{64}', str(entry.get('sha256', ''))):
                    raise ValueError('Invalid baseline inventory digest')
        if hashed != metadata.get('hashed_files'):
            raise ValueError('Baseline inventory file count does not match report.json')
        # A conflicting or incomplete inventory must never silence a finding.
        seen = {key: rank for key, rank in seen.items()
                if inventory['entries'].get(key[1], {}).get('status') == 'hashed'
                and inventory['entries'][key[1]]['sha256'] == key[3]}
    return dict(folder=str(folder), report=report, seen=seen, inventory=inventory, gaps=gaps)

def baseline_state(baseline, path, digest):
    """new, changed or same; None when the earlier scan cannot say."""
    inventory = baseline['inventory']
    if inventory is None:
        return None
    entry = inventory['entries'].get(path)
    if entry is not None:
        if entry.get('status') != 'hashed':
            return None
        return 'same' if entry.get('sha256') == digest else 'changed'
    if inventory.get('file_limit_reached') is not False or inventory.get('traversal_scope_known') is not True:
        return None
    gaps = baseline['gaps']
    if gaps:
        if '' in gaps or '.' in gaps:
            return None
        while path:
            if path in gaps:
                return None
            path = path.rpartition('/')[0]
    return 'new'

def apply_baseline(findings, baseline, inventory, output=None):
    """Set aside findings already seen for identical content, and bring new must-use plugins forward.

    A finding is only set aside when path, rule and SHA-256 all match, and the earlier scan ranked it at least as high.
    """
    known = 0
    # Older desktop scans recorded the length and digest but no finding for these files.
    empty_digest = hashlib.sha256(b'').hexdigest()
    recorded = {f['location'] for f in findings if f.get('rule') == 'empty-mu-plugin'}
    for path, entry in inventory.get('entries', {}).items():
        if (entry.get('status') == 'hashed' and entry.get('bytes') == 0 and
                entry.get('sha256') == empty_digest and path not in recorded):
            empty = nested_empty_mu(path, Path(path).suffix.lower())
            if empty:
                findings.append(dict(empty, source='file', location=path, sha256=empty_digest, content_complete=True))
    for finding in findings:
        digest, severity = finding.get('sha256'), finding.get('severity')
        if not digest or severity not in SEVERITIES or finding.get('content_complete') is False or finding.get('source') != 'file':
            continue
        state = baseline_state(baseline, finding['location'], digest)
        if state in ('new', 'changed'):
            finding.update(since_baseline=state, reason=f'{state.capitalize()} since the baseline scan. ' + finding.get('reason', ''))
            if finding['rule'] in ('must-use-plugin-entry', 'empty-mu-plugin', 'hidden-php-file') and severity != 'high':
                finding.update(original_severity=severity, severity='high')
            continue
        if severity == 'info':
            continue
        key = tuple(str(finding.get(name)) for name in ('source', 'location', 'rule', 'sha256'))
        if baseline['seen'].get(key, len(SEVERITIES)) <= SEVERITIES.index(severity):
            known += 1
            finding.update(original_severity=severity, severity='info', baseline_known=True,
                           reason='In the baseline: the same content had the same finding in the baseline scan. ' + finding.get('reason', ''))
            continue
    code, other = [], []
    unknown = 0
    for path, entry in inventory.get('entries', {}).items():
        if entry['status'] != 'hashed' or baseline['inventory'] is None:
            continue
        state = baseline_state(baseline, path, entry['sha256'])
        if state is None:
            unknown += 1
        if state not in ('new', 'changed'):
            continue
        name = path.rpartition('/')[2]
        group = code if Path(name).suffix.lower() in PHP_SUFFIXES or name in {'.htaccess', '.user.ini', 'php.ini'} else other
        item = dict(path=path, state=state, bytes=entry['bytes'], sha256=entry['sha256'])
        if state == 'changed':
            previous = baseline['inventory']['entries'][path].get('bytes')
            if type(previous) is int and previous >= 0:
                item['previous_bytes'] = previous
        group.append(item)
    flagged = {f.get('location') for f in findings if f.get('source') in ('file', 'watch') and f.get('severity') != 'info'}
    def priority(item):
        path = item['path']
        rank = (0 if path.startswith('wp-content/mu-plugins/') else 1 if path in flagged
                else 3 if path.startswith(('wp-content/plugins/', 'wp-content/themes/')) else 2)
        return rank, item['state'] != 'new', path
    code.sort(key=priority)
    other.sort(key=priority)
    if output is not None and (code or other):
        write_atomic(output / 'baseline-changes.json', json.dumps(dict(code=code, other=other), indent=2))
    return dict(status='compared', baseline=baseline['folder'], created_utc=baseline['report'].get('created_utc'),
                unknown_total=unknown, changed_other_total=len(other), changed_other=other[:2000],
                rules_version=baseline['report']['rules_version'], known_findings=known, inventory_compared=baseline['inventory'] is not None,
                changed_code_total=len(code), changed_code=code[:2000])

def check_core(root, hashes, version, locale, verified=None, report=None):
    verified = set() if verified is None else verified
    manifest = core_manifest(version, locale)
    results, unchecked = [], 0
    for name, digest in counted(manifest.items(), 'core', report, 100):
        parts = name.split('/')
        if name.startswith('wp-content/'):
            continue
        target = root.joinpath(*parts)
        if not inside(target.resolve(), root):
            unchecked += 1
            continue
        if name in hashes:
            if hashes[name].lower() != digest.lower():
                results.append(dict(source='file', location=name, severity='medium', rule='core-checksum-mismatch', reason='Differs from the selected official release. This is not proof of malware.', line=None))
            else:
                verified.add(name)
        elif not target.exists():
            results.append(dict(source='file', location=name, severity='medium', rule='core-file-missing', reason='Expected official core file is missing.', line=None))
        else:
            unchecked += 1
    for name in hashes:
        if name.startswith(('wp-admin/', 'wp-includes/')) and name not in manifest:
            results.append(dict(source='file', location=name, severity='medium', rule='unexpected-core-file', reason='Not listed in the selected official release; review this extra file.', line=None))
    return results, unchecked

def plugin_manifest(slug, version):
    url = f'https://downloads.wordpress.org/plugin-checksums/{slug}/{version}.json'
    with urllib.request.urlopen(url, timeout=20) as response:
        data = response.read(8_000_001)
    if len(data) > 8_000_000:
        raise ValueError('Manifest too large')
    manifest = json.loads(data).get('files')
    if not isinstance(manifest, dict) or not manifest:
        raise ValueError('No file checksums')
    validated = {}
    for name, entry in manifest.items():
        if not isinstance(name, str) or name.startswith('/') or '\\' in name or any(part in {'', '.', '..'} for part in name.split('/')):
            raise ValueError('Unsafe manifest path')
        # A file can have several accepted digests, so md5 may be a string or a list.
        digest = entry.get('md5') if isinstance(entry, dict) else None
        digests = digest if isinstance(digest, list) else [digest]
        if not digests or not all(isinstance(item, str) and re.fullmatch('[a-fA-F0-9]{32}', item) for item in digests):
            raise ValueError('Unsupported manifest digest')
        validated[name] = tuple(item.lower() for item in digests)
    return validated

def plugin_version(directory):
    """The version a plugin's header declares, or None if missing or ambiguous."""
    headers = []
    for path in sorted(directory.glob('*.php')):
        if path.is_symlink() or not path.is_file():
            continue
        with path.open('rb') as stream:
            text = stream.read(8192).decode('utf-8', errors='replace')
        if re.search(r'^[ \t/*#]*Plugin Name\s*:', text, re.M | re.I):
            version = re.search(r'^[ \t/*#]*Version\s*:\s*([^\s*]+)', text, re.M | re.I)
            headers.append(version.group(1) if version else '')
    return headers[0] if len(headers) == 1 and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,63}', headers[0]) else None

def theme_version(directory):
    """The version in a theme's style.css, or None."""
    path = directory / 'style.css'
    if path.is_symlink() or not path.is_file():
        return None
    with path.open('rb') as stream:
        text = stream.read(8192).decode('utf-8', errors='replace')
    version = re.search(r'^[ \t/*#]*Version\s*:\s*([^\s*]+)', text, re.M | re.I)
    return version.group(1) if version and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,63}', version.group(1)) else None

def public_zip_url(kind, slug, version):
    return f'https://downloads.wordpress.org/{kind}/{slug}.{version}.zip'

def check_themes(root, hashes, skip=(), verified=None, report=None, empty=()):
    """Compare themes with their WordPress.org ZIPs. Themes have no published checksums."""
    base = root / 'wp-content' / 'themes'
    findings, statuses = [], []
    if base.is_symlink() or (root / 'wp-content').is_symlink() or not inside(base.resolve(), root) or not base.is_dir():
        return [], [{'status': 'unverified', 'reason': 'Theme directory absent or symlinked'}]
    with tempfile.TemporaryDirectory(prefix='sentinel-themes-') as temporary:
        for directory in component_entries(base, report, empty):
            slug = directory.name
            if directory.is_file() and not directory.is_symlink():
                continue
            status = {'theme': slug, 'status': 'unverified'}
            statuses.append(status)
            if 'theme:' + slug in skip:
                status.update(status='compared-to-user-supplied-reference')
                continue
            if directory.is_symlink() or not directory.is_dir() or not re.fullmatch('[a-z0-9][a-z0-9-]*', slug):
                status['reason'] = 'Not an eligible ordinary theme directory'
                continue
            try:
                version = theme_version(directory)
                if not version:
                    status['reason'] = 'Missing version in style.css'
                    continue
                status['version'] = version
                archive = Path(temporary) / (slug + '.zip')
                download(public_zip_url('theme', slug, version), archive, 100 * 1024 * 1024)
                found, detail = check_reference(root, hashes, f'theme:{slug}={archive}', verified)
                for finding in found:
                    finding['reason'] = finding['reason'].replace('the supplied ZIP', 'the WordPress.org copy').replace('supplied reference ZIP', 'the WordPress.org copy').replace('supplied ZIP', 'the WordPress.org copy')
                findings.extend(found)
                status.update(status='compared', matched_files=detail['matched_files'], differences=detail['differences'], unchecked_details=detail['unchecked_details'])
                archive.unlink()
            except urllib.error.HTTPError as exc:
                status['reference_unavailable'] = exc.code == 404
                status['reason'] = f'No copy on WordPress.org (HTTP {exc.code}); custom, premium, child or unpublished themes need a trusted reference ZIP'
            except Exception as exc:
                status['reason'] = 'Could not verify: ' + type(exc).__name__
    return findings, statuses

def check_plugins(root, hashes, verified=None, report=None, empty=()):
    verified = set() if verified is None else verified
    base = root / 'wp-content' / 'plugins'
    findings, statuses = [], []
    if base.is_symlink() or (root / 'wp-content').is_symlink() or not inside(base.resolve(), root) or not base.is_dir():
        return [], [{'status': 'unverified', 'reason': 'Plugin directory absent or symlinked'}]
    for directory in component_entries(base, report, empty):
        slug = directory.name
        status = {'plugin': slug, 'status': 'unverified'}
        if directory.is_file() and not directory.is_symlink():
            if slug == 'index.php':
                # The ordinary WordPress placeholder still passes through scan_files.
                continue
            status['entry_type'] = 'standalone-file'
        statuses.append(status)
        if directory.is_symlink() or not directory.is_dir() or not re.fullmatch('[a-z0-9][a-z0-9-]*', slug):
            status['reason'] = 'Not an eligible ordinary plugin directory'
            continue
        try:
            version = plugin_version(directory)
            if not version:
                status['reason'] = 'Missing or ambiguous plugin header/version'
                continue
            status['version'] = version
            manifest = plugin_manifest(slug, version)
            prefix = f'wp-content/plugins/{slug}/'
            local = {name[len(prefix):]: digest for name, digest in hashes.items() if name.startswith(prefix)}
            unchecked, matched, differences = 0, 0, 0
            unchecked_details = []
            for name, digest in manifest.items():
                target = directory.joinpath(*name.split('/'))
                if not inside(target.resolve(), directory.resolve()):
                    unchecked += 1
                    unchecked_details.append({'path': prefix + name, 'reason': 'Resolves outside plugin directory'})
                elif name in local:
                    if local[name] in digest:
                        matched += 1
                        verified.add(prefix + name)
                    else:
                        differences += 1
                        findings.append(dict(source='file', location=prefix + name, severity='medium', rule='plugin-checksum-mismatch', reason='Differs from the WordPress.org reference for the locally declared version; review before changing.', line=None))
                elif target.exists():
                    unchecked += 1
                    unchecked_details.append({'path': prefix + name, 'reason': 'Not hashed by file scan: size/access limit, symlink, changing file, or scan limit'})
                else:
                    differences += 1
                    findings.append(dict(source='file', location=prefix + name, severity='medium', rule='plugin-file-missing', reason='Expected WordPress.org reference file is missing.', line=None))
            for name in local.keys() - manifest.keys():
                differences += 1
                findings.append(dict(source='file', location=prefix + name, severity='review', rule='plugin-extra-file', reason='Extra file absent from the official plugin manifest; may be generated content or a local customization.', line=None))
            status.update(status='compared', matched_files=matched, unchecked_files=unchecked, unchecked_details=unchecked_details, differences=differences)
        except urllib.error.HTTPError as exc:
            status['reference_unavailable'] = exc.code == 404
            status['reason'] = f'Official manifest unavailable (HTTP {exc.code}); custom/premium or unpublished versions may have no reference'
        except Exception as exc:
            status['reason'] = 'Could not verify: ' + type(exc).__name__
    return findings, statuses

def comparison_incomplete(item):
    return (item.get('status') in ('FAILED', 'partial') or
            (item.get('status') == 'unverified' and not item.get('reference_unavailable')) or
            bool(item.get('unchecked_files') or item.get('unchecked_details')))


def unverified_findings(checks, inventory):
    """One review per component. Only complete file snapshots can be marked safe."""
    references = {r['target'] for r in checks.get('references', [])
                  if r.get('status') == 'compared-to-user-supplied-reference' and not r.get('unchecked_details')}
    pending = {}
    for kind in ('plugin', 'theme'):
        rows = checks.get(kind + 's')
        if not isinstance(rows, list):
            continue
        for row in rows:
            slug = row.get(kind)
            if not slug or row.get('status') != 'unverified' or kind + ':' + slug in references:
                continue
            if row.get('entry_type') == 'standalone-file' and (slug.lower() == 'index.php' or not slug.lower().endswith('.php')):
                continue
            location = f'wp-content/{kind}s/{slug}'
            version = ' ' + row['version'] if row.get('version') else ''
            reason = (f'Unverified {kind}: {slug}{version}. Check that you recognise it and compare it with a trusted copy. '
                      'Custom and premium software may have no public copy. ' + row.get('reason', ''))
            pending[location] = dict(source='software', location=location, severity='review',
                                     rule='unverified-' + kind, reason=reason, line=None)
    if not pending or not inventory or inventory.get('file_limit_reached') or not inventory.get('traversal_scope_known'):
        return list(pending.values())
    snapshots = {path: [] for path in pending}
    incomplete = set()
    for path in inventory['uninspected_directories']:
        incomplete.add('/'.join(path.split('/')[:3]))
    for path, entry in inventory['entries'].items():
        component = '/'.join(path.split('/')[:3])
        if component not in pending or entry['status'] == 'directory':
            continue
        if entry['status'] != 'hashed':
            incomplete.add(component)
        else:
            snapshots[component].append((path, entry['sha256']))
    for path, files in snapshots.items():
        if files and path not in incomplete:
            data = json.dumps(sorted(files), separators=(',', ':')).encode('ascii')
            pending[path].update(sha256=hashlib.sha256(data).hexdigest(), content_complete=True)
    return list(pending.values())


def safe_zip_files(z):
    """The file entries of a reference ZIP, refusing anything unsafe. Nothing is extracted."""
    entries = z.infolist()
    if len(entries) > 50000 or sum(i.file_size for i in entries) > 1024 * 1024 * 1024:
        raise ValueError('Reference exceeds entry or uncompressed-size limits')
    files = []
    packaging_metadata = []
    for entry in entries:
        name = entry.filename
        parts = name.rstrip('/').split('/')
        if name.startswith('/') or '\\' in name or ':' in name or any(p in {'', '.', '..'} for p in parts):
            raise ValueError('Unsafe archive path')
        if stat.S_ISLNK(entry.external_attr >> 16) or entry.flag_bits & 1:
            raise ValueError('Symlink or encrypted archive entry is unsupported')
        if parts[0] == '__MACOSX' or parts[-1] == '.DS_Store':
            packaging_metadata.append(name)
            continue
        if not entry.is_dir():
            if entry.file_size > 50 * 1024 * 1024:
                raise ValueError('Archive member exceeds 50 MiB limit')
            files.append(entry)
    if not files:
        raise ValueError('Empty reference archive')
    return files, packaging_metadata

def check_reference(root, hashes, specification, verified=None):
    """Compare an explicitly supplied archive without extracting or executing it. Only pass verified for official archives."""
    verified = set() if verified is None else verified
    identity, archive = specification.split('=', 1)
    kind, slug = identity.split(':', 1)
    if kind not in {'plugin', 'theme'} or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,99}', slug):
        raise ValueError('Use plugin:directory=/path/file.zip or theme:directory=/path/file.zip')
    archive = Path(archive).resolve()
    if inside(archive, root) or archive.stat().st_size > 100 * 1024 * 1024:
        raise ValueError('Reference ZIP must be outside the website and at most 100 MiB')
    directory = root / 'wp-content' / ('plugins' if kind == 'plugin' else 'themes') / slug
    if not directory.is_dir() or not inside(directory.resolve(), root) or any(p.is_symlink() for p in [directory, directory.parent, directory.parent.parent]):
        raise ValueError('Target must be an existing ordinary directory inside the site')
    prefix = directory.relative_to(root).as_posix() + '/'
    expected = {}
    with zipfile.ZipFile(archive) as z:
        files, packaging_metadata = safe_zip_files(z)
        wrapped = all(i.filename.startswith(slug + '/') for i in files)
        for entry in files:
            name = entry.filename[len(slug) + 1:] if wrapped else entry.filename
            if name in expected:
                raise ValueError('Duplicate archive path')
            digest = hashlib.md5()
            read = 0
            with z.open(entry) as stream:
                while True:
                    chunk = stream.read(65536)
                    if not chunk:
                        break
                    read += len(chunk)
                    if read > 50 * 1024 * 1024:
                        raise ValueError('Archive member exceeds read limit')
                    digest.update(chunk)
            expected[name] = digest.hexdigest()
        # Reject a ZIP wrapper with an unrelated directory name instead of
        # silently comparing every file at the wrong relative location.
        if kind == 'theme' and 'style.css' not in expected:
            raise ValueError('Theme ZIP must have style.css at its root or under the target directory name')
        if kind == 'plugin' and not any('/' not in n and n.lower().endswith('.php') for n in expected):
            raise ValueError('Plugin ZIP must have a top-level PHP file or a wrapper matching the target directory')
    findings, unchecked = [], []
    matched = 0
    for name, digest in expected.items():
        target = directory.joinpath(*name.split('/'))
        location = prefix + name
        if not inside(target.resolve(), directory.resolve()):
            unchecked.append({'path': location, 'reason': 'Resolves outside target directory'})
        elif location in hashes:
            if hashes[location] == digest:
                matched += 1
                verified.add(location)
            else:
                findings.append(dict(source='file', location=location, severity='medium', rule='reference-mismatch', reason='Differs from the supplied ZIP. Verify the reference version and any intentional edits.', line=None))
        elif target.exists():
            unchecked.append({'path': location, 'reason': 'Not hashed by bounded file scan; check exclusions, permissions, links, and size limits'})
        else:
            findings.append(dict(source='file', location=location, severity='medium', rule='reference-file-missing', reason='File from supplied reference ZIP is missing.', line=None))
    for location in hashes:
        if location.startswith(prefix) and location[len(prefix):] not in expected:
            findings.append(dict(source='file', location=location, severity='review', rule='reference-extra-file', reason='Inspected file is absent from supplied ZIP; may be generated content or intentional customization.', line=None))
    return findings, {'target': identity, 'reference_filename': archive.name, 'status': 'compared-to-user-supplied-reference', 'matched_files': matched, 'differences': len(findings), 'unchecked_details': unchecked, 'ignored_archive_metadata': packaging_metadata, 'trust_note': 'Archive provenance and matching release must be established by the user; matching is not a malware verdict. Listed macOS packaging metadata is excluded from the reference, not certified safe.'}

def database_error(stdout):
    """Render only allowlisted diagnostic fields, never raw helper output."""
    categories = {'mysqli-unavailable': 'PHP mysqli extension is unavailable',
                  'invalid-input': 'Invalid database input or table prefix',
                  'access-denied': 'Database access denied; verify credentials and database-user permissions',
                  'unknown-database': 'Database name was not found',
                  'connection-failed': 'Database connection failed; verify host and connection availability',
                  'database-check-failed': 'Database helper failed'}
    try:
        error = json.loads(stdout)['error']
        category = categories[error['category']]
        stage = error['stage'] if error['stage'] in {'input', 'connect', 'charset', 'queries'} else 'unknown'
        code = error['code'] if type(error['code']) is int else 0
        return f'{category} (stage: {stage}; code: {code}).'
    except (ValueError, TypeError, KeyError):
        return 'Database helper could not return a diagnostic. Check that the updated database.php is alongside sentinel.py and PHP CLI is available.'

def php_without_comments(text):
    """Blank out PHP comments, leaving strings alone, so commented-out settings are not read."""
    result, index, length = [], 0, len(text)
    while index < length:
        char = text[index]
        if char in '\'"':
            end = index + 1
            while end < length and text[end] != char:
                end += 2 if text[end] == '\\' else 1
            result.append(text[index:end + 1])
            index = end + 1
        elif char == '#' or text.startswith('//', index):
            index = text.find('\n', index)
            index = length if index < 0 else index
        elif text.startswith('/*', index):
            end = text.find('*/', index + 2)
            index = length if end < 0 else end + 2
            result.append(' ')
        else:
            result.append(char)
            index += 1
    return ''.join(result)

def php_literal(text, start):
    """Read a plain PHP string at start. Returns (value, end), or None for anything computed."""
    match = re.compile(r"\s*(?:'((?:[^'\\]|\\.)*)'|\"([^\"\\$]*)\")", re.S).match(text, start)
    if not match:
        return None
    if match.group(1) is None:
        return match.group(2), match.end()
    return re.sub(r"\\([\\'])", r'\1', match.group(1)), match.end()

def wp_config_path(root):
    """WordPress also allows wp-config.php one level up, unless that folder is another install."""
    if (root / 'wp-config.php').is_file():
        return root / 'wp-config.php'
    if (root / 'wp-includes').is_dir() and (root.parent / 'wp-config.php').is_file() and not (root.parent / 'wp-settings.php').exists():
        return root.parent / 'wp-config.php'
    raise RuntimeError('wp-config.php was not found.')

def wp_config_credentials(root):
    """Read database settings from wp-config.php as text. The file is never executed."""
    path = wp_config_path(root)
    if path.is_symlink() or path.stat().st_size > 1048576:
        raise RuntimeError('wp-config.php is a symlink or too large to read.')
    text = php_without_comments(path.read_bytes().decode('utf-8', 'replace'))
    values = {}
    for name in ('DB_NAME', 'DB_USER', 'DB_PASSWORD', 'DB_HOST'):
        found = set()
        for match in re.finditer(r"\bdefine\s*\(\s*['\"]" + name + r"['\"]\s*,", text, re.I):
            literal = php_literal(text, match.end())
            if literal is None or not re.match(r'\s*\)', text[literal[1]:literal[1] + 200]):
                raise RuntimeError(f'{name} in wp-config.php is computed rather than plain text. Use --db-credentials instead.')
            found.add(literal[0])
        # Several values usually mean per-environment settings, which cannot be told apart without running the file.
        if len(found) != 1:
            raise RuntimeError(f'wp-config.php has {"no" if not found else "several values for"} {name}. Use --db-credentials instead.')
        values[name] = found.pop()
    prefixes = set()
    for match in re.finditer(r'\$table_prefix\s*=', text):
        literal = php_literal(text, match.end())
        if literal is None:
            raise RuntimeError('$table_prefix in wp-config.php is computed rather than plain text. Use --db-credentials instead.')
        prefixes.add(literal[0])
    if len(prefixes) != 1:
        raise RuntimeError('wp-config.php does not have one clear $table_prefix. Use --db-credentials instead.')
    return {'host': values['DB_HOST'], 'database': values['DB_NAME'], 'user': values['DB_USER'], 'password': values['DB_PASSWORD'], 'prefix': prefixes.pop()}

def file_credentials(path, root):
    """Read database settings from a private JSON file kept outside the website."""
    path = Path(os.path.abspath(path))
    if path.is_symlink() or inside(path.resolve(), root) or path.stat().st_size > 16384:
        raise RuntimeError('The credentials file must be a small regular file outside the website.')
    if os.name == 'posix' and path.stat().st_mode & 0o077:
        raise RuntimeError('The credentials file must have permissions 600.')
    values = json.loads(path.read_text(encoding='utf-8-sig'))
    if not isinstance(values, dict) or not {'database', 'user', 'password'} <= set(values) <= {'host', 'database', 'user', 'password', 'prefix'} or not all(isinstance(v, str) for v in values.values()):
        raise RuntimeError('The credentials file needs database, user and password, and may have host and prefix.')
    return dict({'host': 'localhost', 'prefix': 'wp_'}, **values)

def split_db_host(host):
    """Follow WordPress: DB_HOST can be host, host:port or host:/path/to/socket."""
    host, separator, extra = host.partition(':')
    if extra.startswith('/'):
        return host or 'localhost', None, extra
    if separator and extra.isdigit():
        return host or 'localhost', int(extra), None
    return host + separator + extra, None, None

def prompt_credentials():
    try:
        print('Database details remain local and are passed through standard input, not command arguments.')
        return {'host': input('Database host [localhost]: ').strip() or 'localhost',
                'database': input('Database name: ').strip(), 'user': input('Database user: ').strip(),
                'password': getpass.getpass('Database password (hidden): '),
                'prefix': input('Table prefix [wp_]: ').strip() or 'wp_'}
    except EOFError:
        raise RuntimeError('No terminal to ask for database details. For unattended runs use --db-from-wp-config or --db-credentials.') from None

def scan_database(php, helper, row_limit, value_limit=65536, credentials=None):
    credentials = credentials or prompt_credentials()
    host, port, socket = split_db_host(credentials['host'])
    config = dict(credentials, host=host, port=port, socket=socket, limit=row_limit, value_limit=value_limit,
                  rules=[{key: rule[key] for key in ('id', 'severity', 'pattern', 'reason')} for rule in _rule_pack['database_rules']])
    # Run without php.ini; if mysqli needs one, load only that extension and retry.
    result = subprocess.run([php, '-n', str(helper)], input=json.dumps(config), text=True, capture_output=True, timeout=600)
    if result.returncode and '"mysqli-unavailable"' in result.stdout:
        result = subprocess.run([php, '-n', '-d', 'display_startup_errors=0', '-d', 'display_errors=0', '-d', 'extension=mysqli', str(helper)], input=json.dumps(config), text=True, capture_output=True, timeout=600)
    config['password'] = credentials['password'] = ''
    if result.returncode:
        raise RuntimeError(database_error(result.stdout))
    return json.loads(result.stdout)

def check_active_plugins(sites, hashes):
    """Compare the database's active plugin list with the files seen in the scan."""
    results = []
    for site in sites:
        for plugin in site.get('active_plugins', []):
            location = site.get('table', 'options') + ':option_name=active_plugins'
            parts = plugin.replace('\\', '/').split('/')
            if plugin.startswith(('/', '\\')) or '..' in parts or ':' in plugin:
                results.append(dict(source='database', location=location, severity='high', rule='active-plugin-path-escape', line=None, context={'plugin': plugin[:191]},
                                    reason='An active plugin path points outside the plugins folder, so WordPress loads it as code on every request.'))
            elif 'wp-content/plugins/' + plugin not in hashes:
                results.append(dict(source='database', location=location, severity='medium', rule='active-plugin-file-missing', line=None, context={'plugin': plugin[:191]},
                                    reason='Active plugin file was not seen in this scan. It may be removed, skipped by a limit, or in a custom plugin folder.'))
    return results

def read_version_header(root):
    path = root / 'wp-includes' / 'version.php'
    if any(part.is_symlink() for part in (root, path.parent, path)):
        raise ValueError('Version file must not be symlinked.')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError('Version file must be a regular file.')
        data = stream.read(65536)
        after = os.fstat(stream.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError('Version file changed during inspection.')
    return data.decode('utf-8', errors='replace')


def detect_core_version(root):
    """Read the version from wp-includes/version.php as text; it is never executed."""
    data = read_version_header(root)
    match = re.search(r'''^\s*\$wp_version\s*=\s*['"]([^'"]+)['"]''', data, re.M)
    if not match:
        raise ValueError('Could not find a version in wp-includes/version.php')
    return match.group(1)

def detect_core_locale(root):
    """The language edition, from $wp_local_package in wp-includes/version.php. Without one, it is en_US."""
    data = read_version_header(root)
    match = re.search(r'''^\s*\$wp_local_package\s*=\s*['"]([A-Za-z_]{2,20})['"]''', data, re.M)
    return match.group(1) if match else 'en_US'

def software_inventory(root):
    """Keep coverage failures visible without discarding the completed scan."""
    software = {'core': None, 'plugins': [], 'themes': [], 'limitations': []}
    try:
        software['core'] = detect_core_version(root)
    except (OSError, ValueError):
        software['limitations'].append('Core version could not be read safely.')
    for kind, reader in (('plugins', plugin_version), ('themes', theme_version)):
        base = root / 'wp-content' / kind
        if base.is_symlink() or (root / 'wp-content').is_symlink():
            software['limitations'].append(kind + ': symlinked folder was not inventoried.')
            continue
        if not base.is_dir():
            continue
        try:
            directories = sorted(base.iterdir())
        except OSError:
            software['limitations'].append(kind + ': folder could not be listed.')
            continue
        for directory in directories:
            if directory.is_symlink():
                software[kind].append({'slug': directory.name, 'version': None, 'reason': 'Symlinked entry was not inspected.'})
                continue
            if directory.is_file() and kind == 'plugins' and directory.suffix.lower() == '.php' and directory.name != 'index.php':
                software[kind].append({'slug': directory.name, 'version': None, 'reason': 'Standalone plugin; feed identity is unresolved. Check against a trusted copy.'})
                continue
            if not directory.is_dir() or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,99}', directory.name):
                continue
            try:
                version = reader(directory)
            except (OSError, ValueError):
                version = None
            software[kind].append({'slug': directory.name, 'version': version})
    return software

# Well-known services that sites commonly add scripts from. A match explains a script; it does not clear it.
KNOWN_SCRIPT_HOSTS = {
    'googletagmanager.com': 'Google Tag Manager / Google Analytics', 'google-analytics.com': 'Google Analytics', 'gstatic.com': 'Google',
    'googleapis.com': 'Google', 'google.com': 'Google', 'recaptcha.net': 'Google reCAPTCHA', 'googlesyndication.com': 'Google AdSense',
    'youtube.com': 'YouTube', 'ytimg.com': 'YouTube', 'vimeo.com': 'Vimeo', 'facebook.net': 'Meta (Facebook) Pixel', 'facebook.com': 'Facebook',
    'instagram.com': 'Instagram', 'twitter.com': 'X (Twitter)', 'twimg.com': 'X (Twitter)', 'x.com': 'X (Twitter)', 'linkedin.com': 'LinkedIn',
    'licdn.com': 'LinkedIn', 'pinterest.com': 'Pinterest', 'pinimg.com': 'Pinterest', 'tiktok.com': 'TikTok', 'hotjar.com': 'Hotjar',
    'clarity.ms': 'Microsoft Clarity', 'cloudflare.com': 'Cloudflare', 'jsdelivr.net': 'jsDelivr (code library host)',
    'unpkg.com': 'unpkg (code library host)', 'jquery.com': 'jQuery', 'calendly.com': 'Calendly', 'stripe.com': 'Stripe', 'paypal.com': 'PayPal',
    'paypalobjects.com': 'PayPal', 'list-manage.com': 'Mailchimp', 'mailchimp.com': 'Mailchimp', 'chimpstatic.com': 'Mailchimp',
    'hs-scripts.com': 'HubSpot', 'hubspot.com': 'HubSpot', 'tawk.to': 'Tawk.to chat', 'cookiebot.com': 'Cookiebot', 'cookieyes.com': 'CookieYes',
    'termly.io': 'Termly', 'iubenda.com': 'iubenda', 'trustpilot.com': 'Trustpilot', 'elfsight.com': 'Elfsight widgets', 'statcounter.com': 'StatCounter',
    'wp.com': 'WordPress.com (Jetpack)', 'gravatar.com': 'Gravatar', 'plausible.io': 'Plausible Analytics', 'matomo.cloud': 'Matomo',
    'typekit.net': 'Adobe Fonts', 'fontawesome.com': 'Font Awesome', 'tidio.co': 'Tidio chat', 'crisp.chat': 'Crisp chat', 'zdassets.com': 'Zendesk',
}
INLINE_SCRIPT_NAMES = {
    'gtag': 'Google Analytics', 'gtm': 'Google Tag Manager', 'datalayer': 'Google Tag Manager', 'meta-pixel': 'Meta (Facebook) Pixel',
    'hotjar': 'Hotjar', 'clarity': 'Microsoft Clarity', 'matomo': 'Matomo', 'plausible': 'Plausible Analytics', 'adsense': 'Google AdSense',
    'recaptcha': 'Google reCAPTCHA', 'twitter': 'X (Twitter)', 'elementor': 'Elementor', 'wordpress': 'WordPress', 'jquery': 'jQuery',
}
TABLE_NAMES = {'posts': 'content', 'postmeta': 'custom field', 'options': 'setting', 'comments': 'comment', 'commentmeta': 'comment field',
               'termmeta': 'category or tag field', 'usermeta': 'user field'}

def describe_script(label):
    """One label from the database helpers in plain words, and whether it is this site or a service Sentinel recognises."""
    label = str(label)
    if label in ('self', 'src:(this site)', 'iframe:(this site)'):
        return 'this website itself', True
    if label == 'json-ld':
        return 'structured data for search engines (not code)', True
    if label == 'php':
        return 'PHP code stored in the database', False
    if label.startswith(('src:', 'iframe:')):
        kind, host = label.split(':', 1)
        host = host.lower()
        name = next((n for d, n in KNOWN_SCRIPT_HOSTS.items() if host == d or host.endswith('.' + d)), None)
        text = f'{name} ({host})' if name else f'{host}, not a service Sentinel recognises'
        return ('hidden frame loading ' + text if kind == 'iframe' else text), bool(name) and kind != 'iframe'
    if label.startswith('inline:') and label[7:] in INLINE_SCRIPT_NAMES:
        return INLINE_SCRIPT_NAMES[label[7:]] + ' (written into the page)', True
    if label.startswith('inline'):
        return 'code written into the page, not from a service Sentinel recognises', False
    return ('hidden frame' if label == 'iframe' else ''), False

def describe_database_finding(finding):
    """Plain words for a database finding: where it is, what its scripts are, and a one-line verdict.
    Returns {} for anything else."""
    if finding.get('source') != 'database':
        return {}
    context = finding.get('context') if isinstance(finding.get('context'), dict) else {}
    location = str(finding.get('location', ''))
    table, _, row = location.partition(':')
    kind = next((name for suffix, name in TABLE_NAMES.items() if table.endswith('_' + suffix)), '')
    row = row.split('=', 1)[-1]
    title = str(context.get('post_title', '')).strip()
    page = (f"“{title}” ({context.get('post_type') or 'post'} {context.get('post_id', row)})" if title
            else f"{context.get('post_type') or 'post'} {context.get('post_id', row)}")
    if kind == 'custom field' and context.get('meta_key') == '_elementor_data':
        where = 'Elementor content of ' + page
    elif kind == 'custom field':
        where = f"custom field “{context.get('meta_key', '')}” on {page}"
    elif kind == 'content':
        where = f'the content of {page}' + (f" ({context['post_status']})" if context.get('post_status') else '')
    elif kind == 'setting':
        where = f"the setting “{context.get('option_name', row)}”"
    elif kind == 'comment':
        where = f"comment {row} on post {context.get('comment_post_ID', '?')}"
    elif kind == 'user field':
        where = f"a field of user “{context.get('user_login', context.get('user_id', '?'))}”"
    else:
        where = f'{kind} {row}' if kind else location
    scripts, unknown, suspicious = [], False, False
    for label in context.get('scripts') or []:
        if str(label) == 'suspicious':
            suspicious = True
            continue
        text, recognised = describe_script(label)
        if text:
            scripts.append(text)
            unknown = unknown or not recognised
    verdict = ''
    if suspicious:
        verdict = 'Code here uses tricks often used to hide malware (eval, atob, fromCharCode or document.write). Look at this one closely.'
    elif scripts and unknown:
        verdict = 'Some of this is not from a service Sentinel recognises. Check you or your plugins added it.'
    elif scripts:
        verdict = 'Every script here is from this website or a well-known service. Usually harmless: check you added them, then mark it as reviewed.'
    return {'where': where, 'scripts': list(dict.fromkeys(scripts)), 'verdict': verdict, 'warn': suspicious or unknown}

def finding_commands(finding, index, report_path, profile):
    """Ready-to-paste commands for one finding. Previews only: none of these change anything."""
    digest = finding.get('sha256')
    if not digest or finding.get('content_complete') is False:
        return {}
    base = 'python3 -I -S sentinelctl.py --profile ' + shlex.quote(profile or 'PROFILE')
    commands = {'review': base + f" review --report {shlex.quote(str(report_path))} --finding-index {index} --sha256 {digest} --decision benign --note 'What you inspected and why it is benign'"}
    if finding.get('source') == 'file' and not finding['location'].startswith(('../', 'account-')):
        commands['quarantine'] = base + f" file-quarantine --file {shlex.quote(finding['location'])} --sha256 {digest}"
    return commands

def render_changed_paths(rows, flagged):
    """Collapse bulk component changes only. Never fold away a flagged path."""
    groups = {}
    def component(path):
        parts = path.split('/', 3)
        if len(parts) == 4 and parts[0] == 'wp-content' and parts[1] in ('plugins', 'themes') and path not in flagged:
            return '/'.join(parts[:3])
        return None
    for item in rows:
        name = component(item['path'])
        if name:
            groups.setdefault(name, []).append(item)
    large = {name: items for name, items in groups.items() if len(items) >= 5}
    def size(item):
        previous, current = item.get('previous_bytes'), item['bytes']
        if type(previous) is int and type(current) is int:
            if previous == current:
                return f'{current:,} bytes, same size but different content'
            return f'{previous:,} → {current:,} bytes ({current - previous:+,})'
        return f'{current:,} bytes' if type(current) is int else 'size unavailable'
    def listing(items):
        return '<ul>' + ''.join(
            f"<li>{html.escape(item['state'].capitalize())}: <code>{html.escape(item['path'])}</code> ({size(item)})</li>"
            for item in items) + '</ul>'
    result = [listing(item for item in rows if component(item['path']) not in large)]
    if large:
        result.append('<p>Grouped by folder for readability. These changes have not been cleared as safe. Expand a folder to inspect its files.</p>')
    for name, items in sorted(large.items()):
        added = sum(item['state'] == 'new' for item in items)
        result.append(f'<details><summary>{html.escape(name)} ({added} new, {len(items)-added} changed)</summary>'
                      + listing(items) + '</details>')
    return ''.join(result)

def priority_counts(findings, *, skip_reviewed=False):
    """Count a file once per priority, keeping every individual finding addressable."""
    counts = dict.fromkeys(SEVERITIES, 0)
    seen = set()
    for finding in findings:
        level = finding.get('severity')
        if level not in counts or (skip_reviewed and finding.get('review')):
            continue
        path = finding.get('location')
        if finding.get('source') in ('file', 'watch') and isinstance(path, str) and path:
            key = level, path
            if key in seen:
                continue
            seen.add(key)
        counts[level] += 1
    return counts

def render_report(report, report_path, profile, show_commands=True):
    """Build the HTML report: self-contained, with every imported value escaped.
    A finding may carry 'review' (reviewed as harmless for its exact content) or 'review_changed' (changed since);
    reviewed findings are counted apart and hidden until asked for. show_commands=False leaves out the hosted-install commands."""
    escape = lambda value: html.escape(str(value), quote=True)
    labels = {'high': 'High', 'medium': 'Medium', 'review': 'Review', 'info': 'Info', 'reviewed': 'Reviewed'}
    advice = {'high': 'Inspect first. Strong sign of malicious code, or code that should not be here.',
              'medium': 'Inspect soon. Suspicious, with some legitimate uses.',
              'review': 'Check it is expected. An observation rather than a sign of malware.',
              'info': 'Recorded for comparison. No action needed unless it changes unexpectedly.',
              'reviewed': 'You checked these and recorded them as harmless. They count again if the file changes.'}
    reviewed = sum(1 for finding in report['findings'] if finding.get('review'))
    counts = priority_counts(report['findings'], skip_reviewed=True)
    # Keep the watch as independent evidence, even if the matching file is later
    # reviewed or downgraded. Never renumber findings used by review commands.
    high_files = {f['location'] for f in report['findings'] if f.get('source') == 'file'
                  and f.get('severity') == 'high' and not f.get('review')}
    watched_high = {f['location'] for f in report['findings'] if f.get('source') == 'watch'
                    and f.get('location') in high_files}
    levels = list(SEVERITIES) + (['reviewed'] if reviewed else [])
    page = ['<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">',
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'\">",
            '<title>WordPress Sentinel report</title><style>',
            ':root{--ink:#182433;--muted:#566476;--line:#d5dce5;--panel:#f3f6f9;--high:#a4161a;--medium:#b45309;--review:#1d4ed8;--info:#566476}',
            'body{font:16px/1.5 system-ui,sans-serif;margin:0 auto;padding:2em 1em;max-width:1400px;color:var(--ink);background:#fff}',
            'h1{margin:0 0 .2em}.cards{display:flex;flex-wrap:wrap;gap:.75em;margin:1.2em 0}.card{flex:1 1 150px;border:1px solid var(--line);border-left:5px solid;border-radius:6px;padding:.7em 1em}',
            '.card b{display:block;font-size:1.8em;line-height:1.2}.card small{color:var(--muted)}.high{border-color:var(--high);color:var(--high)}.medium{border-color:var(--medium);color:var(--medium)}.review{border-color:var(--review);color:var(--review)}.info{border-color:var(--info);color:var(--info)}',
            '.where{margin:.2em 0;font-weight:600}.scripts{margin:.3em 0 .5em;padding-left:1.3em}.scripts li{margin:.15em 0}',
            '.reviewed{border-color:#2f7d4f;color:#2f7d4f}.finding.reviewed{border-left-color:#2f7d4f;opacity:.85}.note{background:#eef7f1;border-radius:4px;padding:.3em .5em;color:var(--ink)}.changed{background:#fff4e5;border-radius:4px;padding:.3em .5em;color:var(--ink)}',
            '.card small,.card span{color:var(--ink)}.controls{display:flex;flex-wrap:wrap;gap:1em;align-items:center;background:var(--panel);padding:.7em 1em;border-radius:6px;position:sticky;top:0}',
            'input[type=search]{flex:1 1 220px;font:inherit;padding:.3em .5em}.finding{border:1px solid var(--line);border-left:5px solid;border-radius:6px;padding:.8em 1em;margin:.8em 0;color:var(--ink)}.finding.high{border-left-color:var(--high)}.finding.medium{border-left-color:var(--medium)}.finding.review{border-left-color:var(--review)}.finding.info{border-left-color:var(--info)}',
            '.finding h3{margin:0;font-size:1em;overflow-wrap:anywhere}.meta{color:var(--muted);font-size:.9em;overflow-wrap:anywhere}.tag{font-weight:700;text-transform:uppercase;font-size:.8em;margin-right:.5em}',
            'code,pre{font:13px/1.4 ui-monospace,Consolas,monospace;overflow-wrap:anywhere;white-space:pre-wrap}.cmd{display:flex;gap:.5em;align-items:flex-start;margin-top:.4em}.cmd code{flex:1;background:var(--panel);padding:.4em;border-radius:4px}',
            'button{font:inherit;font-size:.85em;cursor:pointer}summary{cursor:pointer;font-weight:600}section{margin-top:2em}li{margin:.5em 0}',
            '</style><h1>WordPress Sentinel report</h1>',
            f"<p class=\"meta\">{escape(report['site_root'])} · {escape(report['created_utc'])} · Sentinel {escape(report['version'])} · rules {escape(report.get('rules_version', 'unknown'))}</p>",
            f"<p>{escape(report['files_inspected'])} files inspected, {len(report['findings'])} findings. Findings need review and are not malware verdicts. No findings would not mean the site is clean.</p>",
            '<div class="cards">']
    for level in levels:
        number = reviewed if level == 'reviewed' else counts.get(level, 0)
        page.append(f'<div class="card {level}"><b>{number}</b>{labels[level]}<br><small>{escape(advice[level])}</small></div>')
    page.append('</div><p class="meta">Each file counts once per priority, including watched paths. '
                'Several rules can match one file. Other findings count individually.</p>')
    compared = report.get('checks', {}).get('baseline')
    if isinstance(compared, dict) and compared.get('status') == 'compared':
        if compared.get('desktop'):
            page.append(f"<h2>Offline comparison</h2><p>Trusted baseline: <code>{escape(compared['baseline'])}</code>"
                        f"<br>Scan checked: <code>{escape(compared['desktop'])}</code></p>"
                        "<p>Only this view changes priorities. The original reports and review decisions are unchanged.</p>")
            page.extend('<p><strong>' + escape(note) + '</strong></p>' for note in compared.get('warnings', []))
        page.append('<p><a href="#baseline">Compared with the baseline</a> · Repeated findings moved to Info: '
                    + escape(compared['known_findings']) + '</p>')
    watches = report.get('checks', {}).get('watched_files')
    if watches:
        page.append('<section><h2>Watched paths</h2><p>A path match does not establish file identity or infection.</p><ul>')
        for path, status in watches.items():
            page.append(f'<li><code>{escape(path)}</code> — {escape(status)}</li>')
        page.append('</ul></section>')
    page.append('<section><h2>Findings</h2><div class="controls">')
    for level in levels:
        checked = '' if level in ('info', 'reviewed') else ' checked'
        page.append(f'<label><input type="checkbox" data-level="{level}"{checked}> {labels[level]}</label>')
    page.append('<input type="search" id="search" placeholder="Filter by path or rule" aria-label="Filter by path or rule"></div><p class="meta" id="shown"></p>')
    for index, finding in enumerate(report['findings'], 1):
        watched = finding.get('location') in watched_high
        if watched and finding.get('source') == 'watch':
            continue
        level = finding.get('severity', 'review')
        shown_as = 'reviewed' if finding.get('review') else level
        text = (str(finding.get('location', '')) + ' ' + str(finding.get('rule', ''))).lower()
        line = f" · line {escape(finding['line'])}" if finding.get('line') else ''
        tag = (f'<span class="tag reviewed">Reviewed</span>' if finding.get('review') else '') + f'<span class="tag {escape(level)}">{escape(labels.get(level, level))}</span>'
        if watched and finding.get('source') == 'file' and level == 'high':
            tag += '<span class="tag">Watched</span>'
            text += ' watched-path-present'
        page.append(f'<article class="finding {escape(shown_as)}" data-level="{escape(shown_as)}" data-text="{escape(text)}">{tag}#{index}')
        page.append(f"<h3>{escape(finding.get('location', ''))}</h3><div class=\"meta\">{escape(finding.get('rule', ''))} · {escape(finding.get('source', ''))}{line}</div><p>{escape(finding.get('reason', ''))}</p>")
        if finding.get('review'):
            page.append(f"<p class=\"note\">Reviewed as harmless, {escape(str(finding['review'].get('utc', ''))[:10])}: {escape(finding['review'].get('note', ''))}</p>")
        elif finding.get('review_changed'):
            page.append('<p class="changed">You reviewed this file before, but it has changed since. Look at it again.</p>')
        plain = describe_database_finding(finding)
        if plain:
            page.append(f"<p class=\"where\">In {escape(plain['where'])}</p>")
            if plain['scripts']:
                page.append('<ul class="scripts">' + ''.join(f'<li>{escape(item)}</li>' for item in plain['scripts']) + '</ul>')
            if plain['verdict']:
                page.append(f"<p class=\"{'changed' if plain['warn'] else 'note'}\">{escape(plain['verdict'])}</p>")
        if finding.get('context'):
            page.append('<div class="meta">Context: <code>' + escape(json.dumps(finding['context'], ensure_ascii=False)) + '</code></div>')
        if finding.get('sha256'):
            page.append('<div class="meta">SHA-256: <code>' + escape(finding['sha256']) + '</code></div>')
        commands = finding_commands(finding, index, report_path, profile) if show_commands else {}
        if commands:
            page.append('<details><summary>Commands</summary>')
            names = {'review': 'Record that you reviewed this and found it benign', 'quarantine': 'Preview quarantine (add --apply to perform it)'}
            for name, command in commands.items():
                page.append(f'<div class="meta">{escape(names[name])}</div><div class="cmd"><code>{escape(command)}</code><button type="button" data-copy="{escape(command)}">Copy</button></div>')
            page.append('</details>')
        page.append('</article>')
    if isinstance(compared, dict) and compared.get('status') == 'compared':
        page.append(f"</section><section id='baseline'><h2>Compared with the baseline</h2><p>Identical findings moved to Info: {escape(compared['known_findings'])}.</p>")
        if compared['inventory_compared']:
            flagged = {f.get('location') for f in report['findings'] if f.get('source') in ('file', 'watch') and f.get('severity') != 'info'}
            page.append(f"<p>New or changed PHP and server configuration files: {escape(compared['changed_code_total'])}. This includes files with no rule match. Updates can also cause changes.</p>")
            if compared['changed_code']:
                page.append(render_changed_paths(compared['changed_code'], flagged))
            if compared.get('changed_other'):
                page.append(f"<details open><summary>Other new or changed files ({escape(compared['changed_other_total'])})</summary>")
                page.append(render_changed_paths(compared['changed_other'], flagged) + '</details>')
            if 'changed_other_total' in compared and (compared['changed_code_total'] or compared['changed_other_total']):
                page.append(f"<p>Showing {len(compared['changed_code'])} PHP or configuration files and {len(compared.get('changed_other', []))} other files. See <code>baseline-changes.json</code> in the scan output for all additions and changes with comparable hashes. Deleted files are outside this comparison.</p>")
        else:
            page.append('<p>The baseline has no file inventory, so new and changed files could not be listed.</p>')
    page.append('</section><section><h2>Coverage and limitations</h2><p>Read this before relying on the results: anything listed here was not fully checked.</p><ul>')
    page.extend('<li>' + escape(item) + '</li>' for item in report['limitations'])
    page.append('</ul><details><summary>Check results</summary><pre>' + escape(json.dumps(report['checks'], indent=2)) + '</pre></details>')
    if report.get('file_inventory'):
        page.append('<details><summary>File inventory</summary><pre>' + escape(json.dumps(report['file_inventory'], indent=2)) + '</pre></details>')
    page.append('</section><script>')
    page.append("""(function(){
var boxes=[].slice.call(document.querySelectorAll('input[data-level]')),search=document.getElementById('search'),items=[].slice.call(document.querySelectorAll('article.finding')),shown=document.getElementById('shown');
function update(){var on={},q=search.value.toLowerCase(),n=0;boxes.forEach(function(b){on[b.dataset.level]=b.checked});items.forEach(function(i){var v=on[i.dataset.level]&&i.dataset.text.indexOf(q)>=0;i.hidden=!v;if(v)n++});shown.textContent='Showing '+n+' of '+items.length+' findings';}
boxes.forEach(function(b){b.addEventListener('change',update)});search.addEventListener('input',update);update();
document.addEventListener('click',function(e){var c=e.target.dataset&&e.target.dataset.copy;if(c&&navigator.clipboard){navigator.clipboard.writeText(c).then(function(){e.target.textContent='Copied'})}});
})();""")
    page.append('</script></html>')
    return ''.join(page)

def write_atomic(path, text):
    """Publish complete files only, so an interrupted write cannot leave a damaged report."""
    pending = path.with_name(path.name + '.tmp')
    with pending.open('x', encoding='utf-8') as stream:
        stream.write(text)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(pending, path)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path, help='New report directory outside the website')
    parser.add_argument('--max-file-mb', type=int, default=2)
    parser.add_argument('--file-inventory', action='store_true', help='Save SHA-256 inventory from the same file reads')
    parser.add_argument('--watch-file', action='append', default=[], help='Report this exact site-relative path at High if present, even when unchanged. Repeat for more paths.')
    parser.add_argument('--progress', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--max-files', type=int, default=100000)
    parser.add_argument('--core-version', help="Opt in to official checksum download for this known version, or 'auto' to read it from wp-includes/version.php")
    parser.add_argument('--rules', type=Path, help='Rule pack to use instead of rules.json beside this program')
    parser.add_argument('--fail-on', choices=SEVERITIES, help='Exit 4 if any finding has this priority or higher. Exit 0 otherwise still means only that the scan completed.')
    parser.add_argument('--command-profile', help='Profile path to show in the commands printed in the HTML report')
    parser.add_argument('--locale', default='en_US', help='Language edition for --core-version, such as en_GB, or auto to read it from the site')
    parser.add_argument('--database', action='store_true', help='Prompt locally for database credentials')
    parser.add_argument('--db-from-wp-config', action='store_true', help='Check the database without prompting: read its details from wp-config.php as text, never executing it')
    parser.add_argument('--db-credentials', type=Path, help='Check the database without prompting: private JSON file outside the website')
    parser.add_argument('--php', default='php')
    parser.add_argument('--db-row-limit', type=int, default=10000)
    parser.add_argument('--db-value-limit', type=int, default=1048576, help='Maximum characters per selected database value (65536 to 4194304)')
    parser.add_argument('--plugins', action='store_true', help='Opt in to official WordPress.org plugin checksum downloads')
    parser.add_argument('--themes', action='store_true', help='Opt in to comparing themes with their WordPress.org ZIPs')
    parser.add_argument('--reference', action='append', default=[], help='Repeatable: plugin:folder=/private/reference.zip or theme:folder=/private/reference.zip')
    parser.add_argument('--persistence', action='store_true', help='Inventory common startup files and PHP configuration markers')
    parser.add_argument('--account-cron', action='store_true', help='Also list current SSH account crontab with command text redacted; implies --persistence')
    parser.add_argument('--separate-site', action='append', default=[], help='Repeatable: folder relative to --root that is scanned as its own site, so is skipped here')
    parser.add_argument('--baseline', type=Path, help='Report folder from an earlier scan of a copy you trust. Findings already there for identical content drop to info; new and changed code is listed')
    args = parser.parse_args()
    for path in args.watch_file:
        if any(p in ('', '.', '..') for p in path.split('/')) or re.search(r'[\\:\x00-\x1f]', path):
            parser.error('--watch-file needs a site-relative path with forward slashes.')
    if any(item.startswith('/') or '\\' in item or '..' in item.split('/') for item in args.separate_site):
        parser.error('--separate-site must be a plain path relative to --root.')
    root, output = args.root.resolve(), args.output.resolve()
    if args.db_from_wp_config and args.db_credentials:
        parser.error('Use only one of --db-from-wp-config and --db-credentials.')
    content_only = not (root / 'wp-includes').is_dir() and (root / 'wp-content').is_dir()
    if not root.is_dir() or not ((root / 'wp-includes').is_dir() or content_only):
        parser.error('--root must be a WordPress folder: one holding wp-includes, or at least wp-content for an unpacked backup.' +
                     (' This looks like wp-content itself; use the folder above it.' if (root / 'plugins').is_dir() or (root / 'themes').is_dir() else ''))
    if content_only and args.core_version:
        parser.error('--core-version needs the WordPress core files, and this folder has no wp-includes.')
    if content_only and args.db_from_wp_config and not (root / 'wp-config.php').is_file():
        parser.error('This partial backup has no wp-config.php in its root. A parent configuration cannot be used for a backup.')
    if inside(output, root) or output.exists():
        parser.error('--output must be a NEW directory outside the website.')
    if not 1 <= args.max_file_mb <= 50 or not 1 <= args.max_files <= 1000000 or not 1 <= args.db_row_limit <= 100000:
        parser.error('Limits out of range (MB 1–50; files 1–1000000; DB rows 1–100000).')
    if not 65536 <= args.db_value_limit <= 4194304:
        parser.error('--db-value-limit must be between 65536 and 4194304 characters.')
    try:
        pack = load_rules(args.rules)
    except (OSError, ValueError, KeyError, TypeError, re.error) as error:
        parser.error('Could not load the rule pack: ' + str(error))
    try:
        baseline = load_baseline(args.baseline, root) if args.baseline else None
    except (OSError, ValueError) as error:
        parser.error('Could not load the baseline: ' + str(error))
    os.umask(0o077)
    output.mkdir(parents=True, mode=0o700)
    if content_only:
        print('No wp-includes here: scanning as a wp-content backup. WordPress core files are not covered.', flush=True)
    print('Scanning files with rule pack ' + pack['version'] + '. No website files will be modified.', flush=True)
    file_inventory = {} if args.file_inventory or baseline or args.watch_file else None
    file_coverage = {}
    empty_components = set()
    emit = progress if args.progress else None
    if emit:
        emit('files')
    findings, hashes, limitations, visited = scan_files(root, args.max_file_mb * 1024 * 1024, args.max_files, file_inventory, set(args.separate_site), file_coverage, empty_components, emit)
    if emit:
        emit('files', len(hashes))
    if args.file_inventory:
        pending = output / 'file-inventory.json.tmp'
        with pending.open('x', encoding='utf-8') as stream:
            json.dump(file_inventory, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(pending, output / 'file-inventory.json')
        print('File inventory saved: ' + str(output / 'file-inventory.json'), flush=True)
    if content_only:
        limitations.append('This folder has wp-content but no wp-includes, so it was scanned as a partial backup. WordPress core files were not checked.')
    checks = {'core': 'not requested', 'database': 'not requested', 'plugins': 'not requested',
              'files': file_coverage}
    verified = set()
    if args.core_version:
        if emit:
            emit('core')
        print('Downloading official core checksums...', flush=True)
        try:
            if args.core_version == 'auto':
                detected = version = detect_core_version(root)
            else:
                version = args.core_version
                try:
                    detected = detect_core_version(root)
                except (OSError, ValueError):
                    detected = version
            if detected != version:
                findings.append(dict(source='file', location='wp-includes/version.php', severity='review', rule='core-version-differs', line=None,
                                     reason=f'The site says it is WordPress {detected}, but this check used {version}. If you upgraded, update the profile or use --core-version auto; otherwise many core files will look changed.'))
            locale = detect_core_locale(root) if args.locale == 'auto' else args.locale
            core, unchecked = check_core(root, hashes, version, locale, verified, emit)
            findings.extend(core)
            checks['core'] = f'Compared with {version} / {locale}; {unchecked} manifest files unchecked.'
        except Exception as exc:
            checks['core'] = 'FAILED: ' + type(exc).__name__
            limitations.append('Core checksum verification failed; no conclusion about core integrity.')
    if args.database or args.db_from_wp_config or args.db_credentials:
        if emit:
            emit('database')
        try:
            credentials = wp_config_credentials(root) if args.db_from_wp_config else file_credentials(args.db_credentials, root) if args.db_credentials else None
            db = scan_database(args.php, Path(__file__).resolve().with_name('database.php'), args.db_row_limit, args.db_value_limit, credentials)
            findings.extend(db['findings'])
            findings.extend(check_active_plugins(db.get('sites', []), hashes))
            limitations.extend(db['limitations'])
            checks['database'] = db['summary']
        except Exception as exc:
            detail = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
            checks['database'] = 'FAILED: ' + detail
            print('DATABASE CHECK FAILED: ' + detail, flush=True)
            limitations.append('Database inspection failed or was interrupted; no database conclusion.')
    if args.plugins:
        if emit:
            emit('plugins')
        print('Checking WordPress.org plugin manifests; unavailable references will be marked unverified.', flush=True)
        try:
            plugin_findings, plugin_status = check_plugins(root, hashes, verified, emit, empty_components)
            findings.extend(plugin_findings)
            checks['plugins'] = [row for row in plugin_status if 'wp-content/plugins/' + row.get('plugin', '') not in empty_components]
        except Exception as exc:
            checks['plugins'] = 'FAILED: ' + type(exc).__name__
            limitations.append('Plugin verification failed; no complete plugin integrity conclusion.')
    if args.reference:
        checks['references'] = []
        for specification in args.reference:
            try:
                reference_findings, reference_status = check_reference(root, hashes, specification)
                findings.extend(reference_findings)
                checks['references'].append(reference_status)
            except Exception as exc:
                checks['references'].append({'status': 'FAILED', 'reason': type(exc).__name__, 'target': specification.split('=', 1)[0]})
                limitations.append('A supplied reference ZIP comparison failed; check archive layout, target directory, and documented limits.')
    if args.themes:
        if emit:
            emit('themes')
        print('Comparing themes with their WordPress.org copies; themes without one will be marked unverified.', flush=True)
        try:
            supplied = {r['target'] for r in checks.get('references', [])
                        if r.get('status') == 'compared-to-user-supplied-reference' and not r.get('unchecked_details')}
            theme_findings, theme_status = check_themes(root, hashes, supplied, verified, emit, empty_components)
            findings.extend(theme_findings)
            checks['themes'] = [row for row in theme_status if 'wp-content/themes/' + row.get('theme', '') not in empty_components]
        except Exception as exc:
            checks['themes'] = 'FAILED: ' + type(exc).__name__
            limitations.append('Theme verification failed; no complete theme integrity conclusion.')
    findings.extend(unverified_findings(checks, file_inventory))
    if args.persistence or args.account_cron:
        if emit:
            emit('startup')
        print('Inspecting common startup locations without executing site code...', flush=True)
        try:
            spec = importlib.util.spec_from_file_location('sentinel_persistence', Path(__file__).resolve().with_name('persistence.py'))
            persistence = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(persistence)
            startup_findings, startup_status, startup_limits = persistence.inspect(root, hashes, args.account_cron)
            findings.extend(startup_findings)
            checks['persistence'] = startup_status
            limitations.extend(startup_limits)
        except Exception as exc:
            checks['persistence'] = 'FAILED: ' + type(exc).__name__
            limitations.append('Optional persistence inspection failed; no startup-location conclusion.')
    limitations.extend([
        'Heuristic triage only: a report with no findings does not mean the site is clean.',
        'The scanner uses its own pattern rules, not an external malware signature service, and never changes site files. Optional file quarantine/restore is a separate utility. Plugin and theme checks are optional. Themes and plugins not published on WordPress.org need explicitly supplied trusted reference ZIPs.',
        'Plugin identity/version is inferred from local headers, which may be modified. Custom/premium plugins, standalone files, mu-plugins, and renamed or ambiguous directories need trusted reference copies.',
        'Info and review entries are observations, not malware verdicts. Image marker classification checks container structure, not decoded pixels or server execution settings.',
        'Running processes, sibling websites, system configuration, and files outside the selected root are not inspected, apart from a wp-config.php directly above it. Account crontab is inspected only when explicitly requested.',
        'Live site files can change during scanning; for reliable forensics use a trusted offline snapshot.',
        'Symlinks are skipped where detected. This is not a secure sandbox against a hostile process changing directory paths during the scan.',
        'Reports contain relative file paths and database record identifiers; keep reports private.'
    ])
    if emit:
        emit('report')
    mark_verified(findings, verified)
    # Add review fingerprints to reference findings only when bytes still match
    # the file snapshot used in that comparison. Missing files have no hash.
    for finding in findings:
        if finding.get('source') != 'file' or finding.get('sha256') or finding.get('location') not in hashes:
            continue
        path = root / finding['location']
        try:
            if path.is_symlink() or not inside(path.resolve(), root):
                continue
            flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
            with os.fdopen(os.open(path, flags), 'rb') as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    continue
                data = stream.read(args.max_file_mb * 1024 * 1024 + 1)
            if len(data) <= args.max_file_mb * 1024 * 1024 and hashlib.md5(data).hexdigest() == hashes[finding['location']]:
                finding['sha256'] = hashlib.sha256(data).hexdigest()
                finding['content_complete'] = True
        except OSError:
            pass
    if args.watch_file:
        watches = checks['watched_files'] = {}
        for path in dict.fromkeys(args.watch_file):
            entry = file_inventory['entries'].get(path)
            if entry is None:
                watches[path] = 'Not observed' if file_inventory['traversal_complete'] else 'Unknown (incomplete traversal)'
                continue
            state = entry['status']
            if state == 'hashed':
                size = entry['bytes']
                detail = f'Present ({size:,} bytes)'
                if baseline:
                    change = baseline_state(baseline, path, entry['sha256'])
                    if change:
                        detail += ' — ' + change + ' relative to baseline'
            else:
                detail = 'Path present, file contents unverified (' + state + ')'
            watches[path] = detail
            # A watch is a user instruction, never a content verdict or a cleanup target.
            findings.append(dict(source='watch', location=path, rule='watched-path-present',
                                 severity='high', line=None, reason=detail + '. You asked to monitor this path. Confirm its origin with your host.'))
    if baseline:
        checks['baseline'] = apply_baseline(findings, baseline, file_inventory, output)
        if checks['baseline']['unknown_total']:
            limitations.append(f"{checks['baseline']['unknown_total']} inspected files could not be compared because baseline coverage was incomplete.")
        limitations.append('A baseline was used. Findings it already held for identical content are shown as info, so anything harmful already in the baseline copy could be overlooked. Use only a copy you trust.')
        print(f"Baseline: {checks['baseline']['known_findings']} known findings set aside; {checks['baseline']['changed_code_total']} new or changed PHP or configuration files." if baseline['inventory'] is not None
              else f"Baseline: {checks['baseline']['known_findings']} known findings set aside. It has no file inventory, so new files were not listed.", flush=True)
    # Most important first. Finding numbers in the report and commands follow this order.
    findings.sort(key=lambda item: SEVERITIES.index(item['severity']) if item['severity'] in SEVERITIES else len(SEVERITIES))
    priorities = priority_counts(findings)
    finding_counts = {level: sum(item['severity'] == level for item in findings) for level in SEVERITIES}
    software = software_inventory(root)
    for kind in ('plugins', 'themes'):
        software[kind] = [row for row in software[kind] if f"wp-content/{kind}/{row['slug']}" not in empty_components]
    if software.get('limitations'):
        checks['software'] = {'status': 'partial', 'limitations': software['limitations']}
    report = dict(version=VERSION, rules_version=pack['version'], site_root=str(root), priority_counts=priorities, created_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                  entries_visited=visited, files_inspected=len(hashes), checks=checks, findings=findings, limitations=limitations,
                  software=software, finding_counts=finding_counts)
    if args.file_inventory:
        report['file_inventory'] = {'filename': 'file-inventory.json', 'hashed_files': sum(e['status'] == 'hashed' for e in file_inventory['entries'].values()), 'traversal_complete': file_inventory['traversal_complete'], 'note': 'Saved from the file-scan phase; exclusions and skipped paths are listed in the inventory. Not an atomic snapshot or clean baseline.'}
    write_atomic(output / 'report.json', json.dumps(report, indent=2))
    write_atomic(output / 'report.html', render_report(report, output / 'report.json', args.command_profile))
    print(f'Finished: {len(hashes)} files inspected; {len(findings)} findings. Reports: {output}')
    print('Priority counts: ' + json.dumps(priorities))
    if priorities != finding_counts:
        print('Each file counts once per priority, including watched paths. Individual findings: ' + json.dumps(finding_counts))
    print('Review coverage and limitations before interpreting results. No quarantine actions were performed.')
    status = 0
    if any(isinstance(value, str) and value.startswith('FAILED:') for value in checks.values()):
        print('INCOMPLETE: an optional check failed. See the report for details.')
        status = 3
    if any(item.get('status') == 'FAILED' for item in checks.get('references', [])):
        print('INCOMPLETE: a reference ZIP comparison failed. See the report.')
        status = 3
    if isinstance(checks['database'], dict) and checks['database'].get('status') == 'partial':
        print('PARTIAL: database limits or table errors left some selected content unchecked.')
        status = 3
    if isinstance(checks.get('persistence'), dict) and checks['persistence'].get('status') == 'partial':
        print('PARTIAL: some startup locations or account-crontab details could not be inspected. See the report.')
        status = 3
    if any(isinstance(value, dict) and value.get('status') == 'partial' for value in checks.values()):
        status = 3
    if any(isinstance(value, list) and any(comparison_incomplete(item) for item in value) for value in checks.values()):
        status = 3
    if args.core_version and checks['core'].startswith('Compared') and unchecked:
        status = 3
    if args.fail_on:
        threshold = SEVERITIES[:SEVERITIES.index(args.fail_on) + 1]
        if any(priorities[level] for level in threshold):
            print(f'FINDINGS: at least one finding at {args.fail_on} priority or higher (exit 4).')
            return 4
    return status

if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print('\nInterrupted; report may be incomplete.', file=sys.stderr)
        sys.exit(130)
