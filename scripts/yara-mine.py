#!/usr/bin/env python3
"""yara-mine.py — YARA rule-match evidence sheet.

Runs caller-supplied YARA rule files against one target file with the
`yara` command installed on the host and reports which rules matched,
with their tags and the file offset of every string match. The target
is read, never executed. No rules are shipped here: the caller supplies
them (like REA's inspect_yara_matches, which also refuses rule files
with `include` directives — so does this miner, because an included
file would not be bound to the reported SHA-256 digests).

Inputs:  target file (positional), one or more rule files (--rules).
Output:  Markdown evidence sheet (stdout, or --out FILE).
Prereq:  `yara` 4.x on PATH (apt: `apt-get install -y yara`).
Exit:    0 = at least one rule matched; 2 = clean error (missing file,
         missing yara, rule compile error, `include` directive, or no
         rule matched at all — the sheet is still written in that case).

Verified on /bin/ls with yara 4.5.0 (rules: ELF magic at 0x0,
"GNU coreutils" string at 0x1ae4e).

Behaviour research only. Rule names, tags and offsets only — never
matched contents, never verbatim strings, never keys or tokens.
"""
import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys

RULE_DECL_RE = re.compile(r'\brule\s+([A-Za-z_][A-Za-z0-9_]*)')
RULE_LINE_RE = re.compile(
    r'^([A-Za-z_][A-Za-z0-9_]*)(?: \[([^\]]*)\])?(?: \S+)?$')
STRING_LINE_RE = re.compile(r'^0x([0-9a-fA-F]+):\$[A-Za-z_][A-Za-z0-9_]*:')


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def strip_comments(text):
    """Remove // and /* */ comments (approximation, good enough to
    spot directives and rule declarations, not a YARA lexer)."""
    out = []
    i, n = 0, len(text)
    while i < n:
        if text.startswith('/*', i):
            j = text.find('*/', i + 2)
            i = n if j < 0 else j + 2
        elif text.startswith('//', i):
            j = text.find('\n', i)
            i = n if j < 0 else j
        else:
            out.append(text[i])
            i += 1
    return ''.join(out)


def check_rule_file(path):
    """Return (rule_names, error). Refuses `include` directives and
    unreadable files, mirroring REA's pre-flight checks."""
    try:
        with open(path, 'r', errors='replace') as f:
            raw = f.read()
    except OSError as e:
        return None, f'cannot read rule file {path}: {e}'
    clean = strip_comments(raw)
    m = re.search(r'(?m)^\s*include\s+"', clean)
    if m:
        return None, (f'{path}: `include` directive refused — pass the '
                      'included file as another --rules entry instead')
    return RULE_DECL_RE.findall(clean), None


def run_yara(rule_args, target, fast_scan):
    cmd = ['yara', '-s', '-g']
    if fast_scan:
        cmd.append('-f')
    cmd += rule_args + [target]
    env = dict(os.environ, LC_ALL='C', LANG='C')
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=60, env=env)
    except FileNotFoundError:
        return None, None, 'yara command not found — install it: apt-get install -y yara'
    except subprocess.TimeoutExpired:
        return None, None, 'yara timed out after 60s'
    if r.returncode != 0:
        err = (r.stderr or '').strip().splitlines()
        detail = err[0] if err else f'yara exited {r.returncode}'
        return None, None, f'yara failed: {detail}'
    return r.stdout, r.stderr, None


def parse_output(stdout, target):
    """Parse `yara -s -g` output into {rule: {'tags': [...],
    'offsets': [...]}}. Matched string bytes are discarded — offsets
    only."""
    matches = {}
    current = None
    suffix = ' ' + target
    for line in stdout.splitlines():
        if not line:
            continue
        m = STRING_LINE_RE.match(line)
        if m and current is not None:
            matches[current]['offsets'].append(int(m.group(1), 16))
            continue
        if line.endswith(suffix):
            head = line[:-len(suffix)]
            m = RULE_LINE_RE.match(head)
            if not m:
                raise ValueError(f'unparsable yara rule line: {line!r}')
            name, tags = m.group(1), m.group(2)
            current = name
            matches[name] = {'tags': tags.split(',') if tags else [],
                             'offsets': []}
            continue
        raise ValueError(f'unparsable yara output line: {line!r}')
    return matches


def main():
    p = argparse.ArgumentParser(
        description='YARA rule-match evidence sheet (caller-supplied rules).')
    p.add_argument('target', help='path to the file to scan')
    p.add_argument('--rules', nargs='+', action='append', required=True,
                   metavar='RULES.yar',
                   help='rule file(s); repeatable, several per flag ok')
    p.add_argument('--fast-scan', action='store_true',
                   help='pass --fast-scan to yara (first match per string)')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    rule_files = [r for group in args.rules for r in group]
    if not os.path.isfile(args.target):
        p.error(f'not a file: {args.target}')
    for rf in rule_files:
        if not os.path.isfile(rf):
            p.error(f'not a file: {rf}')

    yara = shutil.which('yara')
    if not yara:
        print('error: yara command not found — install it: '
              'apt-get install -y yara', file=sys.stderr)
        return 2
    ver = subprocess.run([yara, '--version'], capture_output=True,
                         text=True).stdout.strip()

    declared = []
    for rf in rule_files:
        names, err = check_rule_file(rf)
        if err:
            print(f'error: {err}', file=sys.stderr)
            return 2
        declared.extend(names)

    rule_args = [f'ym{i}:{os.path.abspath(rf)}'
                 for i, rf in enumerate(rule_files)]
    stdout, stderr, err = run_yara(rule_args, os.path.abspath(args.target),
                                   args.fast_scan)
    if err:
        print(f'error: {err}', file=sys.stderr)
        return 2
    try:
        matches = parse_output(stdout, os.path.abspath(args.target))
    except ValueError as e:
        print(f'error: {e}', file=sys.stderr)
        return 2

    total_strings = sum(len(v['offsets']) for v in matches.values())

    L = []
    L.append(f'# YARA mine — {os.path.basename(args.target)}')
    L.append('')
    L.append('> Behaviour research only. Rule names, tags and offsets')
    L.append('> only — never matched contents, never verbatim strings.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Size | {os.path.getsize(args.target):,} bytes |')
    L.append(f"| SHA-256 | `{sha256(args.target)}` |")
    L.append(f'| yara | `{ver}` |')
    L.append(f'| Rule files | {len(rule_files)} |')
    for rf in rule_files:
        L.append(f"| Rule file `{os.path.basename(rf)}` SHA-256 | `{sha256(rf)}` |")
    L.append(f'| Rules in files | {len(declared)} |')
    L.append(f'| Rules matched | {len(matches)} |')
    L.append(f'| Total string matches | {total_strings} |')
    if args.fast_scan:
        L.append('| Fast scan | on (first match per string; counts are lower bounds) |')
    if stderr and stderr.strip():
        L.append(f'| yara warnings | {len(stderr.strip().splitlines())} line(s) on stderr |')
    L.append('')
    L.append('## Matches')
    L.append('')
    if matches:
        L.append('| Rule | Tags | String matches | Offsets |')
        L.append('|---|---|---|---|')
        for name in sorted(matches):
            v = matches[name]
            tags = ', '.join(f'`{t}`' for t in v['tags']) or '—'
            offs = ', '.join(f'`0x{o:x}`' for o in v['offsets']) or '—'
            L.append(f"| `{name}` | {tags} | {len(v['offsets'])} | {offs} |")
    else:
        L.append('No rules matched.')
    L.append('')

    out = '\n'.join(L)
    if args.out:
        with open(args.out, 'w') as f:
            f.write(out)
        print(f'wrote {args.out}')
    else:
        print(out)

    if not matches:
        print('error: no rules matched', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
