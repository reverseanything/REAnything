#!/usr/bin/env python3
"""kernel-config-mine.py — Linux kernel .config evidence sheet.

Parses a kernel configuration file (a `.config`, `/boot/config-*`,
or a decompressed `/proc/config.gz`) and reports counts only:
how many options are built-in (y), modular (m), disabled (n /
"is not set"), or set to another value (string / number), plus the
largest option groups by name prefix (the token after `CONFIG_`).
No option values are printed beyond the single-character y/m/n
class — string and numeric values are counted, never shown.

Verified on the Ubuntu 24.04 kernel config for the running kernel:
linux-buildinfo-7.0.0-44-generic (7.0.0-44.44), extracted from
/usr/lib/linux/7.0.0-44-generic/config, 308,652 bytes.

Behaviour research only. Counts and option-name prefixes only —
never option values, never credentials.

Usage:
    python3 scripts/kernel-config-mine.py /boot/config-$(uname -r)
    python3 scripts/kernel-config-mine.py config-7.0.0-44-generic --out sheet.md
    zcat /proc/config.gz | python3 scripts/kernel-config-mine.py - --out sheet.md

Prerequisites: none (pure Python; gzip files are read natively).
Exit 0 = sheet written.
"""
import argparse
import gzip
import hashlib
import os
import re
import sys
from collections import Counter

SET_RE = re.compile(r'^CONFIG_([A-Za-z0-9_]+)=(.*)$')
NOTSET_RE = re.compile(r'^# CONFIG_([A-Za-z0-9_]+) is not set$')
HEADER_RE = re.compile(r'^# (Linux/.* Kernel Configuration.*)$')


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def read_text(path):
    if path == '-':
        return sys.stdin.read()
    with open(path, 'rb') as f:
        magic = f.read(2)
    if magic == b'\x1f\x8b':
        with gzip.open(path, 'rt', errors='replace') as f:
            return f.read()
    with open(path, 'r', errors='replace') as f:
        return f.read()


def main():
    p = argparse.ArgumentParser(
        description='Counts-only evidence sheet for a Linux kernel .config.')
    p.add_argument('config', help='path to the .config file (or - for stdin)')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if args.config != '-' and not os.path.isfile(args.config):
        p.error(f'not a file: {args.config}')
    try:
        text = read_text(args.config)
    except (OSError, gzip.BadGzipFile) as e:
        p.error(f'cannot read {args.config}: {e}')

    header = None
    counts = Counter()          # y / m / n / not-set / string / number / other
    prefixes = Counter()        # first token after CONFIG_
    set_keys = 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        m = HEADER_RE.match(line)
        if m and header is None:
            header = m.group(1)
            continue
        m = SET_RE.match(line)
        if m:
            set_keys += 1
            name, value = m.group(1), m.group(2)
            prefixes[name.split('_', 1)[0]] += 1
            if value == 'y':
                counts['y'] += 1
            elif value == 'm':
                counts['m'] += 1
            elif value == 'n':
                counts['n'] += 1
            elif value.startswith('"'):
                counts['string'] += 1
            elif re.fullmatch(r'-?0[xX][0-9a-fA-F]+|-?\d+', value):
                counts['number'] += 1
            else:
                counts['other'] += 1
            continue
        m = NOTSET_RE.match(line)
        if m:
            counts['not-set'] += 1
            prefixes[m.group(1).split('_', 1)[0]] += 1

    total = set_keys + counts['not-set']
    name = os.path.basename(args.config) if args.config != '-' else 'stdin'

    L = [f'# Kernel config mine — {name}', '']
    L.append('> Behaviour research only. Counts and option-name prefixes')
    L.append('> only — never option values, never credentials.')
    L.append('')
    if header:
        L.append(f'| Kernel | `{header}` |')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Total options | {total:,} |')
    L.append(f"| Built-in (y) | {counts['y']:,} |")
    L.append(f"| Modular (m) | {counts['m']:,} |")
    L.append(f"| Disabled (n) | {counts['n']:,} |")
    L.append(f"| Not set | {counts['not-set']:,} |")
    L.append(f"| String-valued | {counts['string']:,} |")
    L.append(f"| Number-valued | {counts['number']:,} |")
    if counts['other']:
        L.append(f"| Other-valued | {counts['other']:,} |")
    if args.config != '-':
        L.append(f'| Size | {os.path.getsize(args.config):,} bytes |')
        L.append(f'| SHA-256 | `{sha256(args.config)}` |')
    L.append('')
    if prefixes:
        L.append('## Largest option groups by prefix (top 15)')
        L.append('')
        L.append('| Prefix | Options |')
        L.append('|---|---|')
        for prefix, n in prefixes.most_common(15):
            L.append(f'| CONFIG_{prefix}_* | {n:,} |')
        L.append('')
    text_out = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text_out)
        print(f'sheet written to {args.out} ({total} options)')
    else:
        print(text_out, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
