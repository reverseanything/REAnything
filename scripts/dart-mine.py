#!/usr/bin/env python3
"""dart-mine — Flutter/Dart triage for an AOT library or app file.

Detects a Flutter app and inventories its Dart markers from the
string pool: `flutter` / `dart:` / `package:flutter` counts and the
Dart VM version string when present. REA's Dart coverage is the same
level — sections, headers, and the string pool, no code recovery —
so this miner matches it and adds the Flutter detection.

Behaviour research only. Static analysis of a file you own or are
authorized to examine. Counts only — never verbatim strings.

Usage:
    python3 scripts/dart-mine.py libapp.so
    python3 scripts/dart-mine.py libflutter.so

Prerequisites: Python 3.8+, `strings` (binutils) on PATH.
Exit 0 = sheet written.
"""
import argparse
import hashlib
import math
import os
import re
import subprocess
import sys


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def entropy(path):
    with open(path, 'rb') as f:
        data = f.read(1 << 20)
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    ent = 0.0
    for c in counts:
        if c:
            p = c / len(data)
            ent -= p * math.log2(p)
    return round(ent, 2)


def main():
    p = argparse.ArgumentParser(description='Flutter/Dart triage for an AOT library or app file.')
    p.add_argument('target', help='path to the .so / app file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.target):
        p.error(f'not a file: {args.target}')
    r = subprocess.run(['strings', '-n', '4', args.target], capture_output=True, text=True)
    lines = r.stdout.splitlines()
    lowered = [s.lower() for s in lines]
    markers = {
        'flutter': sum(1 for s in lowered if 'flutter' in s),
        'dart: URIs': sum(1 for s in lowered if 'dart:' in s),
        'package:flutter': sum(1 for s in lowered if 'package:flutter' in s),
        'Dart VM': sum(1 for s in lines if 'Dart VM' in s),
    }
    version = None
    for s in lines:
        m = re.search(r'Dart VM version:\s*(\S+)', s)
        if m:
            version = m.group(1)
            break
    base = os.path.basename(args.target)
    likely = base in ('libapp.so', 'libflutter.so') or markers['flutter'] > 0

    L = [f'# Dart mine — {base}', '']
    L.append('> Behaviour research only. String-pool counts only — Dart')
    L.append('> code recovery is not possible from an AOT snapshot, and')
    L.append('> this miner does not pretend otherwise.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Likely Flutter app | {"yes" if likely else "no"} |')
    L.append(f'| Dart VM version | {version if version else "not found"} |')
    L.append(f'| Size | {os.path.getsize(args.target):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.target)}` |')
    L.append(f'| Entropy (first 1 MB) | {entropy(args.target)} / 8.0 |')
    L.append(f'| Strings (len >= 4) | {len(lines):,} |')
    L.append('')
    L.append('## Marker hits (counts only, [STRINGS])')
    L.append('')
    L.append('| Marker | Matches |')
    L.append('|---|---|')
    for k, v in markers.items():
        L.append(f'| {k} | {v} |')
    L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} (flutter markers: {markers["flutter"]})')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
