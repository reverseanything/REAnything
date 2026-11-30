#!/usr/bin/env python3
"""electron-mine — static evidence sheet for an Electron asar archive.

Parses the asar container (4-byte header size + JSON header) with the
standard library only: file count, total size, top-level entries, and
counts by extension. The JSON header lists paths and sizes — never
file contents. This is the inventory REA gives for Electron apps
(`analyze-javascript-application` + asar handling).

Behaviour research only. Static analysis of a file you own or are
authorized to examine.

Usage:
    python3 scripts/electron-mine.py app.asar

Prerequisites: Python 3.8+. Exit 0 = sheet written.
"""
import argparse
import hashlib
import json
import os
import struct
import sys
from collections import Counter


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def walk(node, prefix, out):
    files = node.get('files', {})
    for name, entry in files.items():
        path = f'{prefix}/{name}' if prefix else name
        if 'files' in entry:
            walk(entry, path, out)
        else:
            out.append((path, int(entry.get('size', 0))))


def main():
    p = argparse.ArgumentParser(description='Static evidence sheet for an Electron asar archive.')
    p.add_argument('asar', help='path to the .asar file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.asar):
        p.error(f'not a file: {args.asar}')
    with open(args.asar, 'rb') as f:
        data = f.read()
    if len(data) < 8:
        p.error(f'too small to be an asar archive: {args.asar}')
    header_size = struct.unpack_from('<I', data, 0)[0]
    if header_size <= 0 or header_size > 16 * 1024 * 1024 or 8 + header_size > len(data):
        p.error(f'not an asar archive (implausible header size {header_size}): {args.asar}')
    try:
        header = json.loads(data[8:8 + header_size])
    except json.JSONDecodeError as e:
        p.error(f'asar header is not valid JSON: {e}')
    if 'files' not in header:
        p.error(f'asar header has no "files" key: {args.asar}')
    entries = []
    walk(header, '', entries)
    by_ext = Counter()
    for path, _size in entries:
        _base, ext = os.path.splitext(path)
        by_ext[ext.lower() or '(none)'] += 1
    top = sorted(header['files'].keys())

    L = [f'# Electron mine — {os.path.basename(args.asar)}', '']
    L.append('> Behaviour research only. Container inventory — paths and')
    L.append('> sizes from the asar JSON header, never file contents.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Files | {len(entries):,} |')
    L.append(f'| Total file size | {sum(s for _, s in entries):,} bytes |')
    L.append(f'| Archive size | {os.path.getsize(args.asar):,} bytes |')
    L.append(f'| Top-level entries | {", ".join(top) if top else "—"} |')
    L.append(f'| SHA-256 | `{sha256(args.asar)}` |')
    L.append('')
    if by_ext:
        L.append('## Files by extension (counts only)')
        L.append('')
        L.append('| Extension | Count |')
        L.append('|---|---|')
        for ext, n in by_ext.most_common():
            L.append(f'| {ext} | {n} |')
        L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(entries)} files)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
