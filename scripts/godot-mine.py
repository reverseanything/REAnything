#!/usr/bin/env python3
"""godot-mine — static evidence sheet for a Godot PCK pack (.pck).

Detects the GDPC magic and version, then inventories the embedded
resource paths from the string pool — counts by extension only
(.gd/.tscn/.tres/.import/.png/...), never file contents. A full PCK
directory parser is intentionally not attempted here: the pack layout
varies by Godot version, and a guessed parser would be a lie. The
string-pool inventory is what triage needs: what kind of game this is
and how big its resource set is.

Behaviour research only. Static analysis of a file you own or are
authorized to examine.

Usage:
    python3 scripts/godot-mine.py game.pck

Prerequisites: Python 3.8+, `strings` (binutils) on PATH.
Exit 0 = sheet written.
"""
import argparse
import hashlib
import math
import os
import re
import struct
import subprocess
import sys
from collections import Counter

RESOURCE_EXTS = ('.gd', '.tscn', '.tres', '.import', '.png', '.jpg', '.ogg',
                 '.wav', '.mp3', '.ttf', '.otf', '.shader', '.gltf', '.glb',
                 '.json', '.cfg', '.txt', '.md')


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
    p = argparse.ArgumentParser(description='Static evidence sheet for a Godot PCK pack.')
    p.add_argument('pck', help='path to the .pck file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.pck):
        p.error(f'not a file: {args.pck}')
    with open(args.pck, 'rb') as f:
        data = f.read()
    if len(data) < 8 or data[:4] != b'GDPC':
        p.error(f'not a Godot PCK (magic GDPC missing): {args.pck}')
    version = struct.unpack_from('<I', data, 4)[0]
    r = subprocess.run(['strings', '-n', '4', args.pck], capture_output=True, text=True)
    lines = r.stdout.splitlines()
    # Resource-like paths: contain res:// or end in a known resource extension.
    paths = [s for s in lines if 'res://' in s or s.lower().endswith(RESOURCE_EXTS)]
    by_ext = Counter()
    for s in paths:
        m = re.search(r'\.([A-Za-z0-9]{2,5})$', s)
        if m:
            by_ext['.' + m.group(1).lower()] += 1

    L = [f'# Godot mine — {os.path.basename(args.pck)}', '']
    L.append('> Behaviour research only. Static analysis of a file you own or')
    L.append('> are authorized to examine. Resource inventory is counts by')
    L.append('> extension, from the string pool — no file contents.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| PCK version | {version} |')
    L.append(f'| Size | {os.path.getsize(args.pck):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.pck)}` |')
    L.append(f'| Entropy (first 1 MB) | {entropy(args.pck)} / 8.0 |')
    L.append(f'| Strings (len >= 4) | {len(lines):,} |')
    L.append(f'| Resource-like paths | {len(paths):,} |')
    L.append('')
    if by_ext:
        L.append('## Resource paths by extension (counts only, [STRINGS])')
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
        print(f'sheet written to {args.out} ({len(paths)} resource paths)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
