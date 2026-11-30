#!/usr/bin/env python3
"""il2cpp-mine — static evidence sheet for IL2CPP global-metadata.dat.

Parses the metadata header (magic 0xFAB11BAF) with the standard
library only: version and the counts of strings, methods, fields,
type definitions, images, and assemblies. This is the inventory REA
gives as "metadata only" for IL2CPP — method bodies live in
libil2cpp.so and need native analysis (scripts/native-mine.py,
scripts/disasm-mine.py, scripts/ghidra-mine.py).

Behaviour research only. Static analysis of a file you own or are
authorized to examine.

Usage:
    python3 scripts/il2cpp-mine.py global-metadata.dat

Prerequisites: Python 3.8+. Exit 0 = sheet written.
"""
import argparse
import hashlib
import os
import struct
import sys

# (label, offset-field, count-field) — header layout shared by
# metadata versions 24-31; only pairs inside the file are read.
FIELDS = [
    ('String literals', 8, 12),
    ('String literal data', 16, 20),
    ('Strings', 24, 28),
    ('Events', 32, 36),
    ('Properties', 40, 44),
    ('Methods', 48, 52),
    ('Parameters', 80, 84),
    ('Fields', 88, 92),
    ('Generic parameters', 96, 100),
    ('Nested types', 120, 124),
    ('Interfaces', 128, 132),
    ('Type definitions', 152, 156),
    ('Images', 160, 164),
    ('Assemblies', 168, 172),
    ('Field refs', 192, 196),
    ('Referenced assemblies', 200, 204),
]


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(description='Static evidence sheet for IL2CPP global-metadata.dat.')
    p.add_argument('meta', help='path to global-metadata.dat')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.meta):
        p.error(f'not a file: {args.meta}')
    with open(args.meta, 'rb') as f:
        data = f.read()
    if len(data) < 8 or struct.unpack_from('<I', data, 0)[0] != 0xFAB11BAF:
        p.error(f'not IL2CPP metadata (magic 0xFAB11BAF missing): {args.meta}')
    version = struct.unpack_from('<I', data, 4)[0]
    rows = []
    for label, off_f, cnt_f in FIELDS:
        if cnt_f + 4 <= len(data):
            off, cnt = struct.unpack_from('<II', data, off_f)
            rows.append((label, off, cnt))

    L = [f'# IL2CPP mine — {os.path.basename(args.meta)}', '']
    L.append('> Behaviour research only. Metadata inventory — counts only.')
    L.append('> Method bodies live in libil2cpp.so and need native analysis.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Metadata version | {version} |')
    L.append(f'| Size | {os.path.getsize(args.meta):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.meta)}` |')
    L.append('')
    L.append('## Metadata sections (counts)')
    L.append('')
    L.append('| Section | Offset | Count |')
    L.append('|---|---|---|')
    for label, off, cnt in rows:
        L.append(f'| {label} | {off:,} | {cnt:,} |')
    L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} (version {version}, {len(rows)} sections)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
