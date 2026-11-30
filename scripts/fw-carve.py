#!/usr/bin/env python3
"""fw-carve — firmware carving with binwalk.

Scans a firmware image for embedded signatures (SquashFS, gzip,
uImage, and more) and extracts what it finds into a scratch
directory, then reports the signature list and the carved files
(names + sizes only). This goes beyond scripts/fw-mine.py (magic
detection) and beyond REA's firmware coverage (structure only) —
real extraction.

Behaviour research only. Static analysis of a file you own or are
authorized to examine. Names and sizes only — never carved contents.

Usage:
    python3 scripts/fw-carve.py firmware.bin

Prerequisites: binwalk (`apt install binwalk` on Ubuntu).
Exit 0 = sheet written.
"""
import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(description='Firmware carving with binwalk.')
    p.add_argument('firmware', help='path to the firmware image')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.firmware):
        p.error(f'not a file: {args.firmware}')
    if shutil.which('binwalk') is None:
        print('binwalk is not installed. Run: apt install binwalk', file=sys.stderr)
        return 2
    scan = subprocess.run(['binwalk', args.firmware], capture_output=True, text=True)
    sigs = []
    for line in scan.stdout.splitlines():
        m = re.match(r'(\d+)\s+0x[0-9A-Fa-f]+\s+(.+)$', line.strip())
        if m:
            sigs.append((int(m.group(1)), m.group(2).strip()))
    tmp = tempfile.mkdtemp(prefix='fw-carve-')
    carved = []
    try:
        # --run-as=root: binwalk's extractor refuses to run its
        # third-party utilities otherwise, even when invoked as root.
        subprocess.run(['binwalk', '-e', '--run-as=root', '--directory', tmp, args.firmware],
                       capture_output=True, text=True)
        for root, _dirs, files in os.walk(tmp):
            for name in files:
                path = os.path.join(root, name)
                carved.append((os.path.relpath(path, tmp), os.path.getsize(path)))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    carved.sort(key=lambda t: -t[1])

    L = [f'# Firmware carve — {os.path.basename(args.firmware)}', '']
    L.append('> Behaviour research only. Signature list and carved file')
    L.append('> names/sizes only — never carved contents.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Signatures found | {len(sigs)} |')
    L.append(f'| Files carved | {len(carved)} |')
    L.append(f'| Size | {os.path.getsize(args.firmware):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.firmware)}` |')
    L.append('')
    if sigs:
        L.append('## Signatures (offset, description)')
        L.append('')
        L.append('| Offset | Description |')
        L.append('|---|---|')
        for off, desc in sigs:
            L.append(f'| {off:,} | {desc} |')
        L.append('')
    if carved:
        L.append('## Carved files (top 15 by size)')
        L.append('')
        L.append('| File | Size (bytes) |')
        L.append('|---|---|')
        for name, size in carved[:15]:
            L.append(f'| {name} | {size:,} |')
        L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(sigs)} signatures, {len(carved)} carved)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
