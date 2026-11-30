#!/usr/bin/env python3
"""fw-mine — static evidence sheet for a firmware image.

Detects known firmware container magics, then reports size, hash,
entropy, and string counts. No extraction, no flashing, no modification
— triage only. If the magic is unknown, the sheet says so plainly:
unknown container, here are the raw facts.

Behaviour research only. Static analysis of a file you own or are
authorized to examine.

Usage:
    python3 scripts/fw-mine.py firmware.bin

Prerequisites: Python 3.8+, `file` and `strings` (binutils) on PATH.
Exit 0 = sheet written.
"""
import argparse
import hashlib
import math
import os
import struct
import subprocess
import sys

MAGICS = [
    (b'\x27\x05\x19\x56', 'uImage (U-Boot)'),
    (b'HDR0', 'TRX firmware'),
    (b'hsqs', 'SquashFS'),
    (b'sqsh', 'SquashFS (byte-swapped)'),
    (b'ANDROID!', 'Android boot image'),
    (b'\x85\x19', 'JFFS2'),
    (b'\x45\x3d\xcd\x28', 'CramFS'),
    (b'\x88\x16\x88\x58', 'U-Boot legacy image (IH_MAGIC variant)'),
    (b'\x55\xaa', 'MBR / boot sector (first bytes)'),
    (b'\x7fELF', 'ELF (kernel / bootloader binary)'),
    (b'\x1f\x8b', 'gzip-compressed image'),
    (b'PK\x03\x04', 'ZIP container (OTA / update package?)'),
]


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
    p = argparse.ArgumentParser(description='Static evidence sheet for a firmware image.')
    p.add_argument('fw', help='path to the firmware image')
    p.add_argument('--keywords', help='comma-separated keywords to count in the string pool')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.fw):
        p.error(f'not a file: {args.fw}')
    with open(args.fw, 'rb') as f:
        head = f.read(64)
    kind = 'unknown container'
    for magic, name in MAGICS:
        if head.startswith(magic):
            kind = name
            break
    r = subprocess.run(['strings', '-n', '4', args.fw], capture_output=True, text=True)
    lines = r.stdout.splitlines()
    keywords = [w.strip() for w in (args.keywords or '').split(',') if w.strip()]
    lowered = [s.lower() for s in lines]
    hits = {w: sum(1 for s in lowered if w.lower() in s) for w in keywords}

    L = [f'# Firmware mine — {os.path.basename(args.fw)}', '']
    L.append('> Behaviour research only. Triage only — no extraction, no')
    L.append('> flashing, no modification.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Detected | {kind} |')
    L.append(f'| Size | {os.path.getsize(args.fw):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.fw)}` |')
    L.append(f'| Entropy (first 1 MB) | {entropy(args.fw)} / 8.0 |')
    L.append(f'| Strings (len >= 4) | {len(lines):,} |')
    L.append('')
    if hits:
        L.append('## Keyword hits (counts only, [STRINGS])')
        L.append('')
        L.append('| Keyword | Matches |')
        L.append('|---|---|')
        for w, n in hits.items():
            L.append(f'| {w} | {n} |')
        L.append('')
    if kind == 'unknown container':
        L.append('> Unknown magic. Next step: `binwalk`-style carving with a')
        L.append('> tool that knows this format, or check the vendor docs for')
        L.append('> the image layout. Do not guess the layout.')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({kind}, {len(lines)} strings)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
