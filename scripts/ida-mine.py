#!/usr/bin/env python3
"""ida-mine — function inventory from an IDA Pro .asm export.

IDA is commercial and cannot run here, so this is the bring-your-own
option: if you own IDA, export the disassembly (File > Produce file
> Create ASM file) and this script inventories it — function count,
instruction counts, and the largest functions. The export is plain
text: `name proc near` opens a function, `endp` closes it.

Behaviour research only. Static analysis of a file you own or are
authorized to examine. Counts and names only — never code dumps.

Usage:
    python3 scripts/ida-mine.py exported.asm

Prerequisites: Python 3.8+. Exit 0 = sheet written.
"""
import argparse
import hashlib
import os
import re
import sys


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(description='Function inventory from an IDA Pro .asm export.')
    p.add_argument('asm', help='path to the IDA .asm export')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.asm):
        p.error(f'not a file: {args.asm}')
    with open(args.asm, errors='replace') as f:
        lines = f.read().splitlines()
    funcs = []  # (name, instructions)
    current, count = None, 0
    for line in lines:
        m = re.match(r'^(\S+)\s+proc\s+near', line)
        if m:
            if current is not None:
                funcs.append((current, count))
            current, count = m.group(1), 0
            continue
        if re.match(r'^\S+\s+endp', line):
            if current is not None:
                funcs.append((current, count))
            current, count = None, 0
            continue
        if current is not None:
            # An instruction line: address, bytes, mnemonic — count
            # lines that start with an address or are indented code.
            if re.match(r'^\s*[0-9A-Fa-f]{4,}[:\s]', line) or re.match(r'^\s{8,}\S', line):
                if not line.strip().startswith(';'):
                    count += 1
    if current is not None:
        funcs.append((current, count))
    funcs.sort(key=lambda t: -t[1])

    L = [f'# IDA mine — {os.path.basename(args.asm)}', '']
    L.append('> Behaviour research only. Inventory of an IDA .asm export')
    L.append('> you produced yourself — counts and names only.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Functions | {len(funcs):,} |')
    L.append(f'| Instructions | {sum(c for _, c in funcs):,} |')
    L.append(f'| Size | {os.path.getsize(args.asm):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.asm)}` |')
    L.append('')
    if funcs:
        L.append('## Largest functions by instruction count (top 15, [DEC-TARGET])')
        L.append('')
        L.append('| Function | Instructions |')
        L.append('|---|---|')
        for name, n in funcs[:15]:
            L.append(f'| {name} | {n:,} |')
        L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(funcs)} functions)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
