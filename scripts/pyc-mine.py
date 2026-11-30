#!/usr/bin/env python3
"""pyc-mine — static evidence sheet for a Python bytecode file (.pyc).

Reads the .pyc header (magic + flags) and walks the code-object tree
with the standard library `marshal` module: top-level function/class
names, total code objects, constants count, and imported module names.
Names are code structure — the same thing a decompiler shows — never
credential values.

Behaviour research only. Static analysis of a file you own or are
authorized to examine.

Usage:
    python3 scripts/pyc-mine.py module.pyc

Prerequisites: Python 3.8+. Exit 0 = sheet written.
"""
import argparse
import dis
import hashlib
import importlib.util
import marshal
import os
import sys
import types


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def walk(code, out):
    out['code_objects'] += 1
    out['consts'] += len(code.co_consts)
    out['names'] += len(code.co_names)
    if code.co_name != '<module>':
        out['defs'].append((code.co_name, code.co_argcount))
    for const in code.co_consts:
        if isinstance(const, types.CodeType):
            walk(const, out)
    for name in code.co_names:
        if name not in out['imports'] and name.isidentifier():
            out['imports'].append(name)


def main():
    p = argparse.ArgumentParser(description='Static evidence sheet for a Python .pyc file.')
    p.add_argument('pyc', help='path to the .pyc file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.pyc):
        p.error(f'not a file: {args.pyc}')
    with open(args.pyc, 'rb') as f:
        magic = f.read(4)
        flags = int.from_bytes(f.read(4), 'little')
        f.read(8)  # timestamp/size or hash
        try:
            code = marshal.load(f)
        except Exception as e:
            p.error(f'cannot parse {args.pyc} as .pyc: {e}')
    if not isinstance(code, types.CodeType):
        p.error(f'{args.pyc} does not contain a code object')
    stats = {'code_objects': 0, 'consts': 0, 'names': 0, 'defs': [], 'imports': []}
    walk(code, stats)
    expected = importlib.util.MAGIC_NUMBER
    defs = sorted({name for name, _ in stats['defs']})

    L = [f'# PYC mine — {os.path.basename(args.pyc)}', '']
    L.append('> Behaviour research only. Static analysis of a file you own or')
    L.append('> are authorized to examine.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Magic | `{magic.hex()}` (matches this Python: {"yes" if magic == expected else "no — other version"}) |')
    L.append(f'| Flags | {flags} |')
    L.append(f'| Code objects | {stats["code_objects"]} |')
    L.append(f'| Constants | {stats["consts"]} |')
    L.append(f'| Names referenced | {stats["names"]} |')
    L.append(f'| Top-level definitions | {", ".join(defs) if defs else "—"} |')
    L.append(f'| Size | {os.path.getsize(args.pyc):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.pyc)}` |')
    L.append('')
    L.append('> Definition names are code structure, the same thing a')
    L.append('> decompiler shows. Constant VALUES are never printed.')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({stats["code_objects"]} code objects)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
