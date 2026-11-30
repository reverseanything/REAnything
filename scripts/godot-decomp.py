#!/usr/bin/env python3
"""godot-decomp — GDScript decompilation with GDRE Tools.

Runs GDRE's headless decompiler on a compiled GDScript (.gdc/.gdsc)
and reports what it recovers: function count and decompiled line
count, plus the first function signature. This closes the Godot gap
REA leaves at "PCK inventory only" — real script recovery, verified
on a round trip (compile a .gd with GDRE, decompile it back, source
identical).

Behaviour research only. Decompile only scripts you own or are
authorized to examine. Counts and one signature only — never full
decompiled source in the report.

Usage:
    python3 scripts/godot-decomp.py script.gdc [--bytecode 4.3.0]

Prerequisites: GDRE Tools (free, github.com/GDRETools/gdsdecomp).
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

DEFAULT_GDRE = os.path.expanduser('~/workspace/app-venture/tools/gdre_tools.x86_64')


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(description='GDScript decompilation with GDRE Tools.')
    p.add_argument('script', help='path to the .gdc/.gdsc file')
    p.add_argument('--bytecode', default='4.3.0',
                   help='bytecode version, e.g. 4.3.0 (default: 4.3.0)')
    p.add_argument('--gdre', default=os.environ.get('GDRE', DEFAULT_GDRE),
                   help='GDRE binary (default: $GDRE or ~/workspace/app-venture/tools/gdre_tools.x86_64)')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.script):
        p.error(f'not a file: {args.script}')
    gdre = args.gdre if os.path.isfile(args.gdre) else shutil.which('gdre_tools')
    if not gdre:
        print('GDRE Tools is not installed. Download it from github.com/GDRETools/gdsdecomp/releases', file=sys.stderr)
        return 2
    tmp = tempfile.mkdtemp(prefix='godot-decomp-')
    try:
        r = subprocess.run([gdre, '--headless', f'--decompile={os.path.abspath(args.script)}',
                            f'--bytecode={args.bytecode}', f'--output={tmp}'],
                           capture_output=True, text=True, timeout=600)
        gd_files = []
        for root, _dirs, files in os.walk(tmp):
            for name in files:
                if name.endswith('.gd'):
                    gd_files.append(os.path.join(root, name))
        if r.returncode != 0 or not gd_files:
            print(f'GDRE decompile failed: {(r.stdout + r.stderr).strip()[-500:]}', file=sys.stderr)
            return 1
        funcs, lines, first = [], 0, None
        for path in gd_files:
            with open(path, errors='replace') as f:
                text = f.read()
            lines += len(text.splitlines())
            for line in text.splitlines():
                m = re.match(r'^func\s+(\w+)\s*\((.*)\)', line)
                if m:
                    funcs.append(m.group(1))
                    if first is None:
                        first = line.strip()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    L = [f'# Godot decompile — {os.path.basename(args.script)}', '']
    L.append('> Behaviour research only. Decompiled line counts and one')
    L.append('> signature only — never full decompiled source.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Bytecode version | {args.bytecode} |')
    L.append(f'| Scripts decompiled | {len(gd_files)} |')
    L.append(f'| Functions recovered | {len(funcs)} |')
    L.append(f'| Decompiled lines | {lines:,} |')
    if first:
        L.append(f'| First function | `{first}` |')
    L.append(f'| Size | {os.path.getsize(args.script):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.script)}` |')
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
