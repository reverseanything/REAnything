#!/usr/bin/env python3
"""evm-mine — EVM bytecode decompilation with Heimdall.

Runs `heimdall decompile` on EVM bytecode and reports what it
produces: function count and decompiled line count, plus the first
function signature. This goes beyond REA's EVM coverage (dispatch
selectors only) — full Solidity reconstruction. When decompilation
fails on a fragment, it falls back to `heimdall disassemble` and
reports instruction counts instead, saying so plainly.

Behaviour research only. Static analysis of a file you own or are
authorized to examine. Counts and one signature only — never full
decompiled output.

Usage:
    python3 scripts/evm-mine.py contract.hex
    python3 scripts/evm-mine.py contract.bin

The input is a file holding hex bytecode (with or without 0x).
Prerequisites: heimdall 0.9.x on PATH (or --heimdall <path>).
Exit 0 = sheet written.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

DEFAULT_HEIMDALL = os.path.expanduser('~/workspace/app-venture/tools/heimdall')


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(description='EVM bytecode decompilation with Heimdall.')
    p.add_argument('bytecode', help='path to a file holding hex EVM bytecode')
    p.add_argument('--heimdall', default=os.environ.get('HEIMDALL', DEFAULT_HEIMDALL),
                   help='heimdall binary (default: $HEIMDALL or ~/workspace/app-venture/tools/heimdall)')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.bytecode):
        p.error(f'not a file: {args.bytecode}')
    heimdall = args.heimdall if os.path.isfile(args.heimdall) else shutil.which('heimdall')
    if not heimdall:
        print('heimdall is not installed. Download it from github.com/Jon-Becker/heimdall-rs/releases', file=sys.stderr)
        return 2
    with open(args.bytecode) as f:
        code = f.read().strip()
    if code.startswith('0x'):
        code = code[2:]
    if not re.fullmatch(r'[0-9a-fA-F]+', code or ''):
        p.error('input file must hold hex bytecode (with or without 0x)')
    path_used, funcs, lines, first_sig = 'decompile', [], 0, None
    r = subprocess.run([heimdall, 'decompile', '0x' + code, '-o', 'print',
                        '--skip-resolving', '--include-sol'],
                       capture_output=True, text=True, timeout=600)
    out = r.stdout + r.stderr
    # The output is "ABI:\n\n[...json...]\nSource:\n\n<solidity>".
    abi = []
    m = re.search(r'ABI:\s*(\[.*?\])\s*Source:', out, re.S)
    if m:
        try:
            abi = json.loads(m.group(1))
        except json.JSONDecodeError:
            abi = []
    funcs = [e for e in abi if isinstance(e, dict) and e.get('type') == 'function']
    if funcs:
        f0 = funcs[0]
        outs = ', '.join(o.get('type', '?') for o in f0.get('outputs', []))
        first_sig = f"{f0.get('name', '?')}() -> {outs or 'void'}"
    src = out.split('Source:', 1)[1] if 'Source:' in out else ''
    lines = len([l for l in src.splitlines() if l.strip()])
    if r.returncode != 0 or not funcs:
        path_used = 'disassemble (decompile found no functions)'
        tmp = tempfile.mkdtemp(prefix='evm-mine-')
        try:
            # heimdall disassemble writes ./output/local/disassembled.asm
            # relative to the working directory, ignoring -o.
            r2 = subprocess.run([heimdall, 'disassemble', '0x' + code],
                                capture_output=True, text=True, timeout=600,
                                cwd=tmp)
            asm = os.path.join(tmp, 'output', 'local', 'disassembled.asm')
            if os.path.isfile(asm):
                with open(asm) as fh:
                    out2 = fh.read()
                lines = len([l for l in out2.splitlines() if l.strip()])
            else:
                lines = 0
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        funcs = []

    L = [f'# EVM mine — {os.path.basename(args.bytecode)}', '']
    L.append('> Behaviour research only. Decompiled line counts and one')
    L.append('> signature only — never full decompiled output.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Path used | {path_used} |')
    L.append(f'| Bytecode size | {len(code) // 2:,} bytes |')
    L.append(f'| Functions decompiled | {len(funcs)} |')
    L.append(f'| Output lines | {lines:,} |')
    if first_sig:
        L.append(f'| First function | `{first_sig}` |')
    L.append(f'| Size | {os.path.getsize(args.bytecode):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.bytecode)}` |')
    L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(funcs)} functions via {path_used})')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
