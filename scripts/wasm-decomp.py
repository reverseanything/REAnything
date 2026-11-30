#!/usr/bin/env python3
"""wasm-decomp — WebAssembly decompilation with wabt.

Runs `wasm-decompile` on a module and reports what it produces:
function count and decompiled line count, plus the signature of the
first exported function. This goes one step beyond
scripts/wasm-mine.py (sections + imports/exports) and beyond REA's
WASM coverage (structure only) — real readable code, counted, never
dumped in full.

Behaviour research only. Static analysis of a file you own or are
authorized to examine. Counts and one signature only.

Usage:
    python3 scripts/wasm-decomp.py module.wasm

Prerequisites: wabt (`apt install wabt` on Ubuntu). Exit 0 = sheet
written.
"""
import argparse
import hashlib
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


def main():
    p = argparse.ArgumentParser(description='WebAssembly decompilation with wabt.')
    p.add_argument('wasm', help='path to the .wasm module')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.wasm):
        p.error(f'not a file: {args.wasm}')
    decompiler = shutil_which()
    if decompiler is None:
        print('wasm-decompile is not installed. Run: apt install wabt', file=sys.stderr)
        return 2
    r = subprocess.run([decompiler, args.wasm], capture_output=True, text=True)
    if r.returncode != 0:
        print(f'wasm-decompile failed: {r.stderr.strip()[:500]}', file=sys.stderr)
        return 1
    code = r.stdout
    funcs = re.findall(r'^(?:export\s+)?function\s+([^\s(]+)\s*\(', code, re.M)
    first_sig = None
    for line in code.splitlines():
        m = re.match(r'^(?:export\s+)?function\s+\S+\s*\(.*', line)
        if m:
            first_sig = m.group(0).strip()
            break

    L = [f'# WASM decompile — {os.path.basename(args.wasm)}', '']
    L.append('> Behaviour research only. Decompiled line counts and one')
    L.append('> signature only — never full decompiled output.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Functions decompiled | {len(funcs)} |')
    L.append(f'| Decompiled lines | {len(code.splitlines()):,} |')
    if first_sig:
        L.append(f'| First function | `{first_sig}` |')
    L.append(f'| Size | {os.path.getsize(args.wasm):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.wasm)}` |')
    L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(funcs)} functions)')
    else:
        print(text, end='')
    return 0


def shutil_which():
    import shutil
    found = shutil.which('wasm-decompile')
    if found:
        return found
    # Durable install: VM replacements wipe apt packages, so wabt's
    # static release lives under ~/workspace (which survives).
    static = os.path.expanduser(
        '~/workspace/app-venture/tools/wabt-1.0.34/bin/wasm-decompile')
    return static if os.path.isfile(static) else None


if __name__ == '__main__':
    sys.exit(main())
