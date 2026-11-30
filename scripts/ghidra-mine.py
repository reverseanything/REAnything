#!/usr/bin/env python3
"""ghidra-mine — deep native analysis with Ghidra headless.

This is the answer to Hopper/IDA: Ghidra is free, open-source, and
does the same job — disassembly + decompilation. This wrapper runs
Ghidra's headless analyzer on a binary, dumps the function inventory
(name, address, size) and decompiles the largest function, then writes
a Markdown sheet. Hopper itself cannot run here (macOS-only,
commercial) and IDA is commercial — Ghidra covers their capability
class for free.

Behaviour research only. Static analysis of a file you own or are
authorized to examine. Function names and one decompiled signature
only — never full decompiled output in the report.

Usage:
    export GHIDRA_HOME=/path/to/ghidra_10.4_PUBLIC   # or pass --ghidra
    export JAVA_HOME=/path/to/jdk-17                  # Ghidra 10.4 needs JDK 17+
    python3 scripts/ghidra-mine.py /bin/ls

Prerequisites: Ghidra 10.4+ unpacked, JDK 17+. First run on a binary
is slow (analysis); the wrapper deletes its project afterwards.
Exit 0 = sheet written.
"""
import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT_DIR = os.path.join(HERE, 'ghidra')
DEFAULT_GHIDRA = os.path.expanduser('~/workspace/app-venture/tools/ghidra_10.4_PUBLIC')
DEFAULT_JDK = os.path.expanduser('~/opt/jdk-17.0.20.1+1')


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(description='Deep native analysis with Ghidra headless.')
    p.add_argument('binary', help='path to the binary to analyze')
    p.add_argument('--ghidra', default=os.environ.get('GHIDRA_HOME', DEFAULT_GHIDRA),
                   help='Ghidra install dir (default: $GHIDRA_HOME or ~/workspace/app-venture/tools/ghidra_10.4_PUBLIC)')
    p.add_argument('--java-home', default=os.environ.get('JAVA_HOME', DEFAULT_JDK),
                   help='JDK 17+ dir (default: $JAVA_HOME or ~/opt/jdk-17.0.20.1+1)')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.binary):
        p.error(f'not a file: {args.binary}')
    headless = os.path.join(args.ghidra, 'support', 'analyzeHeadless')
    if not os.path.isfile(headless):
        p.error(f'analyzeHeadless not found under {args.ghidra} — set --ghidra to your Ghidra install')
    java = os.path.join(args.java_home, 'bin', 'java')
    if not os.path.isfile(java):
        p.error(f'java not found under {args.java_home} — Ghidra 10.4 needs JDK 17+')
    env = dict(os.environ)
    env['JAVA_HOME'] = args.java_home
    env['PATH'] = os.path.join(args.java_home, 'bin') + ':' + env.get('PATH', '')
    tmp = tempfile.mkdtemp(prefix='ghidra-mine-')
    dump = os.path.join(tmp, 'functions.txt')
    proj = os.path.join(tmp, 'proj')
    os.makedirs(proj, exist_ok=True)  # analyzeHeadless needs the dir to exist
    dump_lines = None
    try:
        r = subprocess.run(
            [headless, proj, 'mine', '-import', os.path.abspath(args.binary),
             '-scriptPath', SCRIPT_DIR, '-postScript', 'DumpFunctions.py', dump,
             '-deleteProject'],
            capture_output=True, text=True, env=env, timeout=1200)
        if os.path.isfile(dump):
            with open(dump) as f:
                dump_lines = f.read().splitlines()
        else:
            print(f'Ghidra produced no function dump. analyzeHeadless output:\n{r.stdout[-2000:]}\n{r.stderr[-2000:]}', file=sys.stderr)
            return 1
    except subprocess.TimeoutExpired:
        print('Ghidra analysis timed out (1200s). Try a smaller binary first.', file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    funcs, decomp = [], None
    for line in dump_lines:
            if line.startswith('DECOMPILED|'):
                _, sig, n = line.split('|')
                decomp = (sig, int(n))
            elif line.count('|') == 2:
                name, addr, size = line.split('|')
                funcs.append((name, addr, int(size)))
    funcs.sort(key=lambda t: -t[2])

    L = [f'# Ghidra mine — {os.path.basename(args.binary)}', '']
    L.append('> Behaviour research only. Ghidra headless analysis of a file')
    L.append('> you own or are authorized to examine. Function names and one')
    L.append('> decompiled signature only — never full decompiled output.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Functions found | {len(funcs):,} |')
    L.append(f'| Total function bytes | {sum(f[2] for f in funcs):,} |')
    if decomp:
        L.append(f'| Largest function decompiled | {decomp[0]} ({decomp[1]} lines of C) |')
    L.append(f'| Size | {os.path.getsize(args.binary):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.binary)}` |')
    L.append('')
    if funcs:
        L.append('## Largest functions by size (top 15, [DEC-TARGET])')
        L.append('')
        L.append('| Function | Address | Size (bytes) |')
        L.append('|---|---|---|')
        for name, addr, size in funcs[:15]:
            L.append(f'| {name} | {addr} | {size:,} |')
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
