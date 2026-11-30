#!/usr/bin/env python3
"""rizin-mine — function inventory with Rizin headless.

The answer to the "no free Rizin" gap: Rizin is free and open-source,
and its binary release runs on Linux without a distro package. This
wrapper runs Rizin headless (`-AA` full analysis, `aflj` JSON function
list) on a binary and writes a Markdown sheet with the function
inventory. When the target is /bin/ls it cross-checks the count
against the known Ghidra result for the same binary (412 functions,
see docs/deep-analysis.md) — the two engines use different analysis
heuristics, so the counts need not be identical, only the same order
of magnitude.

Behaviour research only. Static analysis of a file you own or are
authorized to examine. Function names and counts only — never
decompiled output in the report.

Usage:
    python3 scripts/rizin-mine.py /bin/ls

Prerequisites: Rizin 0.9.1+ unpacked under
~/workspace/app-venture/tools/rizin/ (or pass --rizin). Exit 0 =
sheet written.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys

DEFAULT_RIZIN = os.path.expanduser('~/workspace/app-venture/tools/rizin/bin/rizin')
# Documented Ghidra result for /bin/ls (docs/deep-analysis.md).
GHIDRA_LS_FUNCTIONS = 412


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(description='Function inventory with Rizin headless.')
    p.add_argument('binary', help='path to the binary to analyze')
    p.add_argument('--rizin', default=os.environ.get('RIZIN', DEFAULT_RIZIN),
                   help='rizin binary by absolute path (default: $RIZIN or ~/workspace/app-venture/tools/rizin/bin/rizin)')
    p.add_argument('--ghidra-count', type=int, default=None,
                   help='known Ghidra function count for this binary, to cross-check against')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.binary):
        p.error(f'not a file: {args.binary}')
    if not os.path.isabs(args.rizin):
        p.error(f'--rizin must name the rizin binary by absolute path: {args.rizin}')
    if not os.path.isfile(args.rizin):
        p.error(f'rizin not found at {args.rizin} — install the Linux x86_64 release from '
                'rizin.re / github.com/rizinorg/rizin/releases under '
                '~/workspace/app-venture/tools/rizin/ or pass --rizin /absolute/path/to/rizin')

    ver = subprocess.run([args.rizin, '-v'], capture_output=True,
                         text=True, timeout=30)
    version = ver.stdout.strip().splitlines()[0] if ver.stdout else 'unknown'

    try:
        r = subprocess.run(
            [args.rizin, '-e', 'scr.color=false', '-AA', '-qc', 'aflj',
             os.path.abspath(args.binary)],
            capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        print('Rizin analysis timed out (600s). Try a smaller binary first.', file=sys.stderr)
        return 1
    if r.returncode != 0:
        print(f'Rizin failed (exit {r.returncode}):\n{r.stderr[-2000:]}', file=sys.stderr)
        return 1
    try:
        funcs = json.loads(r.stdout)
    except json.JSONDecodeError as e:
        print(f'Rizin produced no parseable function list ({e}). '
              f'stdout tail:\n{r.stdout[-1000:]}\nstderr tail:\n{r.stderr[-1000:]}',
              file=sys.stderr)
        return 1

    funcs = sorted(funcs, key=lambda f: -f.get('size', 0))
    total = sum(f.get('size', 0) for f in funcs)

    ghidra_count = args.ghidra_count
    # /bin is a symlink to /usr/bin on merged-/usr systems, so resolve
    # both spellings before comparing.
    if ghidra_count is None and os.path.realpath(args.binary) in ('/bin/ls', '/usr/bin/ls'):
        ghidra_count = GHIDRA_LS_FUNCTIONS
    agreement = None
    if ghidra_count:
        ratio = len(funcs) / ghidra_count if ghidra_count else 0
        # Same order of magnitude and within a factor of 2 counts as
        # agreement: the engines use different analysis heuristics.
        agreement = 'agree (same order of magnitude)' if 0.5 <= ratio <= 2.0 else 'DIVERGE'

    L = [f'# Rizin mine — {os.path.basename(args.binary)}', '']
    L.append('> Behaviour research only. Rizin headless analysis of a file')
    L.append('> you own or are authorized to examine. Function names and')
    L.append('> counts only — never decompiled output.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Tool | `{args.rizin}` ({version}) |')
    L.append(f'| Analysis | `-AA` (full) + `aflj` |')
    L.append(f'| Functions found | {len(funcs):,} |')
    L.append(f'| Total function bytes | {total:,} |')
    if ghidra_count:
        L.append(f'| Ghidra count (same binary) | {ghidra_count:,} |')
        L.append(f'| Cross-check | {agreement} — Rizin finds {len(funcs) / ghidra_count:.0%} of Ghidra\'s count |')
    L.append(f'| Size | {os.path.getsize(args.binary):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.binary)}` |')
    L.append('')
    if funcs:
        L.append('## Largest functions by size (top 15, [DEC-TARGET])')
        L.append('')
        L.append('| Function | Offset | Size (bytes) |')
        L.append('|---|---|---|')
        for f in funcs[:15]:
            L.append(f"| {f.get('name', '?')} | 0x{f.get('offset', 0):x} | {f.get('size', 0):,} |")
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
