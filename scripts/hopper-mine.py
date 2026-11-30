#!/usr/bin/env python3
"""hopper-mine — function inventory from a Hopper disassembly export.

Hopper is commercial and, per docs/byo-engines.md, runs only on macOS,
so it can never run on this Linux VM. This is the bring-your-own
option, the same shape as scripts/ida-mine.py: if you use a Mac with
Hopper, export the disassembly (File > Export > Disassembly) and this
script inventories the export — procedure count, instruction counts,
and the largest procedures.

Expected export format (Hopper's disassembly text export): one
instruction per line, each starting with a hex address, e.g.
``0000000100003f40    push   rbp``; procedures are introduced by a
label line at column 0 (``_main:``) and/or a comment banner naming
the procedure. REA drives Hopper through its own native bridge, not
through a text export, so no exact export grammar is documented in
the REA repo — this parser is deliberately tolerant and accepts all
three procedure markers above, plus ``; procedure: <name>`` comment
lines. Lines that match none of these are counted only when they
carry an address inside a procedure. An export with no recognisable
procedures reports 0 procedures honestly; nothing is guessed.

With no export file, the script checks for a Hopper installation
(``HOPPER_LAUNCHER_PATH``, a ``hopper`` launcher on PATH, or the
macOS ``Hopper Disassembler.app`` bundle) and reports the BYO route,
exiting 0 with an honest empty result. It never fabricates
procedures, and it never launches or installs Hopper.

Behaviour research only. Static analysis of an export you produced
yourself. Counts and names only — never code dumps.

Usage:
    python3 scripts/hopper-mine.py [export.txt]

Prerequisites: Python 3.8+. Exit 0 = sheet written.
"""
import argparse
import hashlib
import os
import re
import shutil
import sys

MACOS_APP = os.path.expanduser('~/Applications/Hopper Disassembler.app')

ADDR_RE = re.compile(r'^\s*[0-9A-Fa-f]{4,}\s+')
LABEL_RE = re.compile(r'^([A-Za-z_.$][\w.$-]*):\s*(;.*)?$')
BANNER_RE = re.compile(r'^;\s*=+\s*(?:S\s*U\s*B\s*R\s*O\s*U\s*T\s*I\s*N\s*E|PROCEDURE)\s*=+', re.I)
PROC_COMMENT_RE = re.compile(r'^;\s*procedure:\s*(\S+)', re.I)


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def find_hopper():
    hits = []
    env = os.environ.get('HOPPER_LAUNCHER_PATH')
    if env:
        hits.append(f'HOPPER_LAUNCHER_PATH={env}')
    launcher = shutil.which('hopper')
    if launcher:
        hits.append(f'launcher on PATH: {launcher}')
    if os.path.isdir(MACOS_APP):
        hits.append(f'macOS bundle: {MACOS_APP}')
    return hits


def parse(lines):
    """Return (procedures, symbols, instructions): procedures is a list
    of (name, instruction count); symbols counts every label line."""
    procs = []
    symbols = 0
    current, count = None, 0
    pending_banner = False
    for line in lines:
        if BANNER_RE.match(line):
            pending_banner = True
            continue
        m = PROC_COMMENT_RE.match(line)
        if m:
            if current is not None:
                procs.append((current, count))
            current, count = m.group(1), 0
            pending_banner = False
            continue
        m = LABEL_RE.match(line)
        if m:
            symbols += 1
            name = m.group(1)
            if pending_banner or current is None:
                # A label right after a procedure banner, or the first
                # label in the file, starts a procedure.
                if current is not None:
                    procs.append((current, count))
                current, count = name, 0
            pending_banner = False
            continue
        pending_banner = False
        if current is not None and ADDR_RE.match(line):
            if not line.strip().startswith(';'):
                count += 1
    if current is not None:
        procs.append((current, count))
    procs.sort(key=lambda t: -t[1])
    return procs, symbols, sum(c for _, c in procs)


def byo_sheet():
    hits = find_hopper()
    L = ['# Hopper mine', '']
    L.append('> Behaviour research only. Hopper is commercial and runs')
    L.append('> only on macOS, so it can never run on this Linux VM.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Hopper found here | {"; ".join(hits) if hits else "no — none detected"} |')
    L.append(f'| `HOPPER_LAUNCHER_PATH` | {os.environ.get("HOPPER_LAUNCHER_PATH", "(unset)")} |')
    L.append('')
    L.append('## Hopper not installed — bring your own license')
    L.append('')
    L.append('No Hopper installation was detected and no export file was')
    L.append('given. Hopper is paid software with its own licence; REA')
    L.append('reuses a detected installation and never installs it, and')
    L.append('neither does this script. If you use a Mac with Hopper,')
    L.append('export the disassembly (File > Export > Disassembly) and run')
    L.append('`python3 scripts/hopper-mine.py export.txt`. Ghidra already')
    L.append('covers Hopper\'s job (disassembly + decompilation) for free')
    L.append('on every platform, so this is a convenience, not a gap.')
    L.append('No procedures are reported because none were observed.')
    L.append('')
    return '\n'.join(L) + '\n'


def main():
    p = argparse.ArgumentParser(description='Function inventory from a Hopper disassembly export.')
    p.add_argument('export', nargs='?', help='path to the Hopper disassembly text export (omit for the BYO check)')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not args.export:
        text = byo_sheet()
        if args.out:
            with open(args.out, 'w') as f:
                f.write(text)
            print(f'sheet written to {args.out} (Hopper absent)')
        else:
            print(text, end='')
        return 0

    if not os.path.isfile(args.export):
        p.error(f'not a file: {args.export}')
    with open(args.export, errors='replace') as f:
        lines = f.read().splitlines()
    procs, symbols, total_insn = parse(lines)

    L = [f'# Hopper mine — {os.path.basename(args.export)}', '']
    L.append('> Behaviour research only. Inventory of a Hopper')
    L.append('> disassembly export you produced yourself — counts and')
    L.append('> names only.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Procedures | {len(procs):,} |')
    L.append(f'| Symbols (labels) | {symbols:,} |')
    L.append(f'| Instructions | {total_insn:,} |')
    L.append(f'| Lines | {len(lines):,} |')
    L.append(f'| Size | {os.path.getsize(args.export):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.export)}` |')
    L.append('')
    if procs:
        L.append('## Largest procedures by instruction count (top 15, [DEC-TARGET])')
        L.append('')
        L.append('| Procedure | Instructions |')
        L.append('|---|---|')
        for name, n in procs[:15]:
            L.append(f'| {name} | {n:,} |')
        L.append('')
    else:
        L.append('No procedures were recognised in this export — the file')
        L.append('may use a banner/label spelling this tolerant parser does')
        L.append('not know. Nothing was guessed; check the export format')
        L.append('against the shapes listed in the script docstring.')
        L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(procs)} procedures)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
