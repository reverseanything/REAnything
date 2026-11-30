#!/usr/bin/env python3
"""native-mine — deep ELF inventory with binutils (readelf).

What REA's native engines report at the triage level, from tools that
ship with every Linux box: header, program headers, sections, dynamic
symbols, linked libraries, and hardening flags (PIE / NX / RELRO /
stack canary / fortify / stripped). No disassembly here — that is
scripts/disasm-mine.py (Capstone) and scripts/ghidra-mine.py.

Behaviour research only. Static analysis of a file you own or are
authorized to examine.

Usage:
    python3 scripts/native-mine.py /bin/ls

Prerequisites: binutils (`readelf`) on PATH. Exit 0 = sheet written.
"""
import argparse
import hashlib
import os
import re
import subprocess
import sys
from collections import Counter


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else ''


def parse_header(text):
    out = {}
    for key in ('Class', 'Data', 'Type', 'Machine', 'Entry point address'):
        m = re.search(rf'^\s*{key}:\s+(.+)$', text, re.M)
        if m:
            out[key] = m.group(1).strip()
    return out


def parse_sections(text):
    # readelf -S -W lines: [ 13] .text PROGBITS 0000000000401000 001000 00a1b2 ...
    secs = {}
    for line in text.splitlines():
        m = re.match(r'\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)', line)
        if m:
            name, _typ, _addr, off, size = m.groups()
            secs[name] = (int(off, 16), int(size, 16))
    return secs


def parse_dynamic(text):
    needed, flags, rpath = [], [], None
    for line in text.splitlines():
        m = re.search(r'\(NEEDED\)\s+Shared library: \[(.+)\]', line)
        if m:
            needed.append(m.group(1))
        m = re.search(r'\(FLAGS\)\s+(.+)', line)
        if m:
            flags.append(m.group(1).strip())
        m = re.search(r'\((?:RPATH|RUNPATH)\)\s+Library (?:rpath|runpath): \[(.+)\]', line)
        if m:
            rpath = m.group(1)
    return needed, flags, rpath


def parse_symbols(text):
    # readelf -s -W lines: Num: Value Size Type Bind Vis Ndx Name
    syms = []
    for line in text.splitlines():
        m = re.match(r'\s*\d+:\s+[0-9a-f]+\s+(\d+)\s+(\S+)\s+(\S+)\s+\S+\s+\S+\s+(.+)$', line)
        if m:
            size, typ, bind, name = m.groups()
            # readelf appends version info: __stack_chk_fail@GLIBC_2.4 (2)
            name = name.strip().split('@')[0].split(' (')[0]
            syms.append((int(size), typ, bind, name))
    return syms


def main():
    p = argparse.ArgumentParser(description='Deep ELF inventory with binutils.')
    p.add_argument('elf', help='path to the ELF file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.elf):
        p.error(f'not a file: {args.elf}')
    with open(args.elf, 'rb') as f:
        if f.read(4) != b'\x7fELF':
            p.error(f'not an ELF file: {args.elf}')
    hdr = parse_header(run(['readelf', '-h', args.elf]))
    phdrs = run(['readelf', '-l', '-W', args.elf])
    secs = parse_sections(run(['readelf', '-S', '-W', args.elf]))
    needed, flags, rpath = parse_dynamic(run(['readelf', '-d', args.elf]))
    syms = parse_symbols(run(['readelf', '-s', '-W', args.elf]))
    has_interp = 'INTERP' in phdrs
    has_relro = 'GNU_RELRO' in phdrs
    m = re.search(r'GNU_STACK\s+0x[0-9a-f]+\s+0x[0-9a-f]+\s+0x[0-9a-f]+\s+(\S+)', phdrs)
    stack_flags = m.group(1) if m else '?'
    is_dyn = hdr.get('Type', '').startswith('DYN')
    dynsyms = [s for s in syms if s[1] in ('FUNC', 'OBJECT', 'NOTYPE')]
    funcs = sorted([s for s in syms if s[1] == 'FUNC' and s[0] > 0],
                   key=lambda s: -s[0])
    canary = any(s[3] == '__stack_chk_fail' for s in dynsyms)
    fortify = sum(1 for s in dynsyms if s[3].endswith('_chk'))
    by_type = Counter(s[1] for s in syms)
    by_bind = Counter(s[2] for s in syms)

    L = [f'# Native mine — {os.path.basename(args.elf)}', '']
    L.append('> Behaviour research only. Static analysis of a file you own or')
    L.append('> are authorized to examine. Symbols are identifiers — the same')
    L.append('> thing `nm` shows — never code or data contents.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Class | {hdr.get("Class", "?")} |')
    L.append(f'| Machine | {hdr.get("Machine", "?")} |')
    L.append(f'| Type | {hdr.get("Type", "?")} |')
    L.append(f'| Entry point | {hdr.get("Entry point address", "?")} |')
    L.append(f'| Interpreter | {"yes" if has_interp else "no"} |')
    L.append(f'| Sections | {len(secs)} |')
    for name in ('.text', '.rodata', '.data', '.symtab', '.dynsym', '.dynstr'):
        if name in secs:
            L.append(f'| Section {name} | {secs[name][1]:,} bytes |')
    L.append(f'| Symbols total | {len(syms):,} (FUNC {by_type.get("FUNC", 0):,}, OBJECT {by_type.get("OBJECT", 0):,}, GLOBAL {by_bind.get("GLOBAL", 0):,}, WEAK {by_bind.get("WEAK", 0):,}) |')
    L.append(f'| Stripped | {"yes — no .symtab" if ".symtab" not in secs else "no — .symtab present"} |')
    L.append(f'| Linked libraries | {", ".join(needed) if needed else "—"} |')
    if rpath:
        L.append(f'| RPATH/RUNPATH | {rpath} |')
    L.append(f'| Size | {os.path.getsize(args.elf):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.elf)}` |')
    L.append('')
    L.append('## Hardening')
    L.append('')
    L.append('| Check | Result |')
    L.append('|---|---|')
    L.append(f'| PIE | {"yes (DYN + INTERP)" if is_dyn and has_interp else "no"} |')
    L.append(f'| NX stack | {"yes" if "X" not in stack_flags and "E" not in stack_flags else "no (GNU_STACK " + stack_flags + ")"} |')
    L.append(f'| RELRO | {"Full (BIND_NOW)" if has_relro and any("BIND_NOW" in f for f in flags) else ("Partial" if has_relro else "no")} |')
    L.append(f'| Stack canary | {"yes (__stack_chk_fail)" if canary else "no"} |')
    L.append(f'| Fortified functions | {fortify} (`*_chk` symbols) |')
    L.append('')
    if funcs:
        L.append('## Largest functions by size (top 10, [DEC-TARGET])')
        L.append('')
        L.append('| Function | Size (bytes) |')
        L.append('|---|---|')
        for size, _typ, _bind, name in funcs[:10]:
            L.append(f'| {name} | {size:,} |')
        L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(syms)} symbols, {len(secs)} sections)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
