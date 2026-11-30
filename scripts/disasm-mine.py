#!/usr/bin/env python3
"""disasm-mine — instruction-level analysis with Capstone.

Disassembles .text and reports what the code actually does at the
instruction level: total instructions, mnemonic histogram, calls and
their distinct targets (count only), returns, branches, indirect
calls/jumps, syscalls, and a heuristic function count from the classic
`push rbp; mov rbp, rsp` prologue. This is the layer below
scripts/native-mine.py (symbols) and above scripts/ghidra-mine.py
(decompilation).

Behaviour research only. Static analysis of a file you own or are
authorized to examine. Instruction counts and mnemonics only — never
full disassembly dumps in the report.

Usage:
    python3 scripts/disasm-mine.py /bin/ls

Prerequisites: `readelf` on PATH, `pip install capstone`.
Exit 0 = sheet written.
"""
import argparse
import glob
import hashlib
import os
import re
import subprocess
import sys
from collections import Counter

# Durable install: VM replacements wipe system site-packages, so the
# deep-tier Python tools live in a venv under ~/workspace (which
# survives). Prefer a system install when present; fall back to it.
for _venv in glob.glob(os.path.expanduser(
        '~/workspace/app-venture/tools/venv/lib/python*/site-packages')):
    if _venv not in sys.path:
        sys.path.append(_venv)

try:
    import capstone
    HAVE_CAPSTONE = True
except ImportError:
    HAVE_CAPSTONE = False


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def text_section(path):
    r = subprocess.run(['readelf', '-S', '-W', path], capture_output=True, text=True)
    for line in r.stdout.splitlines():
        m = re.match(r'\s*\[\s*\d+\]\s+\.text\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)', line)
        if m:
            addr, off, size = (int(x, 16) for x in m.groups())
            return addr, off, size
    return None


def main():
    p = argparse.ArgumentParser(description='Instruction-level analysis with Capstone.')
    p.add_argument('elf', help='path to the ELF file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not HAVE_CAPSTONE:
        print('capstone is not installed. Run: pip install capstone', file=sys.stderr)
        return 2
    if not os.path.isfile(args.elf):
        p.error(f'not a file: {args.elf}')
    with open(args.elf, 'rb') as f:
        if f.read(4) != b'\x7fELF':
            p.error(f'not an ELF file: {args.elf}')
    hdr = subprocess.run(['readelf', '-h', args.elf], capture_output=True, text=True).stdout
    is64 = 'Class:                             ELF64' in hdr
    sec = text_section(args.elf)
    if sec is None:
        p.error(f'no .text section found in {args.elf}')
    addr, off, size = sec
    with open(args.elf, 'rb') as f:
        f.seek(off)
        code = f.read(size)
    md = capstone.Cs(capstone.CS_ARCH_X86,
                     capstone.CS_MODE_64 if is64 else capstone.CS_MODE_32)
    md.detail = True
    mnems, calls, rets, cond, ind_call, ind_jmp, syscalls = Counter(), 0, 0, 0, 0, 0, 0
    call_targets = set()
    total = 0
    for insn in md.disasm(code, addr):
        total += 1
        mnems[insn.mnemonic] += 1
        if insn.mnemonic == 'call':
            calls += 1
            op = insn.op_str
            if op.startswith('0x'):
                call_targets.add(op)
            else:
                ind_call += 1
        elif insn.mnemonic == 'ret':
            rets += 1
        elif insn.mnemonic.startswith('j') and insn.mnemonic != 'jmp':
            cond += 1
        elif insn.mnemonic == 'jmp':
            if not insn.op_str.startswith('0x'):
                ind_jmp += 1
        elif insn.mnemonic == 'syscall':
            syscalls += 1
    # Heuristic function count: classic prologue push rbp; mov rbp, rsp.
    prologues = code.count(b'\x55\x48\x89\xe5')

    L = [f'# Disassembly mine — {os.path.basename(args.elf)}', '']
    L.append('> Behaviour research only. Instruction counts and mnemonics')
    L.append('> only — never full disassembly dumps. Prologue count is a')
    L.append('> heuristic, not a function list.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Architecture | {"x86-64" if is64 else "x86-32"} |')
    L.append(f'| .text size | {size:,} bytes |')
    L.append(f'| Instructions decoded | {total:,} |')
    L.append(f'| Distinct mnemonics | {len(mnems)} |')
    L.append(f'| Calls | {calls:,} (distinct direct targets: {len(call_targets):,}, indirect: {ind_call:,}) |')
    L.append(f'| Returns | {rets:,} |')
    L.append(f'| Conditional branches | {cond:,} |')
    L.append(f'| Indirect jumps | {ind_jmp:,} |')
    L.append(f'| Syscalls | {syscalls:,} |')
    L.append(f'| Prologue heuristic (functions) | ~{prologues:,} |')
    L.append(f'| Size | {os.path.getsize(args.elf):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.elf)}` |')
    L.append('')
    L.append('## Top mnemonics')
    L.append('')
    L.append('| Mnemonic | Count |')
    L.append('|---|---|')
    for m, n in mnems.most_common(15):
        L.append(f'| {m} | {n:,} |')
    L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({total} instructions)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
