#!/usr/bin/env python3
"""pe-mine — static evidence sheet for a Windows PE file (.exe/.dll/.sys).

Parses the DOS + COFF + optional headers with the standard library only:
machine type, section table (names + sizes), and the import DLL names
taken from the string pool (names only, never code). Plus the usual size,
hash, entropy, and string counts.

Behaviour research only. Static analysis of a file you own or are
authorized to examine.

Usage:
    python3 scripts/pe-mine.py program.exe
    python3 scripts/pe-mine.py library.dll --keywords login,session

Prerequisites: Python 3.8+, `file` and `strings` (binutils) on PATH.
Exit 0 = sheet written.
"""
import argparse
import hashlib
import math
import os
import re
import struct
import subprocess
import sys

MACHINES = {
    0x014c: 'i386 (32-bit)',
    0x8664: 'x86-64 (64-bit)',
    0x01c0: 'ARM',
    0xaa64: 'ARM64',
    0x01c4: 'ARMv7',
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def entropy(path):
    with open(path, 'rb') as f:
        data = f.read(1 << 20)
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    ent = 0.0
    for c in counts:
        if c:
            p = c / len(data)
            ent -= p * math.log2(p)
    return round(ent, 2)


def main():
    p = argparse.ArgumentParser(description='Static evidence sheet for a Windows PE file.')
    p.add_argument('pe', help='path to the .exe/.dll/.sys file')
    p.add_argument('--keywords', help='comma-separated keywords to count in the string pool')
    p.add_argument('--min-len', type=int, default=4, help='minimum string length (default: 4)')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.pe):
        p.error(f'not a file: {args.pe}')
    with open(args.pe, 'rb') as f:
        data = f.read()
    if len(data) < 64 or data[:2] != b'MZ':
        p.error(f'not a PE file (no MZ header): {args.pe}')
    e_lfanew = struct.unpack_from('<I', data, 0x3c)[0]
    if data[e_lfanew:e_lfanew + 4] != b'PE\x00\x00':
        p.error(f'not a PE file (no PE signature): {args.pe}')
    coff = e_lfanew + 4
    machine, n_sections, _, _, _, opt_size, _ = struct.unpack_from('<HHIIIHH', data, coff)
    opt = coff + 20
    is64 = struct.unpack_from('<H', data, opt)[0] == 0x20b
    sections = []
    sec_table = opt + opt_size
    for i in range(n_sections):
        off = sec_table + i * 40
        name = data[off:off + 8].rstrip(b'\x00').decode('ascii', 'replace')
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from('<IIII', data, off + 8)
        sections.append((name, vsize, raw_size))
    # Import DLL names from the string pool (names only).
    r = subprocess.run(['strings', '-n', str(args.min_len), args.pe],
                       capture_output=True, text=True)
    lines = r.stdout.splitlines()
    # Import DLL names from the string pool (names only). A real DLL name
    # is one token ending in .dll — this drops sentences that merely
    # mention a DLL ("Failed to load dxgi.dll") and stray fragments.
    dll_re = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.\-]*\.dll$', re.IGNORECASE)
    dlls = sorted({s for s in lines if dll_re.match(s)})
    keywords = [w.strip() for w in (args.keywords or '').split(',') if w.strip()]
    lowered = [s.lower() for s in lines]
    hits = {w: sum(1 for s in lowered if w.lower() in s) for w in keywords}

    L = [f'# PE mine — {os.path.basename(args.pe)}', '']
    L.append('> Behaviour research only. Static analysis of a file you own or')
    L.append('> are authorized to examine.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Machine | {MACHINES.get(machine, f"unknown (0x{machine:04x})")} |')
    L.append(f'| PE format | {"PE32+ (64-bit)" if is64 else "PE32 (32-bit)"} |')
    L.append(f'| Sections | {n_sections} |')
    L.append(f'| Size | {os.path.getsize(args.pe):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.pe)}` |')
    L.append(f'| Entropy (first 1 MB) | {entropy(args.pe)} / 8.0 |')
    L.append(f'| Strings (len >= {args.min_len}) | {len(lines):,} |')
    L.append(f'| Import DLLs (from string pool) | {", ".join(dlls) if dlls else "—"} |')
    L.append('')
    if sections:
        L.append('## Sections')
        L.append('')
        L.append('| Name | Virtual size | Raw size |')
        L.append('|---|---|---|')
        for name, vsize, raw_size in sections:
            L.append(f'| `{name}` | {vsize:,} | {raw_size:,} |')
        L.append('')
    if hits:
        L.append('## Keyword hits (counts only, [STRINGS])')
        L.append('')
        L.append('| Keyword | Matches |')
        L.append('|---|---|')
        for w, n in hits.items():
            L.append(f'| {w} | {n} |')
        L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({n_sections} sections, {len(lines)} strings)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
