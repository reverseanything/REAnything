#!/usr/bin/env python3
"""macho-mine — static evidence sheet for a macOS Mach-O binary.

Parses the Mach-O header and load commands with the standard library
only: CPU type, file type, load-command inventory, and the linked dylib
names. Also decodes LC_FUNCTION_STARTS (the linker's ULEB128 delta
list of function-start VM addresses) and LC_DATA_IN_CODE (jump-table
and literal-data entries with their owning start). Plus the usual
size, hash, entropy, and string counts.

Behaviour research only. Static analysis of a file you own or are
authorized to examine. The reader does not disassemble.

Usage:
    python3 scripts/macho-mine.py program
    python3 scripts/macho-mine.py lib.dylib --keywords login,session

Prerequisites: Python 3.8+, `file` and `strings` (binutils) on PATH.
Exit 0 = sheet written.
"""
import argparse
import hashlib
import math
import os
import struct
import subprocess
import sys

MAGICS = {
    0xfeedface: 'Mach-O 32-bit',
    0xfeedfacf: 'Mach-O 64-bit',
    0xcefaedfe: 'Mach-O 32-bit (reverse)',
    0xcffaedfe: 'Mach-O 64-bit (reverse)',
    0xcafebabe: 'Mach-O universal (fat)',
    0xcafebabf: 'Mach-O universal 64 (fat)',
}
CPUS = {
    0x01000007: 'x86_64',
    0x0100000c: 'ARM64',
    0x00000007: 'x86',
    0x0000000c: 'ARM',
}
FILETYPES = {1: 'object', 2: 'executable', 6: 'dynamic library', 8: 'bundle'}
LOAD_CMDS = {
    0x1: 'LC_SEGMENT', 0x19: 'LC_SEGMENT_64', 0x2: 'LC_SYMTAB',
    0xb: 'LC_DYSYMTAB', 0xc: 'LC_LOAD_DYLIB', 0xd: 'LC_ID_DYLIB',
    0xe: 'LC_LOAD_DYLINKER', 0x18: 'LC_LOAD_WEAK_DYLIB',
    0x1b: 'LC_UUID', 0x1c: 'LC_RPATH', 0x1d: 'LC_CODE_SIGNATURE',
    0x23: 'LC_LOAD_UPWARD_DYLIB', 0x24: 'LC_VERSION_MIN_MACOSX',
    0x26: 'LC_FUNCTION_STARTS', 0x29: 'LC_DATA_IN_CODE',
    0x80000018: 'LC_LOAD_WEAK_DYLIB', 0x80000022: 'LC_DYLD_INFO_ONLY',
    0x80000028: 'LC_MAIN', 0x8000001c: 'LC_RPATH',
    0x80000023: 'LC_LOAD_UPWARD_DYLIB',
}
DICE_KINDS = {
    1: 'DICE_KIND_DATA', 2: 'JUMP_TABLE8', 3: 'JUMP_TABLE16',
    4: 'JUMP_TABLE32', 5: 'ABS_JUMP_TABLE32',
}
MAX_STARTS = 1000000  # bound on decoded starts (malformed-table guard)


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


def decode_uleb128(data, pos, end):
    """Decode one ULEB128 value from data[pos:end]; return (value, next_pos)
    or (None, pos) if truncated or overflowing a 64-bit value."""
    value = 0
    shift = 0
    while pos < end:
        b = data[pos]
        pos += 1
        if shift >= 64:
            return None, pos
        value |= (b & 0x7F) << shift
        if not b & 0x80:
            return value, pos
        shift += 7
    return None, pos


def decode_function_starts(data, dataoff, datasize, base, addr_bits, is_thumb_cpu):
    """Decode an LC_FUNCTION_STARTS delta list. Returns (starts, notes) where
    each start is (vmaddr, thumb); vmaddr is the cleared address."""
    starts = []
    notes = []
    end = min(dataoff + datasize, len(data))
    if dataoff + datasize > len(data):
        notes.append('table extends past end of file; decoded available bytes only')
    limit = 1 << addr_bits
    addr = base
    pos = dataoff
    terminated = False
    while pos < end:
        delta, pos = decode_uleb128(data, pos, end)
        if delta is None:
            notes.append('truncated or overflowing ULEB128; list ends here')
            break
        if delta == 0:
            terminated = True
            break
        addr += delta
        if addr >= limit:
            starts.append((addr, False))  # wrapped start stays in the list
            notes.append(f'wrapped start at 0x{addr:x}; decoding stopped')
            break
        thumb = bool(addr & 1) if is_thumb_cpu else False
        starts.append((addr & ~1 if is_thumb_cpu else addr, thumb))
        if len(starts) >= MAX_STARTS:
            notes.append(f'start cap ({MAX_STARTS}) reached; list truncated')
            break
    if not terminated and pos >= end:
        notes.append('list ends without its zero terminator')
    return starts, notes


def main():
    p = argparse.ArgumentParser(description='Static evidence sheet for a Mach-O binary.')
    p.add_argument('macho', help='path to the Mach-O binary')
    p.add_argument('--keywords', help='comma-separated keywords to count in the string pool')
    p.add_argument('--min-len', type=int, default=4, help='minimum string length (default: 4)')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.macho):
        p.error(f'not a file: {args.macho}')
    with open(args.macho, 'rb') as f:
        data = f.read()
    if len(data) < 32:
        p.error(f'too small to be Mach-O: {args.macho}')
    magic = struct.unpack_from('<I', data, 0)[0]
    if magic not in MAGICS:
        p.error(f'not a Mach-O binary (magic 0x{magic:08x}): {args.macho}')
    if 'fat' in MAGICS[magic]:
        p.error('fat/universal binaries: run macho-mine on a single-arch slice')
    is64 = magic in (0xfeedfacf, 0xcffaedfe)
    endian = '<' if magic in (0xfeedface, 0xfeedfacf) else '>'
    cputype, _, filetype, ncmds, sizeofcmds = struct.unpack_from(endian + 'IIIII', data, 4)
    cmds = []
    dylibs = []
    segments = []   # (segname, vmaddr, fileoff, vmsize, filesize)
    sections = []   # (sectname, segname, addr, size)
    funcstarts_cmd = None  # (dataoff, datasize)
    dataincode_cmd = None  # (dataoff, datasize)
    off = 32 if is64 else 28
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(endian + 'II', data, off)
        name = LOAD_CMDS.get(cmd, f'LC_0x{cmd:x}')
        cmds.append(name)
        if cmd in (0xc, 0xd, 0x18, 0x1f, 0x23,
                   0x80000018, 0x8000001f, 0x80000023):  # dylib commands: name is a string after the header
            raw = data[off + 24:off + cmdsize]
            s = raw.split(b'\x00')[0].decode('utf-8', 'replace')
            if s:
                dylibs.append(s)
        if cmd in (0x1, 0x19) and cmdsize >= 56:  # LC_SEGMENT / LC_SEGMENT_64
            if cmd == 0x19:
                segname, vmaddr, vmsize, fileoff, filesize, _, _, nsects, _ = \
                    struct.unpack_from(endian + '16sQQQQiiII', data, off + 8)
                sect_off, sect_size = off + 72, 80
            else:
                segname, vmaddr, vmsize, fileoff, filesize, _, _, nsects, _ = \
                    struct.unpack_from(endian + '16sIIIIiiII', data, off + 8)
                sect_off, sect_size = off + 56, 68
            segname = segname.split(b'\x00')[0].decode('utf-8', 'replace')
            segments.append((segname, vmaddr, fileoff, vmsize, filesize))
            for i in range(nsects):
                so = sect_off + i * sect_size
                if so + sect_size > len(data):
                    break
                if cmd == 0x19:
                    sn, sg, saddr, ssize = struct.unpack_from(
                        endian + '16s16sQQ', data, so)
                else:
                    sn, sg, saddr, ssize = struct.unpack_from(
                        endian + '16s16sII', data, so)
                sections.append((sn.split(b'\x00')[0].decode('utf-8', 'replace'),
                                 sg.split(b'\x00')[0].decode('utf-8', 'replace'),
                                 saddr, ssize))
        if cmd == 0x26 and cmdsize >= 16 and funcstarts_cmd is None:
            funcstarts_cmd = struct.unpack_from(endian + 'II', data, off + 8)
        if cmd == 0x29 and cmdsize >= 16 and dataincode_cmd is None:
            dataincode_cmd = struct.unpack_from(endian + 'II', data, off + 8)
        off += cmdsize if cmdsize >= 8 else 8

    # LC_FUNCTION_STARTS: first delta added to the vmaddr of the first
    # declared __TEXT segment; LC_DATA_IN_CODE offsets are deltas from the
    # mach_header address (the __TEXT vmaddr when __TEXT maps file offset 0).
    text_segs = [s for s in segments if s[0] == '__TEXT']
    text_base = text_segs[0][1] if text_segs else None
    header_addr = text_base if (text_segs and text_segs[0][2] == 0) else None
    is_thumb_cpu = cputype == 0x0000000c  # 32-bit ARM: bit 0 marks Thumb
    starts, start_notes = [], []
    if funcstarts_cmd is not None:
        if text_base is None:
            start_notes.append('no __TEXT segment: no anchor for start addresses')
        else:
            starts, start_notes = decode_function_starts(
                data, funcstarts_cmd[0], funcstarts_cmd[1], text_base,
                64 if is64 else 32, is_thumb_cpu)
    dice = []  # (offset, length, kind, vmaddr or None, owner index or None)
    dice_notes = []
    if dataincode_cmd is not None:
        doff, dsize = dataincode_cmd
        n = dsize // 8
        if dsize % 8:
            dice_notes.append(f'data tail shorter than 8 bytes ({dsize % 8} bytes ignored)')
        if doff + dsize > len(data):
            n = max(0, (len(data) - doff) // 8)
            dice_notes.append('table extends past end of file; decoded available entries only')
        prev_off = None
        for i in range(n):
            eoff, elen, ekind = struct.unpack_from(endian + 'IHH', data, doff + i * 8)
            if prev_off is not None and eoff <= prev_off:
                dice_notes.append(f'entry {i} offset 0x{eoff:x} not strictly increasing')
            prev_off = eoff
            vmaddr = (header_addr + eoff) if header_addr is not None else None
            owner = None
            if vmaddr is not None:
                for j, (saddr, _thumb) in enumerate(starts):
                    if saddr <= vmaddr:
                        owner = j
                    else:
                        break
            dice.append((eoff, elen, DICE_KINDS.get(ekind, f'0x{ekind:04x}'),
                         vmaddr, owner))
            if elen == 0:
                dice_notes.append(f'entry {i} has zero length')

    r = subprocess.run(['strings', '-n', str(args.min_len), args.macho],
                       capture_output=True, text=True)
    lines = r.stdout.splitlines()
    keywords = [w.strip() for w in (args.keywords or '').split(',') if w.strip()]
    lowered = [s.lower() for s in lines]
    hits = {w: sum(1 for s in lowered if w.lower() in s) for w in keywords}

    L = [f'# Mach-O mine — {os.path.basename(args.macho)}', '']
    L.append('> Behaviour research only. Static analysis of a file you own or')
    L.append('> are authorized to examine.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Format | {MAGICS[magic]} |')
    L.append(f'| CPU | {CPUS.get(cputype, f"unknown (0x{cputype:08x})")} |')
    L.append(f'| File type | {FILETYPES.get(filetype, f"unknown ({filetype})")} |')
    L.append(f'| Load commands | {ncmds} ({", ".join(sorted(set(cmds))) if cmds else "—"}) |')
    L.append(f'| Linked dylibs | {", ".join(sorted(set(dylibs))) if dylibs else "—"} |')
    L.append(f'| Size | {os.path.getsize(args.macho):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.macho)}` |')
    L.append(f'| Entropy (first 1 MB) | {entropy(args.macho)} / 8.0 |')
    L.append(f'| Strings (len >= {args.min_len}) | {len(lines):,} |')
    L.append(f'| Function starts (LC_FUNCTION_STARTS) | '
             f'{"absent" if funcstarts_cmd is None else f"{len(starts)} starts"} |')
    L.append(f'| Data in code (LC_DATA_IN_CODE) | '
             f'{"absent" if dataincode_cmd is None else f"{len(dice)} entries"} |')
    L.append('')
    if funcstarts_cmd is not None:
        L.append('## Function starts (LC_FUNCTION_STARTS) [LAYOUT]')
        L.append('')
        L.append(f'- Status: present (dataoff 0x{funcstarts_cmd[0]:x}, '
                 f'datasize {funcstarts_cmd[1]} bytes)')
        L.append(f'- Base: __TEXT vmaddr '
                 f'{"0x%x" % text_base if text_base is not None else "unknown (no __TEXT segment)"}')
        L.append(f'- Starts: {len(starts)}')
        for note in start_notes:
            L.append(f'- Note: {note}')
        if starts:
            L.append('')
            L.append('| # | VM address | Section | Thumb |')
            L.append('|---|---|---|---|')
            for i, (saddr, thumb) in enumerate(starts):
                sect = next((sn for sn, _sg, sa, ss in sections
                             if sa <= saddr < sa + ss), '—')
                L.append(f'| {i} | 0x{saddr:x} | {sect} | '
                         f'{"yes" if thumb else "—"} |')
        L.append('')
    if dataincode_cmd is not None:
        L.append('## Data in code (LC_DATA_IN_CODE) [LAYOUT]')
        L.append('')
        L.append(f'- Status: present (dataoff 0x{dataincode_cmd[0]:x}, '
                 f'datasize {dataincode_cmd[1]} bytes)')
        L.append(f'- Entries: {len(dice)}')
        for note in dice_notes:
            L.append(f'- Note: {note}')
        if dice:
            L.append('')
            L.append('| # | Offset | VM address | Length | Kind | Owner start |')
            L.append('|---|---|---|---|---|---|')
            for i, (eoff, elen, ekind, vmaddr, owner) in enumerate(dice):
                L.append(f'| {i} | 0x{eoff:x} | '
                         f'{"0x%x" % vmaddr if vmaddr is not None else "unmapped"} | '
                         f'{elen} | {ekind} | '
                         f'{"#%d" % owner if owner is not None else "—"} |')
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
        extra = ''
        if funcstarts_cmd is not None:
            extra += f', {len(starts)} function starts'
        if dataincode_cmd is not None:
            extra += f', {len(dice)} data-in-code entries'
        print(f'sheet written to {args.out} ({ncmds} load commands, {len(lines)} strings{extra})')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
