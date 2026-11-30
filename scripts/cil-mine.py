#!/usr/bin/env python3
"""cil-mine — .NET CIL opcode inventory for an assembly.

Reads the MethodDef table, follows each method RVA to its body, and
decodes the IL instruction stream with the ECMA-335 opcode table:
mnemonic histogram, calls, branches, and returns. This is the CIL
layer REA reports as "metadata + CIL only" — the inventory, not a
decompiler. Full C# decompilation stays bring-your-own (ILSpy/dnSpy).

Supports small-heap assemblies (2-byte string/blob indices, all
tables under 65,536 rows) — the common case. Anything else fails
plainly instead of mis-decoding.

Behaviour research only. Static analysis of a file you own or are
authorized to examine. Opcode counts only — never full IL dumps.

Usage:
    python3 scripts/cil-mine.py library.dll

Prerequisites: Python 3.8+. Exit 0 = sheet written.
"""
import argparse
import hashlib
import os
import struct
import sys
from collections import Counter

# ECMA-335 opcode -> operand size in bytes (None = variable, switch).
# Single-byte opcodes 0x00-0xFF; 0xFE prefix handled separately.
OPCODES = {
    0x00: ('nop', 0), 0x01: ('break', 0), 0x02: ('ldarg.0', 0),
    0x03: ('ldarg.1', 0), 0x04: ('ldarg.2', 0), 0x05: ('ldarg.3', 0),
    0x06: ('ldloc.0', 0), 0x07: ('ldloc.1', 0), 0x08: ('ldloc.2', 0),
    0x09: ('ldloc.3', 0), 0x0A: ('stloc.0', 0), 0x0B: ('stloc.1', 0),
    0x0C: ('stloc.2', 0), 0x0D: ('stloc.3', 0), 0x0E: ('ldarg.s', 1),
    0x0F: ('ldarga.s', 1), 0x10: ('starg.s', 1), 0x11: ('ldloc.s', 1),
    0x12: ('ldloca.s', 1), 0x13: ('stloc.s', 1), 0x14: ('ldnull', 0),
    0x15: ('ldc.i4.m1', 0), 0x16: ('ldc.i4.0', 0), 0x17: ('ldc.i4.1', 0),
    0x18: ('ldc.i4.2', 0), 0x19: ('ldc.i4.3', 0), 0x1A: ('ldc.i4.4', 0),
    0x1B: ('ldc.i4.5', 0), 0x1C: ('ldc.i4.6', 0), 0x1D: ('ldc.i4.7', 0),
    0x1E: ('ldc.i4.8', 0), 0x1F: ('ldc.i4.s', 1), 0x20: ('ldc.i4', 4),
    0x21: ('ldc.i8', 8), 0x22: ('ldc.r4', 4), 0x23: ('ldc.r8', 8),
    0x25: ('dup', 0), 0x26: ('pop', 0), 0x27: ('jmp', 4),
    0x28: ('call', 4), 0x29: ('calli', 4), 0x2A: ('ret', 0),
    0x2B: ('br.s', 1), 0x2C: ('brfalse.s', 1), 0x2D: ('brtrue.s', 1),
    0x2E: ('beq.s', 1), 0x2F: ('bge.s', 1), 0x30: ('bgt.s', 1),
    0x31: ('ble.s', 1), 0x32: ('blt.s', 1), 0x33: ('bne.un.s', 1),
    0x34: ('bge.un.s', 1), 0x35: ('bgt.un.s', 1), 0x36: ('ble.un.s', 1),
    0x37: ('blt.un.s', 1), 0x38: ('br', 4), 0x39: ('brfalse', 4),
    0x3A: ('brtrue', 4), 0x3B: ('beq', 4), 0x3C: ('bge', 4),
    0x3D: ('bgt', 4), 0x3E: ('ble', 4), 0x3F: ('blt', 4),
    0x40: ('bne.un', 4), 0x41: ('bge.un', 4), 0x42: ('bgt.un', 4),
    0x43: ('ble.un', 4), 0x44: ('blt.un', 4), 0x45: ('switch', None),
    0x46: ('ldind.i1', 0), 0x47: ('ldind.u1', 0), 0x48: ('ldind.i2', 0),
    0x49: ('ldind.u2', 0), 0x4A: ('ldind.i4', 0), 0x4B: ('ldind.u4', 0),
    0x4C: ('ldind.i8', 0), 0x4D: ('ldind.i', 0), 0x4E: ('ldind.r4', 0),
    0x4F: ('ldind.r8', 0), 0x50: ('ldind.ref', 0), 0x51: ('stind.ref', 0),
    0x52: ('stind.i1', 0), 0x53: ('stind.i2', 0), 0x54: ('stind.i4', 0),
    0x55: ('stind.i8', 0), 0x56: ('stind.r4', 0), 0x57: ('stind.r8', 0),
    0x58: ('add', 0), 0x59: ('sub', 0), 0x5A: ('mul', 0),
    0x5B: ('div', 0), 0x5C: ('div.un', 0), 0x5D: ('rem', 0),
    0x5E: ('rem.un', 0), 0x5F: ('and', 0), 0x60: ('or', 0),
    0x61: ('xor', 0), 0x62: ('shl', 0), 0x63: ('shr', 0),
    0x64: ('shr.un', 0), 0x65: ('neg', 0), 0x66: ('not', 0),
    0x67: ('conv.i1', 0), 0x68: ('conv.i2', 0), 0x69: ('conv.i4', 0),
    0x6A: ('conv.i8', 0), 0x6B: ('conv.r4', 0), 0x6C: ('conv.r8', 0),
    0x6D: ('conv.u4', 0), 0x6E: ('conv.u8', 0), 0x6F: ('callvirt', 4),
    0x70: ('cpobj', 4), 0x71: ('ldobj', 4), 0x72: ('ldstr', 4),
    0x73: ('newobj', 4), 0x74: ('castclass', 4), 0x75: ('isinst', 4),
    0x76: ('conv.r.un', 0), 0x79: ('unbox', 4), 0x7A: ('throw', 0),
    0x7B: ('ldfld', 4), 0x7C: ('ldflda', 4), 0x7D: ('stfld', 4),
    0x7E: ('ldsfld', 4), 0x7F: ('ldsflda', 4), 0x80: ('stsfld', 4),
    0x81: ('stobj', 4), 0x82: ('conv.ovf.i1.un', 0), 0x83: ('conv.ovf.i2.un', 0),
    0x84: ('conv.ovf.i4.un', 0), 0x85: ('conv.ovf.i8.un', 0),
    0x86: ('conv.ovf.u1.un', 0), 0x87: ('conv.ovf.u2.un', 0),
    0x88: ('conv.ovf.u4.un', 0), 0x89: ('conv.ovf.u8.un', 0),
    0x8A: ('conv.ovf.i.un', 0), 0x8B: ('conv.ovf.u.un', 0),
    0x8C: ('box', 4), 0x8D: ('newarr', 4), 0x8E: ('ldlen', 0),
    0x8F: ('ldelema', 4), 0x90: ('ldelem.i1', 0), 0x91: ('ldelem.u1', 0),
    0x92: ('ldelem.i2', 0), 0x93: ('ldelem.u2', 0), 0x94: ('ldelem.i4', 0),
    0x95: ('ldelem.u4', 0), 0x96: ('ldelem.i8', 0), 0x97: ('ldelem.i', 0),
    0x98: ('ldelem.r4', 0), 0x99: ('ldelem.r8', 0), 0x9A: ('ldelem.ref', 0),
    0x9B: ('stelem.i', 0), 0x9C: ('stelem.i1', 0), 0x9D: ('stelem.i2', 0),
    0x9E: ('stelem.i4', 0), 0x9F: ('stelem.i8', 0), 0xA0: ('stelem.r4', 0),
    0xA1: ('stelem.r8', 0), 0xA2: ('stelem.ref', 0), 0xA3: ('ldelem', 4),
    0xA4: ('stelem', 4), 0xA5: ('unbox.any', 4),
    0xB3: ('conv.ovf.i1', 0), 0xB4: ('conv.ovf.u1', 0), 0xB5: ('conv.ovf.i2', 0),
    0xB6: ('conv.ovf.u2', 0), 0xB7: ('conv.ovf.i4', 0), 0xB8: ('conv.ovf.u4', 0),
    0xB9: ('conv.ovf.i8', 0), 0xBA: ('conv.ovf.u', 0),
    0xC2: ('refanyval', 4), 0xC3: ('ckfinite', 0), 0xC6: ('mkrefany', 4),
    0xD0: ('ldtoken', 4), 0xD1: ('conv.u2', 0), 0xD2: ('conv.u1', 0),
    0xD3: ('conv.i', 0), 0xD4: ('conv.ovf.i', 0), 0xD5: ('conv.ovf.u', 0),
    0xD6: ('add.ovf', 0), 0xD7: ('add.ovf.un', 0), 0xD8: ('mul.ovf', 0),
    0xD9: ('mul.ovf.un', 0), 0xDA: ('sub.ovf', 0), 0xDB: ('sub.ovf.un', 0),
    0xDC: ('endfinally', 0), 0xDD: ('leave', 4), 0xDE: ('leave.s', 1),
    0xDF: ('stind.i', 0), 0xE0: ('conv.u', 0),
}
FE_OPCODES = {
    0x00: ('arglist', 0), 0x01: ('ceq', 0), 0x02: ('cgt', 0),
    0x03: ('cgt.un', 0), 0x04: ('clt', 0), 0x05: ('clt.un', 0),
    0x06: ('ldftn', 4), 0x07: ('ldvirtftn', 4), 0x09: ('ldarg', 2),
    0x0A: ('ldarga', 2), 0x0B: ('starg', 2), 0x0C: ('ldloc', 2),
    0x0D: ('ldloca', 2), 0x0E: ('stloc', 2), 0x0F: ('localloc', 0),
    0x11: ('endfilter', 0), 0x12: ('unaligned', 1), 0x13: ('volatile', 0),
    0x14: ('tail', 0), 0x15: ('initobj', 4), 0x16: ('constrained', 4),
    0x17: ('cpblk', 0), 0x18: ('initblk', 0), 0x1A: ('rethrow', 0),
    0x1C: ('sizeof', 4), 0x1D: ('refanytype', 0), 0x1E: ('readonly', 0),
}
# Row sizes with 2-byte heap indices (heapsizes == 0). Only the tables
# on the path to MethodDef are needed.
ROW_SIZES = {0x00: 10, 0x01: 6, 0x02: 14, 0x04: 6, 0x06: 14,
             0x08: 6, 0x09: 4, 0x0A: 6, 0x0B: 6, 0x0C: 6, 0x0D: 4,
             0x0E: 6, 0x0F: 6, 0x10: 4, 0x11: 2, 0x12: 4, 0x14: 6,
             0x15: 4, 0x17: 6, 0x18: 6, 0x19: 6, 0x1A: 2, 0x1B: 2,
             0x1C: 8, 0x1D: 6, 0x20: 22, 0x23: 20, 0x26: 6, 0x27: 14,
             0x28: 10, 0x29: 4, 0x2A: 6, 0x2B: 4, 0x2C: 4}


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def rva_to_off(sections, rva):
    for vaddr, vsize, raw_ptr, raw_size in sections:
        if vaddr <= rva < vaddr + max(vsize, raw_size):
            return raw_ptr + (rva - vaddr)
    return None


def decode_il(code):
    """Return (Counter of mnemonics, unknown-opcode stops)."""
    hist, stops, i = Counter(), 0, 0
    while i < len(code):
        b = code[i]
        i += 1
        if b == 0xFE:
            if i >= len(code):
                stops += 1
                break
            b2 = code[i]
            i += 1
            entry = FE_OPCODES.get(b2)
            if entry is None:
                stops += 1
                break
            name, size = entry
            hist[name] += 1
            i += size
            continue
        entry = OPCODES.get(b)
        if entry is None:
            stops += 1
            break
        name, size = entry
        hist[name] += 1
        if size is None:  # switch: 4-byte count + n * 4-byte targets
            if i + 4 > len(code):
                stops += 1
                break
            n = struct.unpack_from('<I', code, i)[0]
            i += 4 + n * 4
        else:
            i += size
    return hist, stops


def main():
    p = argparse.ArgumentParser(description='.NET CIL opcode inventory for an assembly.')
    p.add_argument('assembly', help='path to the .dll/.exe assembly')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.assembly):
        p.error(f'not a file: {args.assembly}')
    with open(args.assembly, 'rb') as f:
        data = f.read()
    if len(data) < 64 or data[:2] != b'MZ':
        p.error(f'not a PE file (no MZ header): {args.assembly}')
    e_lfanew = struct.unpack_from('<I', data, 0x3c)[0]
    if data[e_lfanew:e_lfanew + 4] != b'PE\x00\x00':
        p.error(f'not a PE file (no PE signature): {args.assembly}')
    coff = e_lfanew + 4
    _, n_sections, _, _, _, opt_size, _ = struct.unpack_from('<HHIIIHH', data, coff)
    opt = coff + 20
    is64 = struct.unpack_from('<H', data, opt)[0] == 0x20b
    dd = opt + (112 if is64 else 96) + 14 * 8
    cli_rva, _cli_size = struct.unpack_from('<II', data, dd)
    sections = []
    sec_table = opt + opt_size
    for i in range(n_sections):
        off = sec_table + i * 40
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from('<IIII', data, off + 8)
        sections.append((vaddr, vsize, raw_ptr, raw_size))
    if cli_rva == 0:
        p.error(f'no CLI header — not a .NET assembly: {args.assembly}')
    cli_off = rva_to_off(sections, cli_rva)
    meta_rva, meta_size = struct.unpack_from('<II', data, cli_off + 8)
    meta_off = rva_to_off(sections, meta_rva)
    meta = data[meta_off:meta_off + meta_size]
    if len(meta) < 16 or meta[:4] != b'BSJB':
        p.error('metadata root signature BSJB missing')
    ver_len = struct.unpack_from('<I', meta, 12)[0]
    s_off = 16 + ((ver_len + 3) // 4) * 4
    _, n_streams = struct.unpack_from('<HH', meta, s_off)
    s_off += 4
    streams = {}
    for _ in range(n_streams):
        s_rva, s_size = struct.unpack_from('<II', meta, s_off)
        s_off += 8
        end = meta.index(b'\x00', s_off)
        name = meta[s_off:end].decode('ascii', 'replace')
        s_off += ((end - s_off + 4) // 4) * 4
        streams[name] = (s_rva, s_size)
    if '#~' not in streams:
        p.error('no #~ tables stream — not a .NET metadata blob')
    s_rva, s_size = streams['#~']
    blob = meta[s_rva:s_rva + s_size]
    heapsizes = blob[6]
    if heapsizes & 0x07:
        p.error('large-heap assembly (4-byte string/guid/blob indices) — not supported yet')
    valid = struct.unpack_from('<Q', blob, 8)[0]
    present = [tid for tid in range(64) if valid & (1 << tid)]
    if any(tid not in ROW_SIZES for tid in present if tid < 0x06):
        p.error('a table on the path to MethodDef has no known row size — extend ROW_SIZES')
    if any(rows > 65535 for rows in
           [struct.unpack_from('<I', blob, 24 + 4 * present.index(t))[0] for t in present]):
        p.error('a table has over 65,535 rows (4-byte indices) — not supported yet')
    row_counts = {}
    for k, tid in enumerate(present):
        row_counts[tid] = struct.unpack_from('<I', blob, 24 + 4 * k)[0]
    # Tables data starts after the row-count array; walk in tid order.
    tables_off = 24 + 4 * len(present)
    method_rvas = []
    off = tables_off
    for tid in present:
        rows = row_counts[tid]
        if tid == 0x06:
            for r in range(rows):
                rva = struct.unpack_from('<I', blob, off + r * ROW_SIZES[tid])[0]
                method_rvas.append(rva)
        if tid not in ROW_SIZES:
            # A table after MethodDef with no known row size: methods
            # are already collected, so stop the walk, not the report.
            break
        off += rows * ROW_SIZES[tid]

    total_hist, total_il, decoded, stops_total, skipped = Counter(), 0, 0, 0, 0
    for rva in method_rvas:
        if rva == 0:
            skipped += 1
            continue
        m_off = rva_to_off(sections, rva)
        if m_off is None:
            skipped += 1
            continue
        b0 = data[m_off]
        if b0 & 0x3 == 0x2:  # tiny header
            code_size = b0 >> 2
            code = data[m_off + 1:m_off + 1 + code_size]
        elif b0 & 0x3 == 0x3:  # fat header
            header_size = (struct.unpack_from('<H', data, m_off)[0] & 0xFFF) * 4
            code_size = struct.unpack_from('<I', data, m_off + 4)[0]
            code = data[m_off + header_size:m_off + header_size + code_size]
        else:
            skipped += 1
            continue
        hist, stops = decode_il(code)
        total_hist.update(hist)
        total_il += len(code)
        decoded += 1
        stops_total += stops

    calls = total_hist.get('call', 0) + total_hist.get('callvirt', 0) + total_hist.get('newobj', 0)
    branches = sum(v for k, v in total_hist.items() if k.startswith(('br', 'beq', 'bge', 'bgt', 'ble', 'blt', 'bne')))

    L = [f'# CIL mine — {os.path.basename(args.assembly)}', '']
    L.append('> Behaviour research only. Opcode counts only — never full IL')
    L.append('> dumps. C# decompilation is a separate bring-your-own step.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Methods in table | {len(method_rvas)} |')
    L.append(f'| Methods decoded | {decoded} (skipped {skipped}: RVA 0, unmapped, or bad header) |')
    L.append(f'| IL bytes decoded | {total_il:,} |')
    L.append(f'| IL instructions | {sum(total_hist.values()):,} |')
    L.append(f'| Distinct opcodes | {len(total_hist)} |')
    L.append(f'| Calls (call/callvirt/newobj) | {calls:,} |')
    L.append(f'| Branches | {branches:,} |')
    L.append(f'| Returns | {total_hist.get("ret", 0):,} |')
    L.append(f'| Unknown-opcode stops | {stops_total} |')
    L.append(f'| Size | {os.path.getsize(args.assembly):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.assembly)}` |')
    L.append('')
    if total_hist:
        L.append('## Top opcodes')
        L.append('')
        L.append('| Opcode | Count |')
        L.append('|---|---|')
        for name, n in total_hist.most_common(15):
            L.append(f'| {name} | {n:,} |')
        L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({decoded} methods, {sum(total_hist.values())} instructions)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
