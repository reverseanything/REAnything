#!/usr/bin/env python3
"""dotnet-mine — static evidence sheet for a .NET assembly.

Parses the PE + CLI header and the metadata root with the standard
library only: metadata streams (#~, #Strings, #US, #GUID, #Blob) with
sizes, and the #~ tables present with their row counts. This is the
inventory REA gives as "metadata + CIL only" — the tables tell you what
the assembly contains (types, methods, fields, references) without
decompiling a single method body. C# decompilation itself stays a
bring-your-own step (ILSpy / dnSpy) — see docs/rea-gaps.md.

Behaviour research only. Static analysis of a file you own or are
authorized to examine.

Usage:
    python3 scripts/dotnet-mine.py library.dll

Prerequisites: Python 3.8+. Exit 0 = sheet written.
"""
import argparse
import hashlib
import os
import struct
import sys

# ECMA-335 table ids in order (only the names we report).
TABLES = {
    0x00: 'Module', 0x01: 'TypeRef', 0x02: 'TypeDef', 0x04: 'Field',
    0x06: 'MethodDef', 0x08: 'Param', 0x09: 'InterfaceImpl',
    0x0a: 'MemberRef', 0x0b: 'Constant', 0x0c: 'CustomAttribute',
    0x0d: 'FieldMarshal', 0x0e: 'DeclSecurity', 0x0f: 'ClassLayout',
    0x10: 'FieldLayout', 0x11: 'StandAloneSig', 0x12: 'EventMap',
    0x14: 'Event', 0x15: 'PropertyMap', 0x17: 'Property',
    0x18: 'MethodSemantics', 0x19: 'MethodImpl', 0x1a: 'ModuleRef',
    0x1b: 'TypeSpec', 0x1c: 'ImplMap', 0x1d: 'FieldRVA',
    0x20: 'Assembly', 0x23: 'AssemblyRef', 0x26: 'File',
    0x27: 'ExportedType', 0x28: 'ManifestResource', 0x29: 'NestedClass',
    0x2a: 'GenericParam', 0x2b: 'MethodSpec', 0x2c: 'GenericParamConstraint',
}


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


def main():
    p = argparse.ArgumentParser(description='Static evidence sheet for a .NET assembly.')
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
    # CLI data directory is #14. Directories start at offset 96 in PE32
    # but 112 in PE32+ (no BaseOfData, 8-byte ImageBase, 8-byte stack/heap).
    dd = opt + (112 if is64 else 96) + 14 * 8
    cli_rva, cli_size = struct.unpack_from('<II', data, dd)
    sections = []
    sec_table = opt + opt_size
    for i in range(n_sections):
        off = sec_table + i * 40
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from('<IIII', data, off + 8)
        sections.append((vaddr, vsize, raw_ptr, raw_size))
    if cli_rva == 0:
        print(f'{os.path.basename(args.assembly)}: PE file, but no CLI header — not a .NET assembly.')
        print(f'Size: {os.path.getsize(args.assembly):,} bytes; SHA-256: {sha256(args.assembly)}')
        return 0
    cli_off = rva_to_off(sections, cli_rva)
    if cli_off is None:
        p.error('CLI header RVA does not map to any section')
    meta_rva, meta_size = struct.unpack_from('<II', data, cli_off + 8)
    meta_off = rva_to_off(sections, meta_rva)
    if meta_off is None:
        p.error('metadata RVA does not map to any section')
    meta = data[meta_off:meta_off + meta_size]
    if len(meta) < 16 or meta[:4] != b'BSJB':
        p.error('metadata root signature BSJB missing — not a .NET metadata blob')
    ver_len = struct.unpack_from('<I', meta, 12)[0]
    ver_str = meta[16:16 + ver_len].rstrip(b'\x00').decode('utf-8', 'replace')
    s_off = 16 + ((ver_len + 3) // 4) * 4
    _, n_streams = struct.unpack_from('<HH', meta, s_off)
    s_off += 4
    streams = []
    for _ in range(n_streams):
        s_rva, s_size = struct.unpack_from('<II', meta, s_off)
        s_off += 8
        end = meta.index(b'\x00', s_off)
        name = meta[s_off:end].decode('ascii', 'replace')
        s_off += ((end - s_off + 4) // 4) * 4
        streams.append((name, s_rva, s_size))
    tables = []
    for name, s_rva, s_size in streams:
        if name == '#~':
            blob = meta[s_rva:s_rva + s_size]
            valid = struct.unpack_from('<Q', blob, 8)[0]
            o = 24
            for tid in range(64):
                if valid & (1 << tid):
                    rows = struct.unpack_from('<I', blob, o)[0]
                    o += 4
                    tables.append((TABLES.get(tid, f'Table0x{tid:02x}'), rows))

    L = [f'# .NET mine — {os.path.basename(args.assembly)}', '']
    L.append('> Behaviour research only. Metadata inventory — tables and row')
    L.append('> counts, never method bodies. C# decompilation is a separate')
    L.append('> bring-your-own step (ILSpy / dnSpy).')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| PE format | {"PE32+ (64-bit)" if is64 else "PE32 (32-bit)"} |')
    L.append(f'| Metadata version | {ver_str} |')
    L.append(f'| Streams | {", ".join(f"{n} ({s:,} B)" for n, _, s in streams)} |')
    L.append(f'| Tables present | {len(tables)} |')
    L.append(f'| Size | {os.path.getsize(args.assembly):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.assembly)}` |')
    L.append('')
    if tables:
        L.append('## Metadata tables (rows)')
        L.append('')
        L.append('| Table | Rows |')
        L.append('|---|---|')
        for name, rows in tables:
            L.append(f'| {name} | {rows:,} |')
        L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(tables)} tables)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
