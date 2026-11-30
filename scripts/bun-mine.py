#!/usr/bin/env python3
"""bun-mine — Bun standalone executable (`bun build --compile`) inventory.

Locates the `.bun` ELF section in a `bun build --compile` output
and inventories the serialized module graph: the entry-point file,
every embedded file record (virtual path, content size, encoding,
loader, module format, side), the optional records chained after
the module table (source hashes, builtin bytecode, startup module
count, ...), and the graph flags. Names, counts and sizes only —
never embedded source.

Container layout (Bun v1.4.5,
src/standalone_graph/StandaloneModuleGraph.rs; see also the
independent write-up "Taking Apart Bun Executables With unbuned"):
  ELF: the app lives in the `.bun` section:
    [u64 payload_len][payload bytes]   payload_len = section size - 8
  Payload:
    data                         byte_count bytes: module sources,
                                 names, then the module table and
                                 the flag-gated optional records
    Offsets (32 bytes, #[repr(C)]):
      u64 byte_count             length of data
      {u32 offset, u32 length}   modules_ptr (module table)
      u32 entry_point_id         index of the entry record
      {u32 offset, u32 length}   compile_exec_argv_ptr
      u32 flags                  bitflags: 1<<0 disable default env
        files, 1<<1 disable autoload bunfig, 1<<2 disable autoload
        tsconfig, 1<<3 disable autoload package.json,
        1<<4 source text contiguous, 1<<5 has source hashes,
        1<<6 has builtin bytecode, 1<<7 has bytecode string table,
        1<<8 has startup module count, 1<<9 has module-info string
        table, 1<<10 cross-compiled bytecode, 1<<11 has prelinked
        module graph, 1<<12 has runtime options,
        1<<13 has linked bytecode payload
    trailer                      b"\\n---- Bun! ----\\n" (16 bytes)
    byte_count + 48 == payload_len.
  One module record is 52 bytes (CompiledModuleGraphFile, #[repr(C)]):
    6 x {u32 offset, u32 length} name, contents, sourcemap,
      bytecode, module_info, bytecode_origin_path (offsets relative
      to the start of data); then u8 encoding (0 binary, 1 latin1,
      2 utf16), u8 loader (0 jsx, 1 js, 2 ts, 3 tsx, 4 css, 5 file,
      6 json, 7 toml, 8 wasm, 9 napi, 10 base64, 11 dataurl,
      12 text), u8 module format (0 none, 1 esm, 2 cjs),
      u8 side (0 server, 1 client).
  Optional records follow the module table in flag-bit order:
  source hashes (one u32 per record), builtin bytecode (u32 count,
  then u32 id + {u32 offset, u32 length} per entry), bytecode
  string table ({u32 offset, u32 length}), startup module count
  (u32), module-info string table ({u32 offset, u32 length}),
  prelinked module graph ({u32 offset, u32 length} + u32 count +
  count x u32 file index), runtime options (u32 flags + u32 value),
  linked bytecode payload ({u32 offset, u32 length} + region ends).

Behaviour research only. Inventory of a binary you own or are
authorized to examine.

Usage:
    python3 scripts/bun-mine.py hello-bun

Prerequisites: Python 3.8+. Exit 0 = sheet written.

Verified target: a real standalone built with the Bun v1.4.5
installed under ~/workspace/app-venture/tools/bun/
(`bun build --compile`), tools/re-method-fixtures/bun/hello-bun.
"""
import argparse
import hashlib
import os
import struct
import sys
from collections import Counter

TRAILER = b'\n---- Bun! ----\n'
RECORD_SIZE = 52

FLAG_NAMES = (
    (1 << 0, 'disable_default_env_files'),
    (1 << 1, 'disable_autoload_bunfig'),
    (1 << 2, 'disable_autoload_tsconfig'),
    (1 << 3, 'disable_autoload_package_json'),
    (1 << 4, 'source_text_contiguous'),
    (1 << 5, 'has_source_hashes'),
    (1 << 6, 'has_builtin_bytecode'),
    (1 << 7, 'has_bytecode_string_table'),
    (1 << 8, 'has_startup_module_count'),
    (1 << 9, 'has_module_info_string_table'),
    (1 << 10, 'cross_compiled_bytecode'),
    (1 << 11, 'has_prelinked_module_graph'),
    (1 << 12, 'has_runtime_options'),
    (1 << 13, 'has_linked_bytecode_payload'),
)

ENCODINGS = {0: 'binary', 1: 'latin1', 2: 'utf16'}
LOADERS = {
    0: 'jsx', 1: 'js', 2: 'ts', 3: 'tsx', 4: 'css', 5: 'file',
    6: 'json', 7: 'toml', 8: 'wasm', 9: 'napi', 10: 'base64',
    11: 'dataurl', 12: 'text',
}
FORMATS = {0: 'none', 1: 'esm', 2: 'cjs'}
SIDES = {0: 'server', 1: 'client'}


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def parse_elf_sections(data):
    """Return {name: (file_offset, size)} for ELF64 section headers."""
    if len(data) < 64 or data[:4] != b'\x7fELF' or data[4] != 2:
        return {}
    e_shoff, = struct.unpack_from('<Q', data, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', data, 0x3A)
    if e_shoff == 0 or e_shnum == 0 or e_shentsize < 64:
        return {}
    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if off + 64 > len(data):
            break
        name, _typ, _flags, _addr, offset, size = struct.unpack_from(
            '<IIQQQQ', data, off)
        sections.append((name, offset, size))
    if e_shstrndx >= len(sections):
        return {}
    strtab_off = sections[e_shstrndx][1]
    out = {}
    for name_off, offset, size in sections:
        end = data.index(b'\x00', strtab_off + name_off)
        out[data[strtab_off + name_off:end].decode('utf-8', 'replace')] = (
            offset, size)
    return out


def find_bun_section(data):
    """Return (section_off, section_size, how) for the .bun section."""
    sections = parse_elf_sections(data)
    if '.bun' in sections:
        off, size = sections['.bun']
        return off, size, 'ELF section .bun'
    # Fallback: work backward from the trailer (bare payload input).
    t = data.rfind(TRAILER)
    if t < 0:
        return None, None, None
    raw = data[t - 32:t]
    byte_count, = struct.unpack_from('<Q', raw, 0)
    payload_len = byte_count + 48
    sec_off = t - payload_len
    if sec_off < 8:
        return None, None, None
    return sec_off, payload_len + 8, 'trailer search (no section headers)'


def u32_at(buf, off, what):
    if off + 4 > len(buf):
        raise ValueError(f'{what} at {off} overruns the data buffer')
    v, = struct.unpack_from('<I', buf, off)
    return v


def parse_optional_records(data, at, count, flags, notes):
    """Parse the flag-gated records chained after the module table.

    Follows from_bytes() in StandaloneModuleGraph.rs, in flag-bit
    order. Only counts, offsets and lengths are recorded.
    """
    if flags & (1 << 5):
        n = count
        if at + 4 * n > len(data):
            raise ValueError('source hashes overrun the data buffer')
        notes.append(f'source hashes: {n} x u32')
        at += 4 * n
    if flags & (1 << 6):
        n = u32_at(data, at, 'builtin bytecode count')
        at += 4
        if at + 12 * n > len(data):
            raise ValueError('builtin bytecode table overruns the data buffer')
        total = 0
        for i in range(n):
            _bid, off, ln = struct.unpack_from('<III', data, at + 12 * i)
            total += ln
        notes.append(f'builtin bytecode entries: {n} ({total:,} bytes)')
        at += 12 * n
    if flags & (1 << 7):
        off, ln = struct.unpack_from('<II', data, at)
        notes.append(f'bytecode string table: offset {off:,}, {ln:,} bytes')
        at += 8
    if flags & (1 << 8):
        n = u32_at(data, at, 'startup module count')
        notes.append(f'startup module count: {n}')
        at += 4
    if flags & (1 << 9):
        off, ln = struct.unpack_from('<II', data, at)
        notes.append(f'module-info string table: offset {off:,}, {ln:,} bytes')
        at += 8
    if flags & (1 << 11):
        off, ln = struct.unpack_from('<II', data, at)
        n = u32_at(data, at + 8, 'prelinked module graph file count')
        notes.append(f'prelinked module graph: offset {off:,}, {ln:,} bytes, '
                     f'{n} file indices')
        at += 12 + 4 * n
    if flags & (1 << 12):
        fopt, vopt = struct.unpack_from('<II', data, at)
        notes.append(f'runtime options: flags 0x{fopt:x}, value 0x{vopt:08x}')
        at += 8
    if flags & (1 << 13):
        off, ln = struct.unpack_from('<II', data, at)
        notes.append(f'linked bytecode payload: offset {off:,}, {ln:,} bytes '
                     f'(region ends not decoded)')
        at += 8
    return at


def main():
    p = argparse.ArgumentParser(
        description='Bun standalone executable (`bun build --compile`) inventory.')
    p.add_argument('target', help='path to the bun --compile output binary')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.target):
        p.error(f'not a file: {args.target}')
    with open(args.target, 'rb') as f:
        data = f.read()

    sec_off, sec_size, how = find_bun_section(data)
    if sec_off is None:
        p.error(f'no .bun section or Bun trailer found in {args.target}')
    if sec_off + sec_size > len(data):
        p.error(f'.bun section at {sec_off} size {sec_size} overruns file')
    section = data[sec_off:sec_off + sec_size]
    if len(section) < 8 + 48:
        p.error(f'.bun section too small ({len(section)} bytes)')
    payload_len, = struct.unpack_from('<Q', section, 0)
    if payload_len != sec_size - 8:
        p.error(f'section size header {payload_len} != section size - 8 '
                f'({sec_size - 8})')
    payload = section[8:8 + payload_len]
    if payload[-len(TRAILER):] != TRAILER:
        p.error('Bun trailer not at the end of the payload')
    raw = payload[payload_len - 48:payload_len - 16]
    byte_count, = struct.unpack_from('<Q', raw, 0)
    mod_off, mod_len = struct.unpack_from('<II', raw, 8)
    entry_id, = struct.unpack_from('<I', raw, 16)
    argv_off, argv_len = struct.unpack_from('<II', raw, 20)
    flags, = struct.unpack_from('<I', raw, 28)
    if byte_count + 48 != payload_len:
        p.error(f'byte_count {byte_count} + 48 != payload_len {payload_len}')
    if mod_len % RECORD_SIZE:
        p.error(f'module table length {mod_len} is not a multiple of '
                f'{RECORD_SIZE}')
    n_records = mod_len // RECORD_SIZE
    if mod_off + mod_len > byte_count:
        p.error('module table overruns the data buffer')
    if entry_id >= n_records and n_records:
        p.error(f'entry point id {entry_id} out of range ({n_records} records)')

    records = []
    for i in range(n_records):
        rec = payload[mod_off + i * RECORD_SIZE:
                      mod_off + (i + 1) * RECORD_SIZE]
        ptrs = struct.unpack_from('<12I', rec, 0)
        encoding, loader, fmt, side = rec[48], rec[49], rec[50], rec[51]
        fields = {}
        for j, key in enumerate(('name', 'contents', 'sourcemap', 'bytecode',
                                 'module_info', 'bytecode_origin_path')):
            off, ln = ptrs[2 * j], ptrs[2 * j + 1]
            if off + ln > byte_count:
                p.error(f'record {i} {key} range [{off}, {off + ln}) '
                        f'overruns the data buffer ({byte_count} bytes)')
            fields[key] = (off, ln)
        name_off, name_len = fields['name']
        name = payload[name_off:name_off + name_len].decode('utf-8', 'replace')
        records.append({
            'name': name,
            'contents_len': fields['contents'][1],
            'sourcemap_len': fields['sourcemap'][1],
            'bytecode_len': fields['bytecode'][1],
            'module_info_len': fields['module_info'][1],
            'bc_origin_len': fields['bytecode_origin_path'][1],
            'encoding': encoding,
            'loader': loader,
            'format': fmt,
            'side': side,
        })

    notes = []
    try:
        end_at = parse_optional_records(
            payload, mod_off + mod_len, n_records, flags, notes)
    except (ValueError, struct.error) as e:
        p.error(str(e))
    trailing = byte_count - end_at

    flag_names = [n for bit, n in FLAG_NAMES if flags & bit]
    unknown_flags = flags & ~sum(bit for bit, _ in FLAG_NAMES)
    by_loader = Counter(
        LOADERS.get(r['loader'], f'unknown({r["loader"]})') for r in records)
    by_encoding = Counter(
        ENCODINGS.get(r['encoding'], f'unknown({r["encoding"]})')
        for r in records)

    L = [f'# Bun mine — {os.path.basename(args.target)}', '']
    L.append('> Behaviour research only. Inventory of a `bun build')
    L.append('> --compile` standalone binary you own or are authorized')
    L.append('> to examine. Names, counts and sizes only — never')
    L.append('> embedded source.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Graph source | {how} |')
    L.append(f'| Section file offset | {sec_off:,} |')
    L.append(f'| Section size | {sec_size:,} bytes |')
    L.append(f'| Payload length | {payload_len:,} bytes |')
    L.append(f'| Data (byte_count) | {byte_count:,} bytes |')
    L.append(f'| Module table | offset {mod_off:,}, {mod_len:,} bytes, {n_records} record(s) |')
    if records:
        L.append(f'| Entry point | record {entry_id}: `{records[entry_id]["name"]}` |')
    else:
        L.append(f'| Entry point id | {entry_id} (no records) |')
    L.append(f'| Compile exec argv | offset {argv_off:,}, {argv_len} bytes |')
    L.append(f'| Flags | 0x{flags:x} ({", ".join(flag_names) if flag_names else "none"}) |')
    if unknown_flags:
        L.append(f'| Unknown flag bits | 0x{unknown_flags:x} |')
    L.append(f'| Trailer offset in file | {sec_off + 8 + payload_len - len(TRAILER):,} |')
    L.append(f'| Unparsed trailing data bytes | {trailing} |')
    L.append(f'| Total contents size | {sum(r["contents_len"] for r in records):,} bytes |')
    L.append(f'| Records with bytecode | {sum(1 for r in records if r["bytecode_len"])} |')
    L.append(f'| Records with sourcemap | {sum(1 for r in records if r["sourcemap_len"])} |')
    L.append(f'| Records with module info | {sum(1 for r in records if r["module_info_len"])} |')
    L.append(f'| File size | {os.path.getsize(args.target):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.target)}` |')
    L.append('')
    if notes:
        L.append('## Optional records after the module table')
        L.append('')
        for n in notes:
            L.append(f'- {n}')
        L.append('')
    if records:
        L.append('## Embedded files (names and sizes only)')
        L.append('')
        L.append('| # | Path | Contents (bytes) | Sourcemap | Bytecode | Module info | Encoding | Loader | Format | Side |')
        L.append('|---|---|---|---|---|---|---|---|---|---|')
        for i, r in enumerate(records):
            L.append(
                f'| {i} | `{r["name"]}` | {r["contents_len"]:,} | '
                f'{r["sourcemap_len"]:,} | {r["bytecode_len"]:,} | '
                f'{r["module_info_len"]:,} | '
                f'{ENCODINGS.get(r["encoding"], f"unknown({r["encoding"]})")} | '
                f'{LOADERS.get(r["loader"], f"unknown({r["loader"]})")} | '
                f'{FORMATS.get(r["format"], f"unknown({r["format"]})")} | '
                f'{SIDES.get(r["side"], f"unknown({r["side"]})")} |')
        L.append('')
        L.append('## Records by loader / encoding')
        L.append('')
        for label, counter in (('Loader', by_loader), ('Encoding', by_encoding)):
            for key in sorted(counter):
                L.append(f'- {label} {key}: {counter[key]}')
        L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(records)} records)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
