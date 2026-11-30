#!/usr/bin/env python3
"""beam-mine.py — Erlang BEAM file evidence sheet.

Parses a compiled Erlang ``.beam`` file (FOR1 container) and
reports the chunk inventory, the atom table, the exports and
imports, and the string/literal table sizes. It never executes
the bytecode and never decompiles it: atoms, exports, and
imports are identifiers — the same evidence native-mine reports
for ELF symbols.

Chunk layout (big-endian):
  FOR1 + u32 size + "BEAM" + chunks
  chunk: 4-byte tag + u32 size + data (padded to 4 bytes)
  Atom: u32 count + per atom: u8 length + bytes
  ExpT: u32 count + per export: u32 atom index (1-based),
        u32 arity, u32 label
  ImpT: u32 count + per import: u32 module index, u32 function
        index, u32 arity
  StrT: u32 size + bytes
  LitT: u32 uncompressed size + zlib-compressed table
        (the table itself starts with a u32 literal count)
  Code: u32 info size + u32 opcode max + u32 label count +
        u32 function count + code bytes

Behaviour research only. Atoms, exports, and imports only —
never bytecode contents, never credentials.
"""
import argparse
import hashlib
import os
import struct
import sys
import zlib


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def parse_chunks(data):
    """Return {tag: bytes} for a FOR1/BEAM file; raise ValueError."""
    if len(data) < 12 or data[:4] != b'FOR1' or data[8:12] != b'BEAM':
        raise ValueError('not a BEAM file (missing FOR1/BEAM magic)')
    total = struct.unpack_from('>I', data, 4)[0]
    if 8 + total > len(data):
        raise ValueError('FOR1 size exceeds file size')
    chunks = {}
    off = 12
    end = 8 + total
    while off + 8 <= end:
        tag = data[off:off + 4]
        size = struct.unpack_from('>I', data, off + 4)[0]
        body = data[off + 8:off + 8 + size]
        if len(body) < size:
            raise ValueError(f'chunk {tag!r} truncated')
        chunks[tag.decode('latin-1')] = body
        off += 8 + size + ((4 - size % 4) % 4)
    return chunks


def parse_atoms(body):
    if len(body) < 4:
        raise ValueError('Atom chunk too small')
    count = struct.unpack_from('>I', body, 0)[0]
    atoms = []
    off = 4
    for _ in range(count):
        if off >= len(body):
            raise ValueError('Atom chunk truncated')
        n = body[off]
        off += 1
        atoms.append(body[off:off + n].decode('utf-8', 'replace'))
        off += n
    return atoms


def parse_expt(body, atoms):
    if len(body) < 4:
        raise ValueError('ExpT chunk too small')
    count = struct.unpack_from('>I', body, 0)[0]
    out = []
    off = 4
    for _ in range(count):
        if off + 12 > len(body):
            raise ValueError('ExpT chunk truncated')
        idx, arity, label = struct.unpack_from('>III', body, off)
        off += 12
        name = atoms[idx - 1] if 1 <= idx <= len(atoms) else f'#{idx}'
        out.append((name, arity, label))
    return out


def parse_impt(body, atoms):
    if len(body) < 4:
        raise ValueError('ImpT chunk too small')
    count = struct.unpack_from('>I', body, 0)[0]
    out = []
    off = 4
    for _ in range(count):
        if off + 12 > len(body):
            raise ValueError('ImpT chunk truncated')
        midx, fidx, arity = struct.unpack_from('>III', body, off)
        off += 12
        mod = atoms[midx - 1] if 1 <= midx <= len(atoms) else f'#{midx}'
        fn = atoms[fidx - 1] if 1 <= fidx <= len(atoms) else f'#{fidx}'
        out.append((mod, fn, arity))
    return out


def main():
    p = argparse.ArgumentParser(
        description='Static evidence sheet for an Erlang .beam file.')
    p.add_argument('beam', help='path to the .beam file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.beam):
        p.error(f'not a file: {args.beam}')
    with open(args.beam, 'rb') as f:
        data = f.read()

    try:
        chunks = parse_chunks(data)
    except ValueError as e:
        p.error(f'{e}: {args.beam}')
    if 'Atom' not in chunks:
        p.error('no Atom chunk in BEAM file')

    try:
        atoms = parse_atoms(chunks['Atom'])
        exports = parse_expt(chunks['ExpT'], atoms) if 'ExpT' in chunks else []
        imports = parse_impt(chunks['ImpT'], atoms) if 'ImpT' in chunks else []
    except ValueError as e:
        p.error(str(e))

    code_info = None
    if 'Code' in chunks and len(chunks['Code']) >= 16:
        info_size, opcode_max, labels, funs = struct.unpack_from(
            '>IIII', chunks['Code'], 0)
        code_info = (info_size, opcode_max, labels, funs)

    lit_count = None
    if 'LitT' in chunks and len(chunks['LitT']) >= 4:
        try:
            raw = zlib.decompress(chunks['LitT'][4:])
            lit_count = struct.unpack_from('>I', raw, 0)[0] if len(raw) >= 4 else 0
        except zlib.error:
            lit_count = None

    str_size = None
    if 'StrT' in chunks and len(chunks['StrT']) >= 4:
        str_size = struct.unpack_from('>I', chunks['StrT'], 0)[0]

    L = []
    L.append(f'# BEAM mine — {os.path.basename(args.beam)}')
    L.append('')
    L.append('> Behaviour research only. Atoms, exports, and imports')
    L.append('> only — never bytecode contents, never credentials.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Size | {len(data):,} bytes |')
    L.append(f"| SHA-256 | `{sha256(args.beam)}` |")
    L.append(f'| Chunks | {len(chunks)} ({", ".join(sorted(chunks))}) |')
    L.append(f'| Atoms | {len(atoms)} |')
    L.append(f'| Module | `{atoms[0] if atoms else "(none)"}` |')
    L.append(f'| Exports | {len(exports)} |')
    L.append(f'| Imports | {len(imports)} |')
    if str_size is not None:
        L.append(f'| String table | {str_size} bytes |')
    if lit_count is not None:
        L.append(f'| Literals | {lit_count} |')
    if code_info:
        L.append(f'| Code: opcode max | {code_info[1]} |')
        L.append(f'| Code: labels | {code_info[2]} |')
        L.append(f'| Code: functions | {code_info[3]} |')
    L.append('')
    if exports:
        L.append('## Exports')
        L.append('')
        L.append('| Function | Arity | Label |')
        L.append('|---|---|---|')
        for name, arity, label in exports:
            L.append(f'| `{name}` | {arity} | {label} |')
        L.append('')
    if imports:
        L.append('## Imports')
        L.append('')
        L.append('| Module | Function | Arity |')
        L.append('|---|---|---|')
        for mod, fn, arity in imports:
            L.append(f'| `{mod}` | `{fn}` | {arity} |')
        L.append('')
    if atoms:
        L.append('## Atoms (top 30)')
        L.append('')
        for a in atoms[:30]:
            L.append(f'- `{a}`')
        L.append('')

    out = '\n'.join(L)
    if args.out:
        with open(args.out, 'w') as f:
            f.write(out)
        print(f'wrote {args.out}')
    else:
        print(out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
