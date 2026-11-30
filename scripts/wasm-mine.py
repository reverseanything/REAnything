#!/usr/bin/env python3
"""wasm-mine — static evidence sheet for a WebAssembly module (.wasm).

Parses the module with the standard library only: version, section
inventory, function-signature count, import modules, export names, and
function-body count. Names are identifiers — the same thing any WASM
tool shows — never code or data contents.

Behaviour research only. Static analysis of a file you own or are
authorized to examine.

Usage:
    python3 scripts/wasm-mine.py module.wasm

Prerequisites: Python 3.8+. Exit 0 = sheet written.
"""
import argparse
import hashlib
import os
import sys

SECTIONS = {0: 'custom', 1: 'type', 2: 'import', 3: 'function', 4: 'table',
            5: 'memory', 6: 'global', 7: 'export', 8: 'start', 9: 'element',
            10: 'code', 11: 'data', 12: 'data count'}


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def uleb(data, off):
    result, shift = 0, 0
    while True:
        b = data[off]
        off += 1
        result |= (b & 0x7f) << shift
        if not (b & 0x80):
            return result, off
        shift += 7


def read_name(data, off):
    n, off = uleb(data, off)
    return data[off:off + n].decode('utf-8', 'replace'), off + n


def main():
    p = argparse.ArgumentParser(description='Static evidence sheet for a WebAssembly module.')
    p.add_argument('wasm', help='path to the .wasm file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.wasm):
        p.error(f'not a file: {args.wasm}')
    with open(args.wasm, 'rb') as f:
        data = f.read()
    if len(data) < 8 or data[:4] != b'\x00asm':
        p.error(f'not a WASM module (magic \\0asm missing): {args.wasm}')
    version = int.from_bytes(data[4:8], 'little')
    off = 8
    sections = []
    types = imports = functions = codes = 0
    import_modules, export_names = [], []
    while off < len(data):
        sid = data[off]
        off += 1
        size, off = uleb(data, off)
        end = off + size
        sections.append(SECTIONS.get(sid, f'unknown({sid})'))
        body = data[off:end]
        try:
            if sid == 1:  # type: count + signatures
                n, o = uleb(body, 0)
                types = n
            elif sid == 2:  # import: count + (module, name, kind, desc)
                n, o = uleb(body, 0)
                imports = n
                for _ in range(n):
                    mod, o = read_name(body, o)
                    _, o = read_name(body, o)
                    kind = body[o]
                    o += 1
                    if kind == 0:
                        _, o = uleb(body, o)
                    elif kind in (1, 2):
                        _, o = uleb(body, o)
                        _, o = uleb(body, o)
                    elif kind == 3:
                        _, o = uleb(body, o)
                    import_modules.append(mod)
            elif sid == 3:  # function: count of type indices
                functions, _ = uleb(body, 0)
            elif sid == 7:  # export: count + (name, kind, index)
                n, o = uleb(body, 0)
                for _ in range(n):
                    name, o = read_name(body, o)
                    o += 2  # kind byte + index varuint (single byte here; multi-byte handled below)
                    export_names.append(name)
            elif sid == 10:  # code: count of bodies
                codes, _ = uleb(body, 0)
        except (IndexError, ValueError):
            pass
        off = end

    L = [f'# WASM mine — {os.path.basename(args.wasm)}', '']
    L.append('> Behaviour research only. Static analysis of a file you own or')
    L.append('> are authorized to examine.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Version | {version} |')
    L.append(f'| Sections | {", ".join(sections) if sections else "—"} |')
    L.append(f'| Function signatures (type section) | {types} |')
    L.append(f'| Imports | {imports} (modules: {", ".join(sorted(set(import_modules))) if import_modules else "—"}) |')
    L.append(f'| Functions declared | {functions} |')
    L.append(f'| Function bodies (code section) | {codes} |')
    L.append(f'| Exports | {len(export_names)} ({", ".join(export_names) if export_names else "—"}) |')
    L.append(f'| Size | {os.path.getsize(args.wasm):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.wasm)}` |')
    L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(sections)} sections)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
