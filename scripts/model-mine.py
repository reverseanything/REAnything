#!/usr/bin/env python3
"""model-mine — AI model artifact inventory.

Reads a safetensors file (JSON header + tensors) or a GGUF file
(header + metadata + tensor table) and reports tensors, dtypes,
shapes and total parameter count. Pure Python, no framework needed.

Behaviour research only. Inventory of a model file you own or are
authorized to examine. Names and counts only — never weights.

Usage:
    python3 scripts/model-mine.py model.safetensors
    python3 scripts/model-mine.py model.gguf

Prerequisites: Python 3.8+. Exit 0 = sheet written.
"""
import argparse
import hashlib
import json
import os
import struct
import sys

GGUF_TYPES = {0: 'uint8', 1: 'int8', 2: 'uint16', 3: 'int16', 4: 'uint32',
              5: 'int32', 6: 'float32', 7: 'bool', 8: 'string', 9: 'array',
              10: 'uint64', 11: 'int64', 12: 'float64'}


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def read_safetensors(data):
    if len(data) < 8:
        raise ValueError('too small for safetensors')
    (hlen,) = struct.unpack('<Q', data[:8])
    header = json.loads(data[8:8 + hlen])
    tensors = {k: v for k, v in header.items() if k != '__metadata__'}
    params = 0
    for v in tensors.values():
        n = 1
        for d in v.get('shape', []):
            n *= d
        params += n
    return tensors, params, header.get('__metadata__', {})


def read_gguf(data):
    if data[:4] != b'GGUF':
        raise ValueError('not a GGUF file')
    version, tensor_count, kv_count = struct.unpack('<IQQ', data[4:24])
    off = 24  # magic(4) + version(4) + tensor_count(8) + kv_count(8)

    def read_string(d, o):
        (n,) = struct.unpack('<Q', d[o:o + 8])
        return d[o + 8:o + 8 + n].decode(errors='replace'), o + 8 + n

    def read_value(d, o, t):
        sizes = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}
        fmts = {0: 'B', 1: 'b', 2: 'H', 3: 'h', 4: 'I', 5: 'i', 6: 'f',
                7: '?', 10: 'Q', 11: 'q', 12: 'd'}
        if t == 8:
            return read_string(d, o)
        if t == 9:
            (et,) = struct.unpack('<I', d[o:o + 4])
            (n,) = struct.unpack('<Q', d[o + 4:o + 12])
            o += 12
            vals = []
            for _ in range(n):
                v, o = read_value(d, o, et)
                vals.append(v)
            return vals, o
        n = sizes[t]
        return struct.unpack('<' + fmts[t], d[o:o + n])[0], o + n

    meta = {}
    for _ in range(kv_count):
        key, off = read_string(data, off)
        (t,) = struct.unpack('<I', data[off:off + 4])
        off += 4
        val, off = read_value(data, off, t)
        meta[key] = val
    tensors = []
    for _ in range(tensor_count):
        name, off = read_string(data, off)
        (n_dims,) = struct.unpack('<I', data[off:off + 4])
        off += 4
        dims = struct.unpack('<' + 'Q' * n_dims, data[off:off + 8 * n_dims])
        off += 8 * n_dims
        (ttype,) = struct.unpack('<I', data[off:off + 4])
        off += 4
        (toffset,) = struct.unpack('<Q', data[off:off + 8])
        off += 8
        tensors.append((name, dims, ttype, toffset))
    return version, meta, tensors


def main():
    p = argparse.ArgumentParser(description='AI model artifact inventory.')
    p.add_argument('model', help='path to the .safetensors or .gguf file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.model):
        p.error(f'not a file: {args.model}')
    with open(args.model, 'rb') as f:
        data = f.read()

    L = [f'# Model mine — {os.path.basename(args.model)}', '']
    L.append('> Behaviour research only. Tensor names and counts from a')
    L.append('> model file you own — never weights.')
    L.append('')
    if data[:4] == b'GGUF':
        version, meta, tensors = read_gguf(data)
        params = 0
        for _name, dims, _t, _o in tensors:
            n = 1
            for d in dims:
                n *= d
            params += n
        L.append('| Field | Value |')
        L.append('|---|---|')
        L.append('| Format | GGUF |')
        L.append(f'| GGUF version | {version} |')
        L.append(f'| Tensors | {len(tensors):,} |')
        L.append(f'| Parameters | {params:,} |')
        if meta.get('general.name'):
            L.append(f"| Model name | {meta['general.name']} |")
        L.append(f'| Size | {os.path.getsize(args.model):,} bytes |')
        L.append(f'| SHA-256 | `{sha256(args.model)}` |')
        L.append('')
        if tensors:
            L.append('## Tensors (first 10) [DEC-TARGET]')
            L.append('')
            L.append('| Tensor | Shape |')
            L.append('|---|---|')
            for name, dims, _t, _o in tensors[:10]:
                L.append(f'| {name} | {dims} |')
            L.append('')
    else:
        tensors, params, meta = read_safetensors(data)
        L.append('| Field | Value |')
        L.append('|---|---|')
        L.append('| Format | safetensors |')
        L.append(f'| Tensors | {len(tensors):,} |')
        L.append(f'| Parameters | {params:,} |')
        if meta.get('format'):
            L.append(f"| Source format | {meta['format']} |")
        L.append(f'| Size | {os.path.getsize(args.model):,} bytes |')
        L.append(f'| SHA-256 | `{sha256(args.model)}` |')
        L.append('')
        if tensors:
            L.append('## Tensors [DEC-TARGET]')
            L.append('')
            L.append('| Tensor | Dtype | Shape |')
            L.append('|---|---|---|')
            for name, v in list(tensors.items())[:15]:
                L.append(f"| {name} | {v.get('dtype', '?')} | {v.get('shape', [])} |")
            L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out}')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
