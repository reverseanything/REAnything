#!/usr/bin/env python3
"""pe-overlay-mine.py — PE overlay evidence sheet.

A PE file's overlay is the bytes after the last section — data
the loader ignores but packers, installers, and signed
appendages use. This miner parses the COFF/PE headers in pure
Python, finds where the last section ends, and reports the
overlay size and its first 16 bytes as hex (enough to recognise
a signature or a nested archive, never contents).

Verified on a real PE (ffmpeg.exe): no overlay (sections end
exactly at the file end).

Behaviour research only. Sizes and a 16-byte fingerprint only —
never overlay contents, never credentials.
"""
import argparse
import hashlib
import os
import struct
import sys


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(
        description='Static evidence sheet for a PE overlay (bytes after the last section).')
    p.add_argument('pe', help='path to the .exe/.dll file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.pe):
        p.error(f'not a file: {args.pe}')
    with open(args.pe, 'rb') as f:
        data = f.read()
    if len(data) < 64 or data[:2] != b'MZ':
        p.error(f'not a PE file: {args.pe}')
    pe_off = struct.unpack_from('<I', data, 0x3c)[0]
    if data[pe_off:pe_off + 4] != b'PE\x00\x00':
        p.error(f'no PE signature at offset {pe_off}: {args.pe}')
    num_sections = struct.unpack_from('<H', data, pe_off + 6)[0]
    opt_size = struct.unpack_from('<H', data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_size

    last_end = 0
    names = []
    for i in range(num_sections):
        off = sec_off + i * 40
        if off + 40 > len(data):
            p.error('section table truncated')
        name = data[off:off + 8].split(b'\x00')[0].decode('utf-8', 'replace')
        raw_size, raw_ptr = struct.unpack_from('<II', data, off + 16)
        names.append(name)
        if raw_ptr + raw_size > last_end:
            last_end = raw_ptr + raw_size

    overlay_size = len(data) - last_end
    if overlay_size < 0:
        p.error('last section ends past the file end (corrupt PE)')
    overlay_head = data[last_end:last_end + 16].hex() if overlay_size else ''

    L = []
    L.append(f'# PE overlay mine — {os.path.basename(args.pe)}')
    L.append('')
    L.append('> Behaviour research only. Sizes and a 16-byte')
    L.append('> fingerprint only — never overlay contents.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Size | {len(data):,} bytes |')
    L.append(f"| SHA-256 | `{sha256(args.pe)}` |")
    L.append(f'| Sections | {num_sections} |')
    L.append(f'| Last section ends at | {last_end:,} bytes |')
    L.append(f'| Overlay size | {overlay_size:,} bytes |')
    if overlay_size:
        L.append(f'| Overlay first 16 bytes | `{overlay_head}` |')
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
