#!/usr/bin/env python3
"""ntfs-mine — NTFS $MFT inventory from a volume image or a $MFT stream.

REA reads NTFS $MFT streams (docs/guides/native/ntfs-metadata.md):
pure parsing, no Windows needed, no volume mounted. This script does
the same in pure Python: it reads the boot sector of an NTFS volume
image, follows $MFT record 0's $DATA runs to the $MFT itself, then
walks the FILE records — record count, in-use flags, $FILE_NAME
names with parent references and sizes — and reports counts only.

It also accepts a raw acquired $MFT stream (``--mft-stream``), the
form REA's ``inspect-artifact`` reads: concatenated FILE records
with no boot sector. Record size then defaults to 1024 bytes
(``--record-size`` overrides it).

Behaviour research only. Inventory of a volume image or $MFT stream
you own or are authorized to examine. Counts and names only — never
file contents, keys, or tokens. Sector fixups are verified per
record and mismatches are counted, never silently repaired.

Usage:
    python3 scripts/ntfs-mine.py volume.img
    python3 scripts/ntfs-mine.py --mft-stream MFT [--record-size 1024]

Prerequisites: Python 3.8+. Exit 0 = sheet written.
"""
import argparse
import hashlib
import os
import struct
import sys

ATTR_END = 0xFFFFFFFF
ATTR_FILE_NAME = 0x30
ATTR_DATA = 0x80


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def parse_data_runs(buf):
    """Decode NTFS data runs into [(length_clusters, lcn), ...]."""
    runs, off, lcn = [], 0, 0
    while off < len(buf):
        hdr = buf[off]
        off += 1
        if hdr == 0:
            break
        len_size, off_size = hdr & 0x0F, hdr >> 4
        if len_size == 0 or off + len_size + off_size > len(buf):
            raise ValueError('malformed data run')
        length = int.from_bytes(buf[off:off + len_size], 'little')
        off += len_size
        delta = int.from_bytes(buf[off:off + off_size], 'little', signed=True)
        off += off_size
        lcn += delta
        runs.append((length, lcn))
    return runs


def apply_fixup(rec):
    """Apply the Update Sequence Array; return (fixed bytes, ok)."""
    if len(rec) < 8 or rec[:4] != b'FILE':
        return rec, False
    usa_off, usa_cnt = struct.unpack_from('<HH', rec, 4)
    if usa_off + 2 * usa_cnt > len(rec) or usa_cnt < 2:
        return rec, False
    usa = struct.unpack_from('<%dH' % usa_cnt, rec, usa_off)
    fixed = bytearray(rec)
    ok = True
    for i in range(1, usa_cnt):
        end = i * 512 - 2
        if end + 2 > len(rec):
            ok = False
            break
        if struct.unpack_from('<H', rec, end)[0] != usa[0]:
            ok = False
        struct.pack_into('<H', fixed, end, usa[i])
    return bytes(fixed), ok


def parse_attributes(rec):
    """Yield (type, nonresident, name, content_bytes_or_None, real_size)."""
    first = struct.unpack_from('<H', rec, 20)[0]
    off = first
    while off + 8 <= len(rec):
        atype, alen = struct.unpack_from('<II', rec, off)
        if atype == ATTR_END or alen < 8 or off + alen > len(rec):
            break
        nonres = rec[off + 8]
        nlen = rec[off + 9]
        name = rec[off + 10:off + 10 + nlen * 2].decode('utf-16-le', 'replace') \
            if nlen else ''
        if nonres:
            real_size = struct.unpack_from('<Q', rec, off + 48)[0]
            content = None
            runs = None
            run_off = struct.unpack_from('<H', rec, off + 32)[0]
            try:
                runs = parse_data_runs(rec[off + run_off:off + alen])
            except ValueError:
                runs = None
        else:
            clen = struct.unpack_from('<I', rec, off + 16)[0]
            coff = struct.unpack_from('<H', rec, off + 20)[0]
            real_size = clen
            content = rec[off + coff:off + coff + clen] \
                if coff + clen <= alen else b''
            runs = None
        yield atype, nonres, name, content, real_size, runs
        off += alen


def read_mft_from_image(data):
    """Return (mft_bytes, info dict) from a full NTFS volume image."""
    if len(data) < 512 or data[3:11] != b'NTFS    ':
        raise ValueError('not an NTFS volume image (bad OEM id)')
    bps = struct.unpack_from('<H', data, 11)[0]
    spc = data[13]
    if bps == 0 or spc == 0:
        raise ValueError('bad bytes/sector or sectors/cluster')
    cluster = bps * spc
    mft_lcn = struct.unpack_from('<Q', data, 48)[0]
    total_sectors = struct.unpack_from('<Q', data, 40)[0]
    size_byte = struct.unpack_from('<b', data, 64)[0]
    rec_size = (1 << -size_byte) if size_byte < 0 else size_byte * cluster
    rec0_off = mft_lcn * cluster
    rec0, ok = apply_fixup(data[rec0_off:rec0_off + rec_size])
    if not ok:
        raise ValueError('record 0 fixup mismatch')
    mft_bytes = b''
    for atype, nonres, name, content, real_size, runs in parse_attributes(rec0):
        if atype == ATTR_DATA and name == '' and nonres and runs:
            chunks = []
            for length, lcn in runs:
                start = lcn * cluster
                chunks.append(data[start:start + length * cluster])
            mft_bytes = b''.join(chunks)[:real_size]
            break
    if not mft_bytes:
        raise ValueError('record 0 has no nonresident unnamed $DATA run')
    info = {'bytes_per_sector': bps, 'sectors_per_cluster': spc,
            'cluster_size': cluster, 'mft_lcn': mft_lcn,
            'total_sectors': total_sectors, 'record_size': rec_size,
            'volume_bytes': len(data)}
    return mft_bytes, info


def walk_mft(mft, rec_size):
    """Walk FILE records; return (records, fixup_bad, names)."""
    records, fixup_bad, names = [], 0, []
    n = len(mft) // rec_size
    for i in range(n):
        raw = mft[i * rec_size:(i + 1) * rec_size]
        if raw[:4] != b'FILE':
            continue
        rec, ok = apply_fixup(raw)
        if not ok:
            fixup_bad += 1
        seq = struct.unpack_from('<H', rec, 16)[0]
        flags = struct.unpack_from('<H', rec, 22)[0]
        in_use, is_dir = bool(flags & 0x01), bool(flags & 0x02)
        fnames, data_size = [], None
        for atype, nonres, name, content, real_size, runs in parse_attributes(rec):
            if atype == ATTR_FILE_NAME and content and len(content) >= 66:
                parent = struct.unpack_from('<Q', content, 0)[0] & 0xFFFFFFFFFFFF
                # $FILE_NAME: allocated size at +40, real size at +48.
                fsize = struct.unpack_from('<Q', content, 48)[0]
                nlen = content[64]
                nspace = content[65]
                fname = content[66:66 + nlen * 2].decode('utf-16-le', 'replace')
                fnames.append({'name': fname, 'parent': parent,
                               'size': fsize, 'namespace': nspace})
            if atype == ATTR_DATA and name == '' and data_size is None:
                data_size = real_size
        # $FILE_NAME's size field is stale on volumes written by
        # ntfscp (it wrote 0 here); the unnamed $DATA attribute is
        # the authoritative size.
        if data_size is not None:
            for fn in fnames:
                fn['size'] = data_size
        records.append({'index': i, 'seq': seq, 'in_use': in_use,
                        'is_dir': is_dir, 'names': fnames,
                        'data_size': data_size})
        for fn in fnames:
            names.append((i, fn))
    return records, fixup_bad, names


def main():
    p = argparse.ArgumentParser(description='NTFS $MFT inventory from a volume image or a $MFT stream.')
    p.add_argument('image', nargs='?', help='path to an NTFS volume image')
    p.add_argument('--mft-stream', help='path to a raw acquired $MFT stream (no boot sector)')
    p.add_argument('--record-size', type=int, default=1024,
                   help='FILE record size for --mft-stream (default: 1024)')
    p.add_argument('--limit', type=int, default=50,
                   help='max in-use records listed in detail (default: 50)')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if bool(args.image) == bool(args.mft_stream):
        p.error('give exactly one of IMAGE or --mft-stream')

    if args.mft_stream:
        src = args.mft_stream
        if not os.path.isfile(src):
            p.error(f'not a file: {src}')
        with open(src, 'rb') as f:
            mft = f.read()
        info = {'record_size': args.record_size, 'stream_bytes': len(mft),
                'bytes_per_sector': None}
    else:
        src = args.image
        if not os.path.isfile(src):
            p.error(f'not a file: {src}')
        with open(src, 'rb') as f:
            data = f.read()
        try:
            mft, info = read_mft_from_image(data)
        except ValueError as e:
            p.error(str(e))

    rec_size = info['record_size']
    records, fixup_bad, names = walk_mft(mft, rec_size)
    in_use = [r for r in records if r['in_use']]
    dirs = [r for r in in_use if r['is_dir']]
    files = [r for r in in_use if not r['is_dir']]

    L = [f'# NTFS mine — {os.path.basename(src)}', '']
    L.append('> Behaviour research only. Inventory of an NTFS $MFT —')
    L.append('> record counts and file names only, never contents.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    if info.get('bytes_per_sector'):
        L.append(f'| Bytes/sector | {info["bytes_per_sector"]} |')
        L.append(f'| Sectors/cluster | {info["sectors_per_cluster"]} |')
        L.append(f'| Cluster size | {info["cluster_size"]:,} bytes |')
        L.append(f'| $MFT LCN | {info["mft_lcn"]} |')
        L.append(f'| Volume size | {info["volume_bytes"]:,} bytes |')
        L.append(f'| $MFT size | {len(mft):,} bytes |')
    else:
        L.append(f'| $MFT stream size | {info["stream_bytes"]:,} bytes |')
    L.append(f'| Record size | {rec_size:,} bytes |')
    L.append(f'| Records scanned | {len(mft) // rec_size:,} |')
    L.append(f'| FILE records | {len(records):,} |')
    L.append(f'| In use | {len(in_use):,} |')
    L.append(f'| Directories (in use) | {len(dirs):,} |')
    L.append(f'| Files (in use) | {len(files):,} |')
    L.append(f'| $FILE_NAME attributes | {len(names):,} |')
    L.append(f'| Fixup mismatches | {fixup_bad} |')
    L.append(f'| Size | {os.path.getsize(src):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(src)}` |')
    L.append('')

    shown = [r for r in in_use if r['names']][:args.limit]
    if shown:
        L.append(f'## In-use records with names (first {len(shown)}, [LAYOUT])')
        L.append('')
        L.append('| Record | Name | Parent | Size (bytes) | Type |')
        L.append('|---|---|---|---|---|')
        for r in shown:
            for fn in r['names']:
                L.append(f'| {r["index"]} | `{fn["name"]}` | {fn["parent"]} '
                         f'| {fn["size"]:,} | {"directory" if r["is_dir"] else "file"} |')
        L.append('')
        if len([r for r in in_use if r['names']]) > args.limit:
            L.append(f'({len([r for r in in_use if r["names"]]) - args.limit} more '
                     f'named records omitted — raise --limit to list them.)')
            L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(records)} FILE records, {len(names)} names)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
