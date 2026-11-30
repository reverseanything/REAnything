#!/usr/bin/env python3
"""wxapkg-mine — WeChat mini-program package (.wxapkg) inventory.

Reads a plaintext .wxapkg container and inventories its member table
(names, absolute offsets, sizes, counts) and coverage of the file.
Encrypted PC-client packages are reported as encrypted; no decryption
is attempted.

Behaviour research only. Inventory of a package you own or are
authorized to examine. Counts and member paths only; member bytes are
not returned.

Format (REA docs/wxapkg.md, REA src/domain/wxapkgFormat.ts and
src/artifacts/WxapkgStructures.ts) — all integers big-endian:
  header, 18 bytes: byte 0 = 0xBE, u32 info @1 (producers leave zero),
    u32 index length @5, u32 data length @9, byte 13 = 0xED,
    u32 member count @14.
  Two producer conventions for the index length: it counts only the
    name/offset/size rows, or those rows plus the four-byte member
    count. Both are admitted; the layout whose rows parse exactly and
    whose member extents fit the declared data region wins.
  member table at offset 18, one row per member: u32 name length,
    name bytes (UTF-8), u32 absolute file offset, u32 size. Member
    bytes are stored verbatim at absolute file offsets.
  Encrypted PC-client packages start with the ASCII magic "V1MMWX"
    instead of the plain header; their directory is encrypted and
    member identities remain unknown.
  Coverage is complete only when header, rows and members account for
    every file byte; unused index bytes, gaps between members and bytes
    after the last member are reported as uncovered.

Verified targets: hand-built fixtures /tmp/wxapkg-fixture-a.wxapkg
(index length counts rows only) and /tmp/wxapkg-fixture-b.wxapkg
(index length includes the 4 count bytes), each with 3 members
("/app.js" root-prefixed, "pages/index.wxml", "empty.txt" size 0) —
see /tmp/build_wxapkg_fixtures.py. Also verified against a hand-built
V1MMWX encrypted fixture /tmp/wxapkg-fixture-enc.wxapkg.

Usage:
    python3 scripts/wxapkg-mine.py app.wxapkg
    python3 scripts/wxapkg-mine.py app.wxapkg --out sheet.md

Prerequisites: Python 3.8+. Exit 0 = sheet written.
"""
import argparse
import hashlib
import os
import struct
import sys

FIRST_MARK = 0xBE
LAST_MARK = 0xED
HEADER_BYTES = 18
ENCRYPTED_MAGIC = b'V1MMWX'
MAX_MEMBER_NAME_BYTES = 64 * 1024


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


class WxapkgError(Exception):
    pass


def _parse_rows(table, count):
    """Parse `count` name/offset/size rows from a table buffer.

    Returns (members, consumed_bytes). Raises WxapkgError on truncation,
    oversize names, or invalid UTF-8.
    """
    members = []
    cursor = 0
    for _ in range(count):
        if cursor + 4 > len(table):
            raise WxapkgError('member table is truncated (row name length)')
        name_len = struct.unpack_from('>I', table, cursor)[0]
        cursor += 4
        if name_len == 0 or name_len > MAX_MEMBER_NAME_BYTES:
            raise WxapkgError('member row exceeds the table (name length)')
        if cursor + name_len + 8 > len(table):
            raise WxapkgError('member table is truncated (row body)')
        try:
            declared = table[cursor:cursor + name_len].decode('utf-8')
        except UnicodeDecodeError:
            raise WxapkgError('member path is not valid UTF-8')
        cursor += name_len
        offset, size = struct.unpack_from('>II', table, cursor)
        cursor += 8
        path = declared[1:] if declared.startswith('/') else declared
        if not path:
            raise WxapkgError('member name has no package-relative path')
        members.append({'path': path, 'declared_path': declared,
                        'offset': offset, 'size': size})
    return members, cursor


def parse_wxapkg(data):
    """Parse a .wxapkg container. Returns the inventory dict."""
    if data[:6] == ENCRYPTED_MAGIC:
        return {'encrypted': True, 'info': 0, 'index_length': 0,
                'data_length': 0, 'file_count': 0, 'members': [],
                'layout': None, 'coverage': 'unknown'}
    if len(data) < HEADER_BYTES or data[0] != FIRST_MARK or data[13] != LAST_MARK:
        raise WxapkgError('not a wxapkg container (0xBE / 0xED marks absent)')
    info, index_len, data_len = struct.unpack_from('>III', data, 1)
    count = struct.unpack_from('>I', data, 14)[0]  # after the 0xED mark @13
    if count == 0 or index_len < count * 12:
        raise WxapkgError('wxapkg header is malformed (count / index length)')
    # Both index-length conventions; keep every layout that fits the file.
    layouts = []
    for included in (4, 0):
        table_bytes = index_len - included
        if table_bytes < count * 12:
            continue
        data_start = HEADER_BYTES + table_bytes
        data_end = data_start + data_len
        if data_start > len(data) or data_end > len(data):
            continue
        layouts.append({'included_count_bytes': included,
                        'table_bytes': table_bytes,
                        'data_start': data_start, 'data_end': data_end})
    if not layouts:
        raise WxapkgError('declared member table or data region exceeds the file')
    table_start = HEADER_BYTES
    table = data[table_start:table_start + max(l['table_bytes'] for l in layouts)]
    chosen = None
    last_error = None
    for layout in layouts:
        try:
            members, consumed = _parse_rows(
                table[:layout['table_bytes']], count)
        except WxapkgError as e:
            last_error = e
            continue
        if consumed > layout['table_bytes']:
            last_error = WxapkgError('member table is truncated')
            continue
        outside = [m for m in members
                   if m['offset'] < layout['data_start']
                   or m['offset'] + m['size'] > layout['data_end']
                   or m['offset'] + m['size'] < m['offset']]
        if outside:
            last_error = WxapkgError(
                f"member exceeds the data region: {outside[0]['path']}")
            continue
        chosen = (layout, members, consumed)
        break
    if chosen is None:
        raise WxapkgError(str(last_error or 'no index-length convention fits'))
    layout, members, consumed = chosen
    # Coverage: header + rows + member union vs file bytes.
    covered_ranges = [(0, HEADER_BYTES), (table_start, table_start + consumed)]
    for m in members:
        if m['size']:
            covered_ranges.append((m['offset'], m['offset'] + m['size']))
    covered_ranges.sort()
    merged = []
    for start, end in covered_ranges:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    covered_bytes = sum(e - s for s, e in merged)
    uncovered = []
    prev = 0
    for start, end in merged:
        if start > prev:
            uncovered.append((prev, start))
        prev = max(prev, end)
    if prev < len(data):
        uncovered.append((prev, len(data)))
    return {
        'encrypted': False, 'info': info, 'index_length': index_len,
        'data_length': data_len, 'file_count': count, 'members': members,
        'layout': layout, 'rows_consumed': consumed,
        'unused_index_bytes': layout['table_bytes'] - consumed,
        'covered_bytes': covered_bytes,
        'uncovered_ranges': uncovered,
        'coverage': 'complete' if not uncovered else 'unknown',
    }


def main():
    p = argparse.ArgumentParser(description='WeChat mini-program .wxapkg container inventory (counts, not member bytes).')
    p.add_argument('wxapkg', help='path to the .wxapkg file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.wxapkg):
        p.error(f'not a file: {args.wxapkg}')
    with open(args.wxapkg, 'rb') as f:
        data = f.read()
    try:
        r = parse_wxapkg(data)
    except WxapkgError as e:
        p.error(str(e))

    L = [f'# wxapkg mine — {os.path.basename(args.wxapkg)}', '']
    L.append('> Behaviour research only. Inventory of a package you own')
    L.append('> or are authorized to examine. Member bytes are not returned.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f"| Encrypted (V1MMWX) | {'yes' if r['encrypted'] else 'no'} |")
    if not r['encrypted']:
        L.append(f"| Info field | {r['info']} |")
        L.append(f"| Index length | {r['index_length']} |")
        L.append(f"| Data length | {r['data_length']} |")
        L.append(f"| Member count | {r['file_count']} |")
        L.append(f"| Index convention | {'includes 4-byte count' if r['layout']['included_count_bytes'] else 'rows only'} |")
        L.append(f"| Data region | {r['layout']['data_start']}–{r['layout']['data_end']} |")
        L.append(f"| Unused index bytes | {r['unused_index_bytes']} |")
        L.append(f"| Covered bytes | {r['covered_bytes']} of {len(data)} |")
        L.append(f"| Coverage | {r['coverage']} |")
    L.append(f"| Members | {len(r['members'])} |")
    L.append(f"| Size | {len(data):,} bytes |")
    L.append(f"| SHA-256 | `{sha256(args.wxapkg)}` |")
    L.append('')
    if r['encrypted']:
        L.append('Encrypted PC-client package: member identities and bytes')
        L.append('remain unknown; no decryption is attempted.')
        L.append('')
    else:
        L.append('## Members ([ASSET])')
        L.append('')
        L.append('| # | Path | Offset | Size |')
        L.append('|---|---|---|---|')
        for i, m in enumerate(r['members']):
            L.append(f"| {i} | `{m['path']}` | {m['offset']} | {m['size']} |")
        L.append('')
        if r['uncovered_ranges']:
            L.append('## Uncovered ranges')
            L.append('')
            for start, end in r['uncovered_ranges']:
                L.append(f'- bytes {start}–{end} ({end - start} bytes) belong to no entry')
            L.append('')
    L.append('## Limitations')
    L.append('')
    L.append('- Plaintext containers only; V1MMWX packages report the')
    L.append('  encrypted directory state and refuse member reads.')
    L.append('- Member extents must fit the declared data region; a member')
    L.append('  outside it is a malformed-input error, not a guess.')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(r["members"])} members)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
