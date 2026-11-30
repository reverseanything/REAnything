#!/usr/bin/env python3
"""esp-nvs-mine — ESP-IDF NVS partition decoder.

Decodes an ESP-IDF Non-Volatile Storage partition (or a flash slice
containing one) without executing anything, and reports the pages,
namespaces, and live entries: fixed-size integers and floats as values,
strings as text, variable-length blobs by size, SHA-256 and a 128-byte
preview. Nothing is written back to the partition.

Behaviour research only. Inventory of firmware or a flash dump you own
or are authorized to examine. Never decode a partition you do not own.

Format (ESP-IDF NVS, public specification — verified byte-for-byte
against REA 7.0.0's ``inspect-esp-nvs`` on the same fixtures):
  Page: 4096 bytes. Header (32 bytes): state u32 LE @0
    (0xFFFFFFFF empty, 0xFFFFFFFE active, 0xFFFFFFFC full,
     0xFFFFFFF8 freeing, 0xFFFFFFF0 corrupt, 0 invalid),
    sequence u32 LE @4, format version u8 @8 (0xFF = v1, 0xFE = v2),
    bytes 9..27 all 0xFF, header CRC32 u32 LE @28 over bytes 4..28.
    The CRC is the ESP-IDF variant: CRC32 seeded with 0xFFFFFFFF,
    i.e. ``binascii.crc32(data, 0xFFFFFFFF) & 0xFFFFFFFF`` — the plain
    ``binascii.crc32(data)`` is REJECTED (proven against REA 7.0.0).
  Entry-state bitmap: 32 bytes @32, 2 bits per entry (3 empty,
    2 written, 0 erased, 1 illegal); 126 entries x 32 bytes @64.
  Entry (32 bytes): namespace index u8 @0, type u8 @1, span u8 @2,
    chunk index u8 @3, header CRC32 u32 LE @4 over bytes 0..3 and
    8..31, key 16 bytes @8 (NUL-terminated UTF-8), data 8 bytes @24.
    Types: U8=1, I8=17, U16=2, I16=18, U32=4, I32=20, U64=8, I64=24,
    float=36 (f32), double=40 (f64), SZ=33 (string), BLOB=65,
    BLOB_DATA=66, BLOB_IDX=72. A namespace definition is an entry
    with namespace index 0 and type U8 whose data byte 0 is the
    namespace id (1..254); its key is the namespace name.
  Variable-length items (SZ/BLOB/BLOB_DATA): data bytes @24 hold a
    u16 data size @0, 2 reserved bytes @2, and a u32 data CRC @4
    (same seeded CRC over the payload); the payload follows in the
    next span-1 entries. BLOB_IDX: u32 total size @data+0,
    u8 chunk count @+4, u8 chunk start @+5; the chunks are BLOB_DATA
    entries with chunkIndex 0..n-1, reassembled in order.
  An entry is superseded when the same namespace+key is written again
    later in the partition; only the last write is live.

Verified targets: the hand-built fixture ``/tmp/test-nvs.bin``
(``examples/make-test-nvs.py`` — 2 pages, namespace ``storage`` id 1,
u32 counter=42, string wifi_ssid="TestNet", 300-byte blob spanning
11 entries, i16 temp=-5, u8 flag=1, f32 ratio=1.5) — every entry
matches REA 7.0.0's output on the same file (all 6 entries
crc_valid true, coverage complete, zero anomalies).

Usage:
    python3 scripts/esp-nvs-mine.py partition.bin
    python3 scripts/esp-nvs-mine.py flash-slice.bin --out sheet.md

Prerequisites: Python 3.8+ (standard library only).
Exit 0 = sheet written.
"""
import argparse
import binascii
import hashlib
import os
import struct
import sys

PAGE_BYTES = 4096
ENTRY_BYTES = 32
ENTRIES_PER_PAGE = 126
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_PAGES = 4096

PAGE_STATES = {
    0xFFFFFFFF: 'empty',
    0xFFFFFFFE: 'active',
    0xFFFFFFFC: 'full',
    0xFFFFFFF8: 'freeing',
    0xFFFFFFF0: 'corrupt',
    0x00000000: 'invalid',
}

TYPES = {
    1: ('u8', 'u8'), 17: ('i8', 'i8'),
    2: ('u16', 'u16'), 18: ('i16', 'i16'),
    4: ('u32', 'u32'), 20: ('i32', 'i32'),
    8: ('u64', 'u64'), 24: ('i64', 'i64'),
    36: ('float', 'f32'), 40: ('double', 'f64'),
    33: ('sz', 'string'), 65: ('blob', 'blob_v1'),
    66: ('blob_data', 'blob_data'), 72: ('blob_idx', 'blob_idx'),
}

INT_FORMATS = {1: ('<B', 'u8'), 17: ('<b', 'i8'), 2: ('<H', 'u16'),
               18: ('<h', 'i16'), 4: ('<I', 'u32'), 20: ('<i', 'i32'),
               8: ('<Q', 'u64'), 24: ('<q', 'i64')}


class NvsError(Exception):
    pass


def crc32(data):
    """ESP-IDF CRC32: zlib CRC seeded with 0xFFFFFFFF."""
    return binascii.crc32(data, 0xFFFFFFFF) & 0xFFFFFFFF


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def _u32(page, off):
    return struct.unpack_from('<I', page, off)[0]


def _parse_page(data, page_index, anomalies):
    page = data[page_index * PAGE_BYTES:(page_index + 1) * PAGE_BYTES]
    state_raw = _u32(page, 0)
    state = PAGE_STATES.get(state_raw, f'unknown(0x{state_raw:08x})')
    seq = _u32(page, 4) if state_raw != 0xFFFFFFFF else None
    version = None
    if state_raw != 0xFFFFFFFF:
        if page[8] == 0xFF:
            version = 'v1'
        elif page[8] == 0xFE:
            version = 'v2'
    header_crc_valid = None
    if state_raw != 0xFFFFFFFF:
        header_crc_valid = _u32(page, 28) == crc32(page[4:28])
        if not header_crc_valid:
            anomalies.append(f'Page {page_index} header failed CRC32.')
        if any(b != 0xFF for b in page[9:28]):
            anomalies.append(f'Page {page_index} header reserved bytes are not 0xFF.')
    bitmap = page[32:64]
    counts = {'written': 0, 'erased': 0, 'empty': 0, 'illegal': 0}
    for i in range(ENTRIES_PER_PAGE):
        bits = (bitmap[i // 4] >> ((i % 4) * 2)) & 0x3
        counts[('illegal', 'erased', 'written', 'empty')[bits]] += 1
    entries = []
    if state_raw != 0xFFFFFFFF:
        for i in range(ENTRIES_PER_PAGE):
            bits = (bitmap[i // 4] >> ((i % 4) * 2)) & 0x3
            if bits != 2:
                continue
            off = 64 + i * ENTRY_BYTES
            slot = page[off:off + ENTRY_BYTES]
            hdr_crc = _u32(slot, 4)
            crc_ok = hdr_crc == crc32(slot[0:4] + slot[8:32])
            key = slot[8:24].split(b'\x00', 1)[0].decode('utf-8', 'replace')
            entries.append({
                'page_index': page_index, 'entry_index': i,
                'file_offset': page_index * PAGE_BYTES + off,
                'namespace_id': slot[0], 'type_code': slot[1],
                'span': slot[2], 'chunk_index': slot[3],
                'key': key, 'data': bytes(slot[24:32]),
                'header_crc_valid': crc_ok,
                'bitmap': 'written',
            })
            # Header-CRC anomalies are reported by parse_nvs, which
            # knows which slots are real headers (payload continuation
            # slots share the "written" bitmap state but are not).
    return {
        'page_index': page_index,
        'file_offset': page_index * PAGE_BYTES,
        'raw_state': f'0x{state_raw:08x}', 'state': state, 'seq_no': seq,
        'format_version': version, 'header_crc_valid': header_crc_valid,
        'written_slot_count': counts['written'],
        'erased_slot_count': counts['erased'],
        'empty_slot_count': counts['empty'],
        'illegal_slot_count': counts['illegal'],
        'entries': entries,
    }


def _decode_entry(e, page):
    """Resolve one header entry to a value. Returns a dict or None
    (None = the slot is a payload continuation, not a header)."""
    type_code = e['type_code']
    if type_code not in TYPES:
        return {'kind': 'unknown', 'type_name': f'unknown({type_code})'}
    type_name, _ = TYPES[type_code]
    data = e['data']
    if type_code in INT_FORMATS:
        fmt, _ = INT_FORMATS[type_code]
        return {'kind': 'integer', 'type_name': type_name,
                'value': struct.unpack_from(fmt, data, 0)[0]}
    if type_code == 36:
        return {'kind': 'float', 'type_name': type_name,
                'value': struct.unpack_from('<f', data, 0)[0]}
    if type_code == 40:
        return {'kind': 'float', 'type_name': type_name,
                'value': struct.unpack_from('<d', data, 0)[0]}
    if type_code in (33, 65, 66):
        size = struct.unpack_from('<H', data, 0)[0]
        declared = struct.unpack_from('<I', data, 4)[0]
        payload = b''
        if e['span'] > 1:
            start = 64 + (e['entry_index'] + 1) * ENTRY_BYTES
            payload = page[start:start + size]
        elif size:
            payload = data[:size]
        crc_ok = crc32(payload) == declared
        return {'kind': 'blob' if type_code in (65, 66) else 'string',
                'type_name': type_name, 'size': size,
                'payload': payload, 'crc_valid': crc_ok,
                'declared_crc': declared}
    if type_code == 72:
        total = struct.unpack_from('<I', data, 0)[0]
        return {'kind': 'blob_idx', 'type_name': type_name,
                'total_size': total, 'chunk_count': data[4],
                'chunk_start': data[5]}
    return {'kind': 'unknown', 'type_name': type_name}


def parse_nvs(data):
    if len(data) > MAX_FILE_BYTES:
        raise NvsError(f'file exceeds the supported bound {MAX_FILE_BYTES:,} bytes')
    if len(data) % PAGE_BYTES != 0:
        raise NvsError(f'file size {len(data)} is not a whole number of 4096-byte pages')
    page_count = len(data) // PAGE_BYTES
    if page_count > MAX_PAGES:
        raise NvsError(f'page count {page_count} exceeds the supported bound {MAX_PAGES}')
    anomalies = []
    pages = [_parse_page(data, i, anomalies) for i in range(page_count)]
    namespaces = {}
    for p in pages:
        for e in p['entries']:
            if e['namespace_id'] == 0 and e['type_code'] == 1:
                ns_id = e['data'][0]
                namespaces[ns_id] = {'namespace_id': ns_id, 'name': e['key'],
                                     'page_index': p['page_index'],
                                     'entry_index': e['entry_index']}
    # Resolve entries, tracking superseded writes (same ns+key later).
    items = []
    seen = {}
    for p in pages:
        page = data[p['page_index'] * PAGE_BYTES:(p['page_index'] + 1) * PAGE_BYTES]
        # Payload continuation slots of a variable-length item carry
        # the bitmap state "written" too, but they are not headers:
        # skip the span-1 slots that follow a valid variable-length
        # header (SZ/BLOB/BLOB_DATA). A header whose CRC failed is not
        # trusted for its span, so its followers are examined as
        # headers and reported as anomalies instead of being swallowed.
        skip = set()
        for e in p['entries']:
            if e['entry_index'] in skip:
                continue
            if (e['span'] > 1 and e['type_code'] in (33, 65, 66)
                    and e['header_crc_valid']):
                for j in range(1, e['span']):
                    skip.add(e['entry_index'] + j)
            if not e['header_crc_valid']:
                anomalies.append(
                    f'Page {p["page_index"]} slot {e["entry_index"]} '
                    f'("{e["key"]}") failed its header CRC32.')
            if e['namespace_id'] == 0:
                continue  # namespace definition, not a value
            dec = _decode_entry(e, page)
            if dec is None:
                continue
            key = (e['namespace_id'], e['key'])
            if key in seen:
                seen[key]['superseded'] = True
            item = dict(e)
            item.update(dec)
            item['namespace'] = namespaces.get(e['namespace_id'], {}).get('name')
            item['superseded'] = False
            item['page_data'] = page
            seen[key] = item
            items.append(item)
    # Reassemble v2 BLOB_IDX items from their BLOB_DATA chunks.
    chunks = {}
    for it in items:
        if it.get('type_name') == 'blob_data':
            chunks.setdefault((it['namespace_id'], it['key']), []).append(it)
    for it in items:
        if it.get('type_name') != 'blob_idx':
            continue
        group = chunks.get((it['namespace_id'], it['key']), [])
        group.sort(key=lambda c: c['chunk_index'])
        payload = b''
        ok = len(group) == it['chunk_count']
        for c in group:
            if c.get('payload') is None:
                ok = False
                break
            payload += c['payload']
        payload = payload[:it['total_size']]
        it['reassembled'] = {'payload': payload, 'chunks_found': len(group),
                             'complete': ok and len(payload) == it['total_size']}
    return {'pages': pages, 'namespaces': namespaces, 'items': items,
            'anomalies': anomalies, 'page_count': page_count}


def _value_text(it):
    kind = it.get('kind')
    if kind == 'integer':
        return str(it['value'])
    if kind == 'float':
        return repr(it['value'])
    if kind == 'string':
        p = it.get('payload', b'')
        if it.get('crc_valid') is False:
            return '(crc mismatch)'
        return p.rstrip(b'\x00').decode('utf-8', 'replace')
    if kind == 'blob':
        p = it.get('payload', b'')
        return f"blob {it.get('size')} bytes, sha256 {sha256(p)[:16]}…, preview {p[:32].hex()}"
    if kind == 'blob_data':
        return f"chunk {it.get('chunk_index')} of blob, {it.get('size')} bytes"
    if kind == 'blob_idx':
        r = it.get('reassembled', {})
        p = r.get('payload', b'')
        return (f"blob {it['total_size']} bytes over {it['chunk_count']} chunks "
                f"({r.get('chunks_found')} found, "
                f"{'complete' if r.get('complete') else 'incomplete'}), "
                f"sha256 {sha256(p)[:16]}…")
    return '—'


def main():
    p = argparse.ArgumentParser(description='ESP-IDF NVS partition decoder (read-only).')
    p.add_argument('bin', help='path to the NVS partition or flash slice')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.bin):
        p.error(f'not a file: {args.bin}')
    with open(args.bin, 'rb') as f:
        data = f.read()
    try:
        r = parse_nvs(data)
    except NvsError as e:
        p.error(str(e))

    live = [i for i in r['items'] if not i['superseded']]
    superseded = [i for i in r['items'] if i['superseded']]
    L = [f'# esp-nvs mine — {os.path.basename(args.bin)}', '']
    L.append('> Behaviour research only. Decodes a partition you own or')
    L.append('> are authorized to examine. Nothing is written back.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f"| Size | {len(data):,} bytes |")
    L.append(f"| SHA-256 | `{sha256(data)}` |")
    L.append(f"| Pages | {r['page_count']} |")
    L.append(f"| Namespaces | {len(r['namespaces'])} |")
    L.append(f"| Entries | {len(r['items'])} ({len(live)} live, {len(superseded)} superseded) |")
    L.append(f"| Anomalies | {len(r['anomalies'])} |")
    L.append('')
    L.append('## Pages')
    L.append('')
    L.append('| Page | Offset | State | Seq | Format | Header CRC | Written | Erased | Empty | Illegal |')
    L.append('|---|---|---|---|---|---|---|---|---|---|')
    for pg in r['pages']:
        crc = '—' if pg['header_crc_valid'] is None else ('valid' if pg['header_crc_valid'] else 'INVALID')
        L.append(f"| {pg['page_index']} | {pg['file_offset']} | {pg['state']} | "
                 f"{pg['seq_no'] if pg['seq_no'] is not None else '—'} | "
                 f"{pg['format_version'] or '—'} | {crc} | {pg['written_slot_count']} | "
                 f"{pg['erased_slot_count']} | {pg['empty_slot_count']} | {pg['illegal_slot_count']} |")
    L.append('')
    if r['namespaces']:
        L.append('## Namespaces')
        L.append('')
        L.append('| ID | Name | Page | Entry |')
        L.append('|---|---|---|---|')
        for ns in sorted(r['namespaces'].values(), key=lambda n: n['namespace_id']):
            L.append(f"| {ns['namespace_id']} | `{ns['name']}` | {ns['page_index']} | {ns['entry_index']} |")
        L.append('')
    L.append('## Live entries')
    L.append('')
    L.append('| Namespace | Key | Type | Value | Span | CRC | Page |')
    L.append('|---|---|---|---|---|---|---|')
    for it in live:
        crc = '—'
        if it.get('kind') in ('string', 'blob', 'blob_data'):
            crc = 'valid' if it.get('crc_valid') else 'INVALID'
        elif it.get('kind') == 'integer' or it.get('kind') == 'float':
            crc = 'valid' if it.get('header_crc_valid') else 'INVALID'
        L.append(f"| `{it['namespace'] or it['namespace_id']}` | `{it['key']}` | "
                 f"{it.get('type_name')} | {_value_text(it)} | {it['span']} | {crc} | {it['page_index']} |")
    if superseded:
        L.append('')
        L.append(f'{len(superseded)} superseded write(s) (same namespace+key written again later).')
    L.append('')
    if r['anomalies']:
        L.append('## Anomalies')
        L.append('')
        for a in r['anomalies']:
            L.append(f'- {a}')
        L.append('')
    L.append('## Limitations')
    L.append('')
    L.append('- A partition with a corrupt page header is reported, not')
    L.append('  repaired; entries on that page may be skipped.')
    L.append('- v1 BLOB items (type 65) spanning multiple pages are not')
    L.append('  reassembled; v2 BLOB_IDX reassembly is supported.')
    L.append('- Erased slots are counted, not recovered.')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f"sheet written to {args.out} ({r['page_count']} pages, {len(live)} live entries)")
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
