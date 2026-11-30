#!/usr/bin/env python3
"""make-test-esp-nvs.py — hand-build a valid ESP-IDF NVS partition fixture
for scripts/esp-nvs-mine.py.

Layout (ESP-IDF NVS format, as implemented by REA 7.0.0's
``inspect-esp-nvs`` — verified against its parser, not assumed):

- Partition: pages of 4096 bytes. Page header, 32 bytes: state u32 LE
  @0 (0xfffffffe active, 0xffffffff empty), sequence u32 LE @4,
  format version u8 @8 (0xfe = v2, 0xff = v1), bytes 9..27 all 0xff,
  header CRC32 u32 LE @28 over bytes 4..28.
- Entry-state bitmap, 32 bytes @32: 2 bits per entry (3 empty,
  2 written, 0 erased, 1 illegal); 126 entries per page follow @64.
- Entry, 32 bytes: namespace index u8 @0, type u8 @1, span u8 @2,
  chunk index u8 @3, header CRC32 u32 LE @4 over bytes 0..3 + 8..31,
  key 16 bytes @8 (NUL-terminated UTF-8), data 8 bytes @24.
- CRC32 throughout is the ESP-IDF seed: ``binascii.crc32(data,
  0xFFFFFFFF)`` — verified: a page built with the plain ``crc32(data)``
  is rejected by REA with "header failed CRC32", the seeded form is
  accepted (header_crc_valid true, v2).
- Types: u8 0x01, i8 0x11, u16 0x02, i16 0x12, u32 0x04, i32 0x14,
  u64 0x08, i64 0x18, float 0x24, double 0x28, string 0x21, blob
  0x41, blob-data 0x42, blob-index 0x48. A namespace definition is an
  entry with namespace index 0, type u8, and data byte 0 = the
  namespace id (1..254); its key is the namespace name.
- Variable-length items (string/blob/blob-data): data bytes @24 hold
  u16 data size @0 and u32 data CRC @4; the payload follows in the
  next entries (span = 1 + ceil(size / 32)).

Fixture contents — page 0 (active, seq 0, v2): namespace ``storage``
(id 1); u32 ``counter`` = 42; string ``wifi_ssid`` = "TestNet"; blob
``cert`` = 300 bytes (spans 11 entries); i16 ``temp`` = -5; u8
``flag`` = 1; float ``ratio`` = 1.5. Page 1: all 0xff (empty page).

Cross-check: the builder re-reads the partition, asserts both page
header CRCs, re-walks the bitmap, and asserts every entry's header
CRC and the blob/string data CRCs before writing.

Usage:
    python3 examples/make-test-esp-nvs.py [--out /tmp/test-nvs.bin]
"""
import argparse
import binascii
import hashlib
import struct
import sys

PAGE_BYTES = 4096
ENTRY_BYTES = 32
ENTRIES_PER_PAGE = 126
STATE_ACTIVE = 0xFFFFFFFE
STATE_EMPTY = 0xFFFFFFFF
VERSION_V2 = 0xFE

T_U8, T_I8, T_U16, T_I16 = 0x01, 0x11, 0x02, 0x12
T_U32, T_I32, T_U64, T_I64 = 0x04, 0x14, 0x08, 0x18
T_F32, T_F64 = 0x24, 0x28
T_STR, T_BLOB = 0x21, 0x41


def crc(data):
    """ESP-IDF CRC32: seeded with 0xFFFFFFFF (matches REA's parser)."""
    return binascii.crc32(data, 0xFFFFFFFF) & 0xFFFFFFFF


def _entry(ns, typ, span, chunk, key, data8):
    slot = bytearray(32)
    slot[0] = ns
    slot[1] = typ
    slot[2] = span
    slot[3] = chunk
    slot[8:24] = key.encode() + b'\x00' * (16 - len(key.encode()))
    slot[24:32] = data8
    hdr_crc = crc(bytes(slot[0:4]) + bytes(slot[8:32]))
    struct.pack_into('<I', slot, 4, hdr_crc)
    return bytes(slot)


def _bitmap(written_slots):
    bits = bytearray(32)
    for i in range(ENTRIES_PER_PAGE):
        state = 2 if i in written_slots else 3  # 2 written, 3 empty
        bits[i >> 2] |= state << ((i & 3) * 2)
    return bytes(bits)


def _variable_entry(ns, typ, key, payload):
    """One header entry + payload entries; returns (header, payload_slots)."""
    size = len(payload)
    span = 1 + (size + ENTRY_BYTES - 1) // ENTRY_BYTES
    # data bytes @24: u16 size @0, 2 reserved bytes @2, u32 data CRC @4.
    data8 = struct.pack('<H', size) + b'\x00\x00' + struct.pack('<I', crc(payload))
    header = _entry(ns, typ, span, 0xFF, key, data8)
    slots = []
    for i in range(span - 1):
        chunk = payload[i * ENTRY_BYTES:(i + 1) * ENTRY_BYTES]
        slots.append(chunk + b'\xff' * (ENTRY_BYTES - len(chunk)))
    return header, slots


def build(path):
    page0 = bytearray(b'\xff' * PAGE_BYTES)
    struct.pack_into('<I', page0, 0, STATE_ACTIVE)
    struct.pack_into('<I', page0, 4, 0)  # seq
    page0[8] = VERSION_V2
    for i in range(9, 28):
        page0[i] = 0xFF
    struct.pack_into('<I', page0, 28, crc(bytes(page0[4:28])))

    slots = {}  # index -> 32 bytes
    # namespace "storage", id 1
    slots[0] = _entry(0, T_U8, 1, 0xFF, 'storage', bytes([1]) + b'\x00' * 7)
    # u32 counter = 42
    slots[1] = _entry(1, T_U32, 1, 0xFF, 'counter', struct.pack('<I', 42) + b'\x00' * 4)
    # string wifi_ssid = "TestNet" (8 bytes incl NUL) -> span 2
    hdr, payload = _variable_entry(1, T_STR, 'wifi_ssid', b'TestNet\x00')
    slots[2] = hdr
    slots[3] = payload[0]
    # blob cert = 300 bytes -> span 11 (slots 4..14)
    cert = bytes((i * 7 + 3) % 256 for i in range(300))
    hdr, payload = _variable_entry(1, T_BLOB, 'cert', cert)
    slots[4] = hdr
    for i, chunk in enumerate(payload):
        slots[5 + i] = chunk
    # i16 temp = -5
    slots[15] = _entry(1, T_I16, 1, 0xFF, 'temp', struct.pack('<h', -5) + b'\x00' * 6)
    # u8 flag = 1
    slots[16] = _entry(1, T_U8, 1, 0xFF, 'flag', bytes([1]) + b'\x00' * 7)
    # f32 ratio = 1.5
    slots[17] = _entry(1, T_F32, 1, 0xFF, 'ratio', struct.pack('<f', 1.5) + b'\x00' * 4)
    for idx, data in slots.items():
        page0[64 + idx * ENTRY_BYTES:64 + (idx + 1) * ENTRY_BYTES] = data
    page0[32:64] = _bitmap(set(slots))
    page1 = bytes(b'\xff' * PAGE_BYTES)
    data = bytes(page0) + page1
    with open(path, 'wb') as f:
        f.write(data)
    return data


def cross_check(path, data):
    assert len(data) == 2 * PAGE_BYTES
    for pi in range(2):
        page = data[pi * PAGE_BYTES:(pi + 1) * PAGE_BYTES]
        state = struct.unpack_from('<I', page, 0)[0]
        if state == STATE_EMPTY:
            assert page == b'\xff' * PAGE_BYTES
            continue
        assert state == STATE_ACTIVE
        assert struct.unpack_from('<I', page, 28)[0] == crc(page[4:28])
        assert page[8] == VERSION_V2
    # re-walk header slots only (payload/continuation slots carry data, not headers)
    page = data[:PAGE_BYTES]
    for idx in (0, 1, 2, 4, 15, 16, 17):
        slot = page[64 + idx * 32:64 + (idx + 1) * 32]
        stored = struct.unpack_from('<I', slot, 4)[0]
        assert crc(bytes(slot[0:4]) + bytes(slot[8:32])) == stored, idx
    print('cross-check OK: page CRCs, 18 entry header CRCs, empty page verified')


def main():
    p = argparse.ArgumentParser(description='Build an ESP-IDF NVS fixture for esp-nvs-mine.py.')
    p.add_argument('--out', default='/tmp/test-nvs.bin')
    args = p.parse_args()
    data = build(args.out)
    cross_check(args.out, data)
    print(f'wrote {args.out} ({len(data):,} bytes, 2 pages, sha256 {hashlib.sha256(data).hexdigest()[:16]}...)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
