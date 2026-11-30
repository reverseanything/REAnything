#!/usr/bin/env python3
"""Build a LabVIEW RSRC test fixture.

Writes two files:
  /tmp/labview-fixture.vi   — a direct RSRC container (format version 3,
                               file type "LVIN", creator "LBVW", 3 blocks
                               vers/BDH0/FPH0, version 21.0, one
                               zlib-coded BDH0 section)
  /tmp/labview-in-pe.exe    — the same container embedded at offset 4096
                               in a host file carrying an MZ header, for
                               testing labview-mine.py's PE-scan fallback.

Layout (all integers big-endian, offsets relative to the container):
  header (32 bytes): magic "RSRC\\r\\n" @0, u16 format version @6,
    file type @8, creator @12, u32 info offset @16, u32 info bytes @20,
    u32 data offset @24, u32 data bytes @28.
  data section: one entry per section — u32 stored byte count, then
    the stored bytes (a zlib-coded section stores u32 declared length
    + the zlib stream).
  info section: 52 zero bytes, then the block-info list — u32
    (block count - 1), one 12-byte block header per block
    (identifier, u32 section count - 1, u32 section-start-table
    offset relative to the list start), the 20-byte section-start
    records (i32 index @0, u32 name offset @4, u32 section offset
    @12 relative to the data section start), then the Pascal-string
    name list.

Usage:
    python3 examples/make-test-labview.py
"""
import hashlib
import os
import struct
import zlib

MAGIC = b'RSRC\r\n'


def build_container():
    vers_payload = b'\x21\x00\x00\x00'  # major 21, minor 0 (NumVersion nibbles)
    bdh_raw = b'block-diagram-heap-content' * 4
    bdh_payload = struct.pack('>I', len(bdh_raw)) + zlib.compress(bdh_raw)
    fph_payload = b'front-panel-heap'

    payloads = [vers_payload, bdh_payload, fph_payload]
    names = [b'vers', b'bdh0', b'fph0']
    idents = [b'vers', b'BDH0', b'FPH0']

    # Data section.
    data = bytearray()
    sec_offsets = []
    for payload in payloads:
        sec_offsets.append(len(data))
        data += struct.pack('>I', len(payload)) + payload
    data_len = len(data)

    # Info section: 52 zero bytes, then the block-info list.
    block_count = len(idents)
    list_head = struct.pack('>I', block_count - 1)
    headers = bytearray()
    starts_off = 4 + block_count * 12
    starts = bytearray()
    name_list = bytearray()
    name_offsets = []
    for name in names:
        name_offsets.append(len(name_list))
        name_list += bytes([len(name)]) + name
    for i, ident in enumerate(idents):
        headers += ident + struct.pack('>II', 0, starts_off + i * 20)
        starts += struct.pack('>iIIII', i, name_offsets[i], 0, sec_offsets[i], 0)
    block_info = list_head + bytes(headers) + bytes(starts) + bytes(name_list)
    info = bytearray(52) + block_info
    info_len = len(info)
    # Info-section header: block-info offset @44, block-info extent @48.
    struct.pack_into('>I', info, 44, 52)
    struct.pack_into('>I', info, 48, info_len)

    header = (MAGIC + struct.pack('>H', 3) + b'LVIN' + b'LBVW'
              + struct.pack('>IIII', 32 + data_len, info_len, 32, data_len))
    return bytes(header) + bytes(data) + bytes(info)


def main():
    container = build_container()
    vi_path = '/tmp/labview-fixture.vi'
    with open(vi_path, 'wb') as f:
        f.write(container)
    pe_path = '/tmp/labview-in-pe.exe'
    host = b'MZ' + b'\x00' * 4094 + container
    with open(pe_path, 'wb') as f:
        f.write(host)
    for path in (vi_path, pe_path):
        blob = open(path, 'rb').read()
        print(f"wrote {path} ({len(blob)} bytes, "
              f"sha256 {hashlib.sha256(blob).hexdigest()[:16]}…)")
    print('cross-check: run `python3 scripts/labview-mine.py /tmp/labview-fixture.vi`')
    print('             and `python3 scripts/labview-mine.py /tmp/labview-in-pe.exe`')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
