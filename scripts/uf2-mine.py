#!/usr/bin/env python3
"""uf2-mine.py — UF2 firmware container evidence sheet.

Parses Microsoft's USB Flashing Format (UF2): 512-byte little-endian
blocks, each framed by three magic numbers. Reports block counts
(valid / invalid / main-flash / not-main-flash / file-container /
MD5 / extension-tag), family counts, numbering-group facts (missing,
repeated, out-of-order and out-of-range block numbers), and the
decoded address-contiguous regions per family with their byte
counts. Payload bytes are never interpreted — container facts only.

Block layout (512 bytes, little-endian):
  0  magic0 0x0A324655 | 4 magic1 0x9E5D5157 | 8 flags |
  12 target address | 16 payload size (<= 476) |
  20 block number | 24 total blocks | 28 family ID |
  32 data (476 bytes) | 508 magic end 0x0AB16F30
Flags: 0x0001 not-main-flash, 0x1000 file container,
0x2000 familyID present, 0x4000 MD5, 0x8000 extension tags.
A block is valid only when all three magics match, its payload is
at most 476 bytes, and its address range does not wrap past 4 GiB.
Blocks without the familyID flag go under no-family. Gaps are never
filled; an address written twice with identical values counts as
duplicate bytes, and a conflicting rewrite is reported as a
limitation. A familyID names a target family; it does not establish
the CPU, memory map or entry point. Family names come from
Microsoft's uf2families.json (commit cf3bd7f9); an unlisted ID is
reported by value only.

Inputs: a UF2 file. Outputs: a Markdown evidence sheet on stdout
(or --out). Prerequisites: none beyond Python 3 stdlib.
Verified on the hand-built fixture /tmp/test.uf2 (2 blocks,
RP2040 family 0xe48bff56, 256-byte payloads at 0x10000000 and
0x10000100, 1024 bytes).

Behaviour research only. Header facts only — never firmware
contents, never credentials.
"""
import argparse
import hashlib
import os
import struct
import sys

BLOCK_BYTES = 512
DATA_OFFSET = 32
DATA_BYTES = 476
MAGIC0 = 0x0A324655
MAGIC1 = 0x9E5D5157
MAGIC_END = 0x0AB16F30
FLAG_NOT_MAIN_FLASH = 0x0001
FLAG_FILE_CONTAINER = 0x1000
FLAG_FAMILY_ID = 0x2000
FLAG_MD5 = 0x4000
FLAG_EXTENSION_TAGS = 0x8000
ADDRESS_SPACE = 0x100000000
# Family names copied from Microsoft's utils/uf2families.json at
# commit cf3bd7f9 (MIT licence), the same subset REA names.
FAMILY_NAMES = {
    0x1C5F21B0: 'ESP32', 0xBFDD4EEE: 'ESP32S2', 0xC47E5767: 'ESP32S3',
    0x3101F7C1: 'ESP32S31', 0x2B88D29C: 'ESP32C2', 0xD42BA06C: 'ESP32C3',
    0xF71C0343: 'ESP32C5', 0x540DDF62: 'ESP32C6', 0x77D850C4: 'ESP32C61',
    0x332726F6: 'ESP32H2', 0xB6DD00AF: 'ESP32H21', 0x9E0BAA8A: 'ESP32H4',
    0x3D308E94: 'ESP32P4', 0x7EAB61ED: 'ESP8266',
    0xE48BFF56: 'RP2040', 0xE48BFF57: 'RP2XXX_ABSOLUTE',
    0xE48BFF58: 'RP2XXX_DATA', 0xE48BFF59: 'RP2350_ARM_S',
    0xE48BFF5A: 'RP2350_RISCV', 0xE48BFF5B: 'RP2350_ARM_NS',
    0x57755A57: 'STM32F4', 0xADA52840: 'NRF52840',
    0x68ED2B88: 'SAMD21', 0x55114460: 'SAMD51',
    0x9FFFD543: 'RTL8710A', 0x22E0D6FC: 'RTL8710B',
    0xE08F7564: 'RTL8720C', 0x3379CFE2: 'RTL8720D',
    0x675A40B0: 'BK7231U', 0x7B3EF230: 'BK7231N',
    0x6A82CC42: 'BK7251', 0xDE1270B7: 'BL602',
}
FAMILY_REGISTRY = 'microsoft/uf2 cf3bd7f9 utils/uf2families.json'


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def family_text(family_id):
    if family_id is None:
        return 'no-family'
    name = FAMILY_NAMES.get(family_id)
    return f'0x{family_id:08x}' + (f' ({name})' if name else '')


def main():
    p = argparse.ArgumentParser(
        description='Static evidence sheet for a UF2 firmware container.')
    p.add_argument('image', help='path to the UF2 file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.image):
        p.error(f'not a file: {args.image}')
    with open(args.image, 'rb') as f:
        data = f.read()
    size = len(data)
    if size < BLOCK_BYTES:
        p.error(f'no UF2 block (first block needs {BLOCK_BYTES} bytes): {args.image}')
    magic0, magic1, _f0, _a0, _s0, _n0, _c0, _fam0 = struct.unpack_from(
        '<8I', data, 0)
    magic_end = struct.unpack_from('<I', data, BLOCK_BYTES - 4)[0]
    if magic0 != MAGIC0 or magic1 != MAGIC1 or magic_end != MAGIC_END:
        p.error(f'no UF2 block (magics 0x0A324655 / 0x9E5D5157 / 0x0AB16F30) '
                f'at offset 0: {args.image}')

    block_count = size // BLOCK_BYTES
    trailing_bytes = size % BLOCK_BYTES
    limitations = []
    if trailing_bytes:
        limitations.append(
            f'{trailing_bytes} trailing bytes after the last complete '
            f'512-byte block; the file may be truncated.')

    invalid = 0
    first_invalid = None
    flash_blocks = 0
    not_main_flash = 0
    file_container = 0
    md5_blocks = 0
    ext_tag_blocks = 0
    out_of_range_numbers = 0
    repeated_blocks = 0
    out_of_order_blocks = 0
    # Per family: address -> byte value, plus block bookkeeping.
    images = {}          # family_id -> {address: byte}
    fam_block_count = {} # family_id -> number of main-flash blocks
    fam_first = {}       # family_id -> first file block index
    fam_last = {}        # family_id -> last file block index
    groups = {}          # (family_id, total) -> {'seen': {num: {addr}},
                         #                         'prev': int|None}
    duplicate_bytes = 0
    conflicts = []

    for idx in range(block_count):
        off = idx * BLOCK_BYTES
        m0, m1, flags, addr, payload, num, total, fam = struct.unpack_from(
            '<8I', data, off)
        mend = struct.unpack_from('<I', data, off + BLOCK_BYTES - 4)[0]
        valid = (m0 == MAGIC0 and m1 == MAGIC1 and mend == MAGIC_END
                 and payload <= DATA_BYTES
                 and addr + payload <= ADDRESS_SPACE)
        if not valid:
            invalid += 1
            if first_invalid is None:
                first_invalid = idx
            continue
        if flags & FLAG_MD5:
            md5_blocks += 1
        if flags & FLAG_EXTENSION_TAGS:
            ext_tag_blocks += 1
        if flags & FLAG_NOT_MAIN_FLASH:
            not_main_flash += 1
            continue
        if flags & FLAG_FILE_CONTAINER:
            file_container += 1
            continue
        # Main-flash block.
        flash_blocks += 1
        family_id = fam if flags & FLAG_FAMILY_ID else None
        fam_block_count[family_id] = fam_block_count.get(family_id, 0) + 1
        fam_first.setdefault(family_id, idx)
        fam_last[family_id] = idx
        # Numbering group: familyID + declared block count.
        group = groups.setdefault(
            (family_id, total), {'seen': {}, 'prev': None})
        if total == 0 or num >= total:
            out_of_range_numbers += 1
        addrs = group['seen'].setdefault(num, set())
        if addr in addrs:
            repeated_blocks += 1
        addrs.add(addr)
        if group['prev'] is not None and num <= group['prev']:
            out_of_order_blocks += 1
        group['prev'] = num
        # Merge payload into the family image.
        image = images.setdefault(family_id, {})
        payload_bytes = data[off + DATA_OFFSET: off + DATA_OFFSET + payload]
        for i, byte in enumerate(payload_bytes):
            a = addr + i
            if a in image:
                if image[a] == byte:
                    duplicate_bytes += 1
                elif len(conflicts) < 4:
                    conflicts.append(
                        f'family {family_text(family_id)} address '
                        f'0x{a:08x} written with different values '
                        f'(later write in file block {idx})')
            else:
                image[a] = byte

    missing = 0
    ambiguous_groups = 0
    for (family_id, total), group in groups.items():
        if total == 0:
            continue
        present = set(group['seen'])
        missing += sum(1 for n in range(total) if n not in present)
        counts = {len(addrs) for addrs in group['seen'].values()}
        if len(counts) > 1:
            ambiguous_groups += 1
    if missing:
        limitations.append(
            f'{missing} numbered block(s) below a group block count are '
            'absent; coverage is unknown.')
    if ambiguous_groups:
        limitations.append(
            f'{ambiguous_groups} numbering group(s) have block numbers at '
            'unequal counts of target addresses; coverage is unknown.')
    if invalid:
        limitations.append(
            f'{invalid} invalid block(s) excluded; first at file block '
            f'{first_invalid} (offset {first_invalid * BLOCK_BYTES:,}); '
            'coverage is unknown.')
    if md5_blocks or ext_tag_blocks:
        limitations.append(
            f'MD5 blocks: {md5_blocks}; extension-tag blocks: '
            f'{ext_tag_blocks}; neither is decoded or verified.')
    if file_container:
        limitations.append(
            f'{file_container} file-container block(s) excluded; their '
            'files are not reconstructed, so coverage is unknown.')
    for c in conflicts:
        limitations.append('Conflicting write: ' + c + '.')

    # Build address-contiguous regions per family.
    regions = []
    data_bytes = 0
    for family_id, image in images.items():
        data_bytes += len(image)
        addrs = sorted(image)
        start = prev = addrs[0]
        for a in addrs[1:]:
            if a == prev + 1:
                prev = a
                continue
            regions.append((family_id, start, prev))
            start = prev = a
        regions.append((family_id, start, prev))
    regions.sort(key=lambda r: (r[0] is None, r[0] or 0, r[1]))

    L = []
    L.append(f'# UF2 mine — {os.path.basename(args.image)}')
    L.append('')
    L.append('> Behaviour research only. Header facts only — never')
    L.append('> firmware contents, never credentials.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Size | {size:,} bytes |')
    L.append(f"| SHA-256 | `{sha256(args.image)}` |")
    L.append(f'| Complete blocks | {block_count} |')
    L.append(f'| Trailing bytes | {trailing_bytes} |')
    L.append(f'| Invalid blocks | {invalid} |')
    L.append(f'| Main-flash blocks | {flash_blocks} |')
    L.append(f'| Not-main-flash blocks | {not_main_flash} |')
    L.append(f'| File-container blocks | {file_container} |')
    L.append(f'| MD5 blocks | {md5_blocks} |')
    L.append(f'| Extension-tag blocks | {ext_tag_blocks} |')
    L.append(f'| Families | {len(images)} |')
    L.append(f'| Family name registry | `{FAMILY_REGISTRY}` |')
    L.append(f'| Numbering groups | {len(groups)} |')
    L.append(f'| Missing blocks | {missing} |')
    L.append(f'| Ambiguous numbering groups | {ambiguous_groups} |')
    L.append(f'| Repeated blocks | {repeated_blocks} |')
    L.append(f'| Out-of-order blocks | {out_of_order_blocks} |')
    L.append(f'| Out-of-range block numbers | {out_of_range_numbers} |')
    L.append(f'| Regions | {len(regions)} |')
    L.append(f'| Decoded data bytes | {data_bytes:,} |')
    L.append(f'| Duplicate bytes | {duplicate_bytes:,} |')
    L.append('')
    L.append('## Regions')
    L.append('')
    L.append('| Family | Start | End (inclusive) | Length | Blocks |')
    L.append('|---|---|---|---|---|')
    for family_id, start, end in regions:
        L.append(f'| `{family_text(family_id)}` | `0x{start:08x}` | '
                 f'`0x{end:08x}` | {end - start + 1:,} | '
                 f'{fam_block_count.get(family_id, 0)} |')
    L.append('')
    L.append('## Limitations')
    L.append('')
    if limitations:
        for lim in limitations:
            L.append(f'- {lim}')
    else:
        L.append('- None. All blocks valid, numbering complete, no conflicts.')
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
