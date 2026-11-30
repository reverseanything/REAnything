#!/usr/bin/env python3
"""labview-mine — LabVIEW RSRC container inventory.

Reads a LabVIEW RSRC container — a direct .vi/.ctl/.llb, or one
embedded later in a host file (a LabVIEW-built PE carries its RSRC
inside RT_RCDATA; the miner scans for the RSRC magic and parses the
container at the found offset) — with no LabVIEW installed and
reports the RSRC header (format version, four-character
file type and creator, data and info ranges), the LabVIEW version from
the container's `vers` block, whether block-diagram (BDH*) and
front-panel (FPH*) heaps are present, and every block with its sections
(index, optional name, stored bytes, coding, decoded bytes).

Behaviour research only. Inventory of a container you own or are
authorized to examine. Counts and names only; no diagram is
reconstructed and no section payload is returned.

Format (REA docs/guides/native/labview-analysis.md, REA
src/labview/LabviewRsrc.ts, pylabview RSRCHeader) — all integers
big-endian:
  header, 32 bytes: magic "RSRC\\r\\n" @0, u16 format version @6,
    file type (4 chars) @8, creator (4 chars) @12, u32 info offset @16,
    u32 info bytes @20, u32 data offset @24, u32 data bytes @28.
  info section: u32 block-info offset @info+44, u32 block-info extent
    @info+48 (both relative to the info section start). At
    info+block_info_offset: u32 (block count - 1), then one 12-byte
    block header per block: 4-char identifier, u32 (section count - 1),
    u32 section-start-table offset (relative to the block-info list).
  section-start record, 20 bytes: i32 declared index @0, u32 name
    offset @4 (0xffffffff = unnamed, otherwise a Pascal string in the
    name list that starts after every start table), u32 section offset
    @12 (relative to the data section start).
  section data: u32 stored byte count, then the stored bytes.
  coding: LVzp is XOR-coded; a section whose stored bytes start with a
    u32 declared length followed by a valid zlib header (RFC 1950) is
    zlib-coded and decoded only to its declared length; anything else
    is stored raw (coding "none").
  vers: the first four decoded bytes hold two decimal major digits
    (byte 0 nibbles), the minor digit (byte 1 high nibble) — the
    classic Mac NumVersion layout; only "major.minor" is reported.

Verified targets: hand-built .vi fixture /tmp/labview-fixture.vi
(``examples/make-test-labview.py`` — format version 3, file type
"LVIN", creator "LBVW", 3 blocks vers/BDH0/FPH0, version 21.0, one
zlib-coded BDH0 section) and the same container embedded at offset
4096 in /tmp/labview-in-pe.exe (a host file carrying an MZ header;
the miner finds the RSRC magic by scan and reports the offset).

Usage:
    python3 scripts/labview-mine.py example.vi
    python3 scripts/labview-mine.py example.exe --out sheet.md

Prerequisites: Python 3.8+. Exit 0 = sheet written.
"""
import argparse
import hashlib
import os
import struct
import sys
import zlib

MAGIC = b'RSRC\r\n'
HEADER_BYTES = 32
LIST_HEADER_BYTES = 20
BLOCK_HEADER_BYTES = 12
SECTION_START_BYTES = 20
MAX_BLOCKS = 4096
MAX_SECTIONS_PER_BLOCK = 4096
MAX_TOTAL_SECTIONS = 4096
MAX_DECODED_BYTES = 64 * 1024 * 1024
MAX_COMPRESSED_BYTES = 64 * 1024 * 1024


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


class RsrcError(Exception):
    pass


def _inside(offset, length, total):
    return offset >= 0 and length >= 0 and offset + length <= total


def _zlib_header(cmf, flg):
    """RFC 1950: CM 8 (deflate), CINFO <= 7, (CMF<<8|FLG) % 31 == 0."""
    if (cmf & 0x0F) != 8 or (cmf >> 4) > 7:
        return None
    if ((cmf << 8) | flg) % 31 != 0:
        return None
    return {'preset_dictionary': bool(flg & 0x20)}


def _decode_version(content):
    """First four bytes: major digits (byte 0 nibbles), minor (byte 1 high)."""
    if len(content) < 4:
        return None
    major_high, major_low = content[0] >> 4, content[0] & 0x0F
    minor = content[1] >> 4
    if major_high > 9 or major_low > 9 or minor > 9:
        return None
    return f'{major_high * 10 + major_low}.{minor}'


def parse_rsrc(data):
    """Parse one RSRC container; returns the inventory dict or raises RsrcError."""
    if len(data) < HEADER_BYTES or data[:6] != MAGIC:
        raise RsrcError('not an RSRC container (magic "RSRC\\r\\n" absent)')
    fmt_version = struct.unpack_from('>H', data, 6)[0]
    file_type = data[8:12].decode('latin1')
    creator = data[12:16].decode('latin1')
    info_off, info_len, data_off, data_len = struct.unpack_from('>IIII', data, 16)
    if not _inside(data_off, data_len, len(data)) or not _inside(info_off, info_len, len(data)):
        raise RsrcError('RSRC data or info range exceeds the file')
    if data_off < HEADER_BYTES:
        raise RsrcError('RSRC data section overlaps the fixed header')
    if data_len > 0 and data_off < info_off + info_len and info_off < data_off + data_len:
        raise RsrcError('RSRC data and info sections overlap')
    if info_len < HEADER_BYTES + LIST_HEADER_BYTES or info_off < HEADER_BYTES:
        raise RsrcError('RSRC info section is too small')
    info_end = info_off + info_len
    data_end = data_off + data_len
    block_info_off = struct.unpack_from('>I', data, info_off + 44)[0]
    if block_info_off < HEADER_BYTES + LIST_HEADER_BYTES:
        raise RsrcError('RSRC block-info offset overlaps its header')
    block_info = info_off + block_info_off
    if not _inside(block_info, 4, info_end):
        raise RsrcError('RSRC block-info list is outside the info section')
    block_info_len = struct.unpack_from('>I', data, info_off + 48)[0]
    if block_info_len < 4:
        raise RsrcError('RSRC block-info list declares no records')
    list_end = min(info_off + block_info_len, info_end)
    block_count = struct.unpack_from('>I', data, block_info)[0] + 1
    headers_at = block_info + 4
    if not _inside(headers_at, block_count * BLOCK_HEADER_BYTES, list_end):
        raise RsrcError('truncated RSRC block headers')
    if block_count > MAX_BLOCKS:
        raise RsrcError(f'RSRC block count {block_count} exceeds the supported bound {MAX_BLOCKS}')

    # First pass: validate every start table, locate the shared name list.
    total_sections = 0
    names_base = block_info
    headers = []
    for i in range(block_count):
        at = headers_at + i * BLOCK_HEADER_BYTES
        ident = data[at:at + 4].decode('latin1')
        sec_count = struct.unpack_from('>I', data, at + 4)[0] + 1
        starts_off = struct.unpack_from('>I', data, at + 8)[0]
        starts_at = block_info + starts_off
        if starts_at < headers_at + block_count * BLOCK_HEADER_BYTES:
            raise RsrcError(f'RSRC section-start table overlaps the block headers ({ident})')
        if not _inside(starts_at, sec_count * SECTION_START_BYTES, list_end):
            raise RsrcError(f'truncated RSRC section starts ({ident})')
        if sec_count > MAX_SECTIONS_PER_BLOCK:
            raise RsrcError(f'RSRC section count exceeds the supported bound ({ident})')
        total_sections += sec_count
        if total_sections > MAX_TOTAL_SECTIONS:
            raise RsrcError('RSRC total section count exceeds the supported bound')
        names_base = max(names_base, starts_at + sec_count * SECTION_START_BYTES)
        headers.append((ident, sec_count, starts_at))
    if names_base > list_end:
        raise RsrcError('RSRC section-name list exceeds the declared list')

    def section_name(name_off):
        if name_off == 0xFFFFFFFF:
            return None
        at = names_base + name_off
        if not _inside(at, 1, info_end):
            raise RsrcError('RSRC section name leaves the info section')
        n = data[at]
        if not _inside(at + 1, n, info_end):
            raise RsrcError('RSRC section name exceeds the info section')
        return data[at + 1:at + 1 + n].decode('latin1')

    decoded_remaining = MAX_DECODED_BYTES
    input_remaining = MAX_COMPRESSED_BYTES
    omissions = {}
    blocks = []
    version_sections = []
    saw_version_section = False
    for ident, sec_count, starts_at in headers:
        sections = []
        for j in range(sec_count):
            at = starts_at + j * SECTION_START_BYTES
            declared_index = struct.unpack_from('>i', data, at)[0]
            name_off = struct.unpack_from('>I', data, at + 4)[0]
            sec_off = struct.unpack_from('>I', data, at + 12)[0]
            sec_at = data_off + sec_off
            if not _inside(sec_at, 4, data_end):
                raise RsrcError(f'truncated RSRC section data header ({ident})')
            stored_len = struct.unpack_from('>I', data, sec_at)[0]
            if not _inside(sec_at + 4, stored_len, data_end):
                raise RsrcError(f'RSRC section data exceeds the data section ({ident})')
            stored = data[sec_at + 4:sec_at + 4 + stored_len]
            coding, decoded_len, decoded = 'none', None, None
            if ident == 'LVzp':
                coding = 'xor'
            elif len(stored) >= 6:
                zh = _zlib_header(stored[4], stored[5])
                if zh is not None:
                    declared = struct.unpack_from('>I', stored, 0)[0]
                    if zh['preset_dictionary']:
                        coding, omissions['preset_dictionary'] = 'unknown', omissions.get('preset_dictionary', 0) + 1
                    elif len(stored) > input_remaining:
                        coding, omissions['compressed_allowance'] = 'unknown', omissions.get('compressed_allowance', 0) + 1
                    elif declared > decoded_remaining:
                        coding, omissions['decoded_allowance'] = 'unknown', omissions.get('decoded_allowance', 0) + 1
                    else:
                        input_remaining -= len(stored)
                        decoded_remaining -= declared
                        try:
                            dec = zlib.decompress(stored[4:], bufsize=max(1, declared))
                            if len(dec) != declared:
                                coding, omissions['inflate_failed'] = 'unknown', omissions.get('inflate_failed', 0) + 1
                            else:
                                coding, decoded_len, decoded = 'zlib', len(dec), dec
                        except zlib.error:
                            coding, omissions['inflate_failed'] = 'unknown', omissions.get('inflate_failed', 0) + 1
            if ident == 'vers':
                saw_version_section = True
                if coding in ('none', 'zlib'):
                    version_sections.append(decoded if decoded is not None else stored)
            sections.append({
                'index': declared_index,
                'name': section_name(name_off),
                'stored_bytes': stored_len,
                'decoded_bytes': decoded_len,
                'coding': coding,
            })
        blocks.append({'identifier': ident, 'sections': sections})

    version = None
    for content in version_sections:
        version = _decode_version(content)
        if version is not None:
            break
    coverage = 'observed' if version is not None else ('unknown' if saw_version_section else 'absent')
    return {
        'format_version': fmt_version,
        'file_type': file_type,
        'creator': creator,
        'data_offset': data_off,
        'data_bytes': data_len,
        'info_offset': info_off,
        'info_bytes': info_len,
        'labview_version': version,
        'version_coverage': coverage,
        'block_diagram': 'present' if any(b['identifier'].startswith('BDH') for b in blocks) else 'absent',
        'front_panel': 'present' if any(b['identifier'].startswith('FPH') for b in blocks) else 'absent',
        'program_tree': any(b['identifier'] == 'LVzp' for b in blocks),
        'blocks': blocks,
        'decode_omissions': omissions,
    }


MAX_SCAN_ATTEMPTS = 64


def find_rsrc(data):
    """Locate an RSRC container in a file.

    Tries offset 0 first (direct .vi/.ctl/.llb), then scans for the
    RSRC magic and tries each candidate offset — a LabVIEW-built PE
    carries its RSRC inside RT_RCDATA, so the container starts later
    in the file. Returns (inventory, container_offset). Raises
    RsrcError if no candidate parses.
    """
    try:
        return parse_rsrc(data), 0
    except RsrcError as first_error:
        errors = [f'offset 0: {first_error}']
    attempts = 0
    off = 0
    while attempts < MAX_SCAN_ATTEMPTS:
        off = data.find(MAGIC, off)
        if off == -1:
            break
        if off != 0:
            attempts += 1
            try:
                return parse_rsrc(data[off:]), off
            except RsrcError as e:
                errors.append(f'offset {off}: {e}')
        off += 1
    raise RsrcError('no RSRC container found (' + '; '.join(errors[:3]) + ')')


def main():
    p = argparse.ArgumentParser(description='LabVIEW RSRC container inventory (counts, not verbatim strings).')
    p.add_argument('vi', help='path to the .vi/.ctl/.llb RSRC file, or a host file embedding one (e.g. a LabVIEW-built PE)')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.vi):
        p.error(f'not a file: {args.vi}')
    with open(args.vi, 'rb') as f:
        data = f.read()
    try:
        r, rsrc_offset = find_rsrc(data)
    except RsrcError as e:
        p.error(str(e))

    total_sections = sum(len(b['sections']) for b in r['blocks'])
    L = [f'# LabVIEW mine — {os.path.basename(args.vi)}', '']
    L.append('> Behaviour research only. Inventory of a container you own')
    L.append('> or are authorized to examine. No diagram is reconstructed;')
    L.append('> no section payload is returned.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f"| RSRC offset | {rsrc_offset}" +
             (' (direct container)' if rsrc_offset == 0 else ' (embedded in host file)') + ' |')
    L.append(f"| Format version | {r['format_version']} |")
    L.append(f"| File type | `{r['file_type']}` |")
    L.append(f"| Creator | `{r['creator']}` |")
    L.append(f"| Data offset | {r['data_offset']} |")
    L.append(f"| Data bytes | {r['data_bytes']} |")
    L.append(f"| Info offset | {r['info_offset']} |")
    L.append(f"| Info bytes | {r['info_bytes']} |")
    L.append(f"| LabVIEW version | {r['labview_version'] or '—'} ({r['version_coverage']}) |")
    L.append(f"| Block diagram heap (BDH*) | {r['block_diagram']} |")
    L.append(f"| Front panel heap (FPH*) | {r['front_panel']} |")
    L.append(f"| Embedded program tree (LVzp) | {'present' if r['program_tree'] else 'absent'} |")
    L.append(f"| Blocks | {len(r['blocks'])} |")
    L.append(f"| Sections | {total_sections} |")
    L.append(f"| Size | {len(data):,} bytes |")
    L.append(f"| SHA-256 | `{sha256(args.vi)}` |")
    L.append('')
    L.append('## Blocks ([LAYOUT])')
    L.append('')
    L.append('| Block | Sections |')
    L.append('|---|---|')
    for b in r['blocks']:
        L.append(f"| `{b['identifier']}` | {len(b['sections'])} |")
    L.append('')
    L.append('## Sections')
    L.append('')
    L.append('| Block | Index | Name | Stored bytes | Coding | Decoded bytes |')
    L.append('|---|---|---|---|---|---|')
    for b in r['blocks']:
        for s in b['sections']:
            L.append(f"| `{b['identifier']}` | {s['index']} | {s['name'] or '—'} | "
                     f"{s['stored_bytes']} | {s['coding']} | {s['decoded_bytes'] if s['decoded_bytes'] is not None else '—'} |")
    L.append('')
    if r['decode_omissions']:
        L.append('## Decode omissions')
        L.append('')
        for reason, n in sorted(r['decode_omissions'].items()):
            L.append(f'- {reason}: {n}')
        L.append('')
    L.append('## Limitations')
    L.append('')
    L.append('- A LabVIEW-built PE is read by scanning for the RSRC magic;')
    L.append('  the PE itself is not parsed, so a false magic inside the')
    L.append('  host file could be tried first (at most 64 candidates).')
    L.append('- A missing BDH*/FPH* is `absent` only for the inspected')
    L.append('  container; member VIs inside an .llb are not opened.')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(r["blocks"])} blocks, {total_sections} sections)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
