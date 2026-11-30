#!/usr/bin/env python3
"""bflt-mine.py — uClinux bFLT flat executable header evidence sheet.

Parses the 64-byte big-endian bFLT header (magic "bFLT", Linux
include/uapi/linux/flat.h) and reports revision, entry point, segment
boundaries, stack size, relocation table position/count, flags, build
date, and the first relocation offsets. The payload itself is never
interpreted — header facts only. Relocation offsets are offsets from
the first byte after the header (revision 4 layout); revision 2
entries are listed as stored and not range-checked.

Layout (offsets from file start, header included):
  0  magic "bFLT" | 4 revision | 8 entry | 12 data_start |
  16 data_end | 20 bss_end | 24 stack_size | 28 reloc_start |
  32 reloc_count | 36 flags | 40 build_date | 44 filler[5]
Flags: 0x01 ram, 0x02 gotpic, 0x04 gzip, 0x08 gzdata, 0x10 ktrace,
0x20 l1stk. The header names no CPU: the target architecture must
come from elsewhere (firmware image, kernel config).

Inputs: a bFLT file. Outputs: a Markdown evidence sheet on stdout
(or --out). Prerequisites: none beyond Python 3 stdlib.
Verified on the hand-built fixture /tmp/bflt-test.bflt (rev 4,
GOTPIC, 3 relocations, 332 bytes).

Behaviour research only. Header facts only — never payload
contents, never credentials.
"""
import argparse
import datetime
import hashlib
import os
import struct
import sys

MAGIC = b'bFLT'
HEADER_SIZE = 64
FLAG_NAMES = [(0x01, 'ram'), (0x02, 'gotpic'), (0x04, 'gzip'),
              (0x08, 'gzdata'), (0x10, 'ktrace'), (0x20, 'l1stk')]
KNOWN_REVISIONS = (2, 4)
LISTED_RELOCATIONS = 64


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(
        description='Static evidence sheet for a uClinux bFLT header.')
    p.add_argument('image', help='path to the bFLT executable')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.image):
        p.error(f'not a file: {args.image}')
    with open(args.image, 'rb') as f:
        data = f.read()
    if len(data) < HEADER_SIZE or data[:4] != MAGIC:
        p.error(f'no bFLT header (magic "bFLT", 64-byte header) at offset 0: {args.image}')

    (rev, entry, data_start, data_end, bss_end, stack_size,
     reloc_start, reloc_count, flags, build_date) = struct.unpack_from(
        '>10I', data, 4)
    size = len(data)

    flag_names = [n for bit, n in FLAG_NAMES if flags & bit]
    unknown_flags = flags & ~sum(bit for bit, _ in FLAG_NAMES)
    if flags & 0x08:
        compression = 'gzdata'
    elif flags & 0x04:
        compression = 'gzip'
    else:
        compression = 'none'
    if rev == 4 and build_date:
        build_iso = datetime.datetime.fromtimestamp(
            build_date, datetime.timezone.utc).isoformat()
    else:
        build_iso = '(none)'

    text_size = data_start - HEADER_SIZE if data_start >= HEADER_SIZE else None
    data_size = data_end - data_start if data_end >= data_start else None
    bss_size = bss_end - data_end if bss_end >= data_end else None

    limitations = []
    if rev not in KNOWN_REVISIONS:
        limitations.append(
            f'Unknown revision {rev} (known: 2, 4); fields reported '
            'using the revision 4 layout.')
    if data_start < HEADER_SIZE or (data_end < data_start):
        limitations.append(
            f'Inconsistent segment offsets: data_start 0x{data_start:08x}, '
            f'data_end 0x{data_end:08x}; text/data not served.')
    elif data_end > size:
        limitations.append(
            f'Data segment past the image: data_end 0x{data_end:08x} > '
            f'file size {size}; text/data not served.')
    if not (HEADER_SIZE <= entry < data_start) and data_start >= HEADER_SIZE:
        limitations.append(
            f'Entry point 0x{entry:08x} is outside text '
            f'[0x{HEADER_SIZE:08x}, 0x{data_start:08x}).')
    if bss_end < data_end:
        limitations.append(
            f'bss_end 0x{bss_end:08x} is before data_end 0x{data_end:08x}.')

    relocs = []
    reloc_truncated = False
    reloc_unread = None
    if reloc_count:
        table_end = reloc_start + reloc_count * 4
        if table_end > size:
            reloc_unread = (f'Relocation table [0x{reloc_start:08x}, '
                            f'0x{table_end:08x}) runs past the {size}-byte '
                            'image; relocations not listed.')
        else:
            all_relocs = struct.unpack_from(f'>{reloc_count}I', data, reloc_start)
            relocs = list(all_relocs[:LISTED_RELOCATIONS])
            reloc_truncated = reloc_count > LISTED_RELOCATIONS
            if rev == 4 and bss_end >= data_end:
                limit = bss_end - HEADER_SIZE
                oor = sum(1 for r in all_relocs if r > limit)
                if oor:
                    limitations.append(
                        f'{oor} of {reloc_count} relocation entries point '
                        f'past the end of bss (offset 0x{limit:08x} from the '
                        'byte after the header).')

    L = []
    L.append(f'# bFLT mine — {os.path.basename(args.image)}')
    L.append('')
    L.append('> Behaviour research only. Header facts only — never')
    L.append('> payload contents, never credentials.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Size | {size:,} bytes |')
    L.append(f"| SHA-256 | `{sha256(args.image)}` |")
    L.append(f'| Revision | {rev}{"" if rev in KNOWN_REVISIONS else " (unknown)"} |')
    L.append(f'| Entry point | `0x{entry:08x}` |')
    L.append(f'| data_start | `0x{data_start:08x}` |')
    L.append(f'| data_end | `0x{data_end:08x}` |')
    L.append(f'| bss_end | `0x{bss_end:08x}` |')
    L.append(f'| Text size | {f"{text_size:,} bytes" if text_size is not None else "(inconsistent offsets)"} |')
    L.append(f'| Data size | {f"{data_size:,} bytes" if data_size is not None else "(inconsistent offsets)"} |')
    L.append(f'| BSS size | {f"{bss_size:,} bytes" if bss_size is not None else "(inconsistent offsets)"} |')
    L.append(f'| Stack size | {stack_size:,} bytes |')
    L.append(f'| Relocation table | `0x{reloc_start:08x}`, {reloc_count} entries |')
    L.append(f'| Flags | `0x{flags:08x}` ({", ".join(flag_names) if flag_names else "none"}) |')
    if unknown_flags:
        L.append(f'| Unknown flag bits | `0x{unknown_flags:08x}` |')
    L.append(f'| Compression | `{compression}` |')
    L.append(f'| Build date | `{build_iso}` |')
    if reloc_unread:
        L.append(f'| Relocations | {reloc_unread} |')
    elif reloc_count:
        shown = ', '.join(f'0x{r:08x}' for r in relocs)
        L.append(f'| Relocations (first {len(relocs)} of {reloc_count}) | `{shown}`'
                 + (' (truncated)' if reloc_truncated else '') + ' |')
    else:
        L.append('| Relocations | none |')
    L.append('')
    if limitations:
        L.append('## Limitations')
        L.append('')
        for lim in limitations:
            L.append(f'- {lim}')
        L.append('')
    else:
        L.append('## Limitations')
        L.append('')
        L.append('- None. Header is internally consistent.')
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
