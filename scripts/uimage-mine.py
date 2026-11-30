#!/usr/bin/env python3
"""uimage-mine.py — uImage (U-Boot) header evidence sheet.

Parses the 64-byte uImage header (magic 0x27051956) and reports
the OS, architecture, image type, compression, load/entry
addresses, size, and image name. The payload itself is never
read — header facts only.

Verified on the synthetic test firmware image (uImage header +
gzip payload at offset 256).

Behaviour research only. Header facts only — never payload
contents, never credentials.
"""
import argparse
import hashlib
import os
import struct
import sys

MAGIC = 0x27051956
OS = {0: 'Invalid', 1: 'OpenBSD', 2: 'NetBSD', 3: 'FreeBSD', 4: '4.4BSD',
      5: 'Linux', 6: 'SVR4', 7: 'Esix', 8: 'Solaris', 9: 'Irix',
      10: 'SCO', 11: 'Dell', 12: 'NCR', 13: 'LynxOS', 14: 'VxWorks',
      15: 'pSOS', 16: 'QNX', 17: 'U-Boot', 18: 'RTEMS', 19: 'ARTOS',
      20: 'Unity', 21: 'INTEGRITY', 22: 'OSE', 23: 'Plan 9',
      24: 'OpenRTOS', 25: 'ARM Trusted Firmware', 26: 'Trusted Execution',
      27: 'OP-TEE', 28: 'EFI'}
ARCH = {0: 'Invalid', 1: 'Alpha', 2: 'ARM', 3: 'I386', 4: 'IA64',
        5: 'MIPS', 6: 'MIPS64', 7: 'PPC', 8: 'S390', 9: 'SH',
        10: 'SPARC', 11: 'SPARC64', 12: 'M68K', 13: 'Nios', 14: 'MicroBlaze',
        15: 'Nios-II', 16: 'Blackfin', 17: 'AVR32', 18: 'ST200',
        19: 'Sandbox', 20: 'NDS32', 21: 'OpenRISC', 22: 'ARM64',
        23: 'ARC', 24: 'x86_64', 25: 'XTENSA', 26: 'RISC-V'}
TYPE = {0: 'Invalid', 1: 'Standalone', 2: 'Kernel', 3: 'RAMDisk',
        4: 'Multi', 5: 'Firmware', 6: 'Script', 7: 'Filesystem',
        8: 'Flat Device Tree', 9: 'Kernel + DTB', 10: 'Invalid',
        11: 'Invalid', 12: 'Invalid', 13: 'Invalid', 14: 'Invalid',
        15: 'Invalid', 16: 'Invalid'}
COMP = {0: 'None', 1: 'gzip', 2: 'bzip2', 3: 'lzma', 4: 'lzo',
        5: 'lz4', 6: 'zstd'}


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(
        description='Static evidence sheet for a uImage (U-Boot) header.')
    p.add_argument('image', help='path to the firmware image')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.image):
        p.error(f'not a file: {args.image}')
    with open(args.image, 'rb') as f:
        data = f.read(64)
    if len(data) < 64 or struct.unpack_from('>I', data, 0)[0] != MAGIC:
        p.error(f'no uImage header (magic 0x27051956) at offset 0: {args.image}')

    (magic, hcrc, ts, size, load, entry, dcrc, os_id, arch_id,
     type_id, comp_id) = struct.unpack_from('>IIIIIIIBBBB', data, 0)
    name = data[32:64].split(b'\x00')[0].decode('utf-8', 'replace')

    L = []
    L.append(f'# uImage mine — {os.path.basename(args.image)}')
    L.append('')
    L.append('> Behaviour research only. Header facts only — never')
    L.append('> payload contents, never credentials.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Size | {os.path.getsize(args.image):,} bytes |')
    L.append(f"| SHA-256 | `{sha256(args.image)}` |")
    L.append(f'| OS | `{OS.get(os_id, f"unknown ({os_id})")}` |')
    L.append(f'| Architecture | `{ARCH.get(arch_id, f"unknown ({arch_id})")}` |')
    L.append(f'| Image type | `{TYPE.get(type_id, f"unknown ({type_id})")}` |')
    L.append(f'| Compression | `{COMP.get(comp_id, f"unknown ({comp_id})")}` |')
    L.append(f'| Payload size | {size:,} bytes |')
    L.append(f'| Load address | `0x{load:08x}` |')
    L.append(f'| Entry point | `0x{entry:08x}` |')
    L.append(f'| Name | `{name or "(none)"}` |')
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
