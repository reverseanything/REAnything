#!/usr/bin/env python3
"""ines-mine.py — iNES / NES 2.0 cartridge container evidence sheet.

Parses the 16-byte iNES header (magic "NES" 0x1A) and reports the
format (classic iNES or NES 2.0), PRG/CHR ROM sizes, mapper and
submapper, flags, mirroring, declared RAM/NVRAM sizes, console and
timing (NES 2.0), and the file regions (header, optional trainer,
PRG units, CHR units, optional trailing/miscellaneous bytes). The
ROM bytes themselves are never interpreted — header facts and
region layout only.

Layout (16-byte header):
  0  magic "NES" 0x1A
  4  PRG-ROM size, low byte (16 KiB units, classic; NES 2.0 low byte)
  5  CHR-ROM size, low byte (8 KiB units, classic; NES 2.0 low byte)
  6  flags 6: bit0 mirroring, bit1 battery, bit2 trainer,
     bit3 four-screen, bits 4-7 mapper low nibble
  7  flags 7: bits 0-1 console type (NES 2.0), bits 2-3 == 0b10
     selects NES 2.0, bits 4-7 mapper high nibble
  8  PRG-RAM size (classic) / mapper bits 8-11 + submapper (NES 2.0)
  9  flags 9 (classic) / PRG/CHR size MSB nibbles (NES 2.0)
  10 flags 10 (classic) / PRG-RAM/NVRAM size shifts (NES 2.0)
  11 reserved (classic) / CHR-RAM/NVRAM size shifts (NES 2.0)
  12-15 reserved (classic, must be zero) / timing, console-specific,
     misc ROM count, expansion device (NES 2.0)
NES 2.0 exponent-multiplier size: when a size MSB nibble is 0xF, the
size is 2^E * (M*2+1) bytes, E = low byte >> 2, M = low byte & 3.
RAM sizes: shift 0 means none, otherwise 64 << shift bytes.

Mapper numbers, flags and RAM sizes are header declarations, not
proof of cartridge hardware. Bank switching and 6502 disassembly
are outside this lane.

Inputs: an iNES/NES 2.0 ROM file. Outputs: a Markdown evidence
sheet on stdout (or --out). Prerequisites: none beyond Python 3
stdlib. Verified on hand-built fixtures /tmp/test.nes (classic
iNES, mapper 1, 2x16K PRG + 1x8K CHR) and /tmp/test-nes2.nes
(NES 2.0, mapper 0, same sizes).

Behaviour research only. Header facts only — never ROM contents,
never credentials.
"""
import argparse
import hashlib
import os
import sys

MAGIC = b'NES\x1a'
HEADER_SIZE = 16
PRG_UNIT = 16384
CHR_UNIT = 8192
CONSOLE_TYPES = {0: 'NES/Famicom', 1: 'Vs. System', 2: 'PlayChoice-10',
                 3: 'Extended console'}
TIMINGS = {0: 'NTSC', 1: 'PAL', 2: 'Multi-region', 3: 'Dendy'}


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def classic_mirroring(flags6):
    if flags6 & 0x08:
        return 'four-screen'
    return 'vertical' if flags6 & 0x01 else 'horizontal'


def nes2_rom_area(lsb, msb, unit):
    """Return (bytes, unit_count or None). MSB nibble 0xF selects the
    exponent-multiplier form, whose unit count is omitted."""
    if msb == 0x0F:
        return (1 << (lsb >> 2)) * ((lsb & 3) * 2 + 1), None
    units = (msb << 8) | lsb
    return units * unit, units


def declared_ram(shift):
    return 0 if shift == 0 else 64 << shift


def main():
    p = argparse.ArgumentParser(
        description='Static evidence sheet for an iNES / NES 2.0 header.')
    p.add_argument('image', help='path to the NES ROM file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.image):
        p.error(f'not a file: {args.image}')
    with open(args.image, 'rb') as f:
        data = f.read()
    if len(data) < HEADER_SIZE or data[:4] != MAGIC:
        p.error(f'no iNES header (magic "NES" 0x1A, 16-byte header) at offset 0: {args.image}')

    h = data[:16]
    flags6, flags7 = h[6], h[7]
    is_nes2 = (flags7 & 0x0C) == 0x08
    size = len(data)
    limitations = []
    regions = [('header.bin', 0, 16)]
    offset = 16

    trainer = bool(flags6 & 0x04)
    battery = bool(flags6 & 0x02)
    if trainer:
        regions.append(('trainer.bin', offset, 512))
        offset += 512

    if is_nes2:
        fmt = 'nes-2.0'
        prg_bytes, prg_units = nes2_rom_area(h[4], h[9] & 0x0F, PRG_UNIT)
        chr_bytes, chr_units = nes2_rom_area(h[5], h[9] >> 4, CHR_UNIT)
        mapper = ((h[8] & 0x0F) << 8) | (flags7 & 0xF0) | (flags6 >> 4)
        submapper = h[8] >> 4
        console_type = flags7 & 0x03
        timing = h[12] & 0x03
        misc_count = h[14] & 0x03
        # Reserved bits that must be zero (byte 12 bits 2-7, byte 13
        # outside the Vs./extended console fields, byte 14 bits 2-7,
        # byte 15 bit 7).
        reserved_bad = []
        if h[12] & 0xFC:
            reserved_bad.append('byte 12 bits 2-7')
        if console_type == 1:
            pass  # whole byte 13 is Vs. fields
        elif console_type == 3:
            if h[13] & 0xF0:
                reserved_bad.append('byte 13 bits 4-7')
        elif h[13]:
            reserved_bad.append('byte 13')
        if h[14] & 0xFC:
            reserved_bad.append('byte 14 bits 2-7')
        if h[15] & 0x80:
            reserved_bad.append('byte 15 bit 7')
        if reserved_bad:
            limitations.append(
                'Reserved NES 2.0 header bits are nonzero: '
                + ', '.join(reserved_bad) + '.')
    else:
        fmt = 'ines'
        prg_units = h[4]
        chr_units = h[5]
        prg_bytes, chr_bytes = prg_units * PRG_UNIT, chr_units * CHR_UNIT
        mapper = (flags6 >> 4) | (flags7 & 0xF0)
        submapper = None
        console_type = timing = misc_count = None
        if flags7 & 0x0C:
            limitations.append(
                'Flags 7 bits 2-3 are set but not 0b10: unsupported iNES '
                'header variant.')
        if any(h[12:16]):
            limitations.append(
                'Reserved header bytes 12-15 are nonzero: mapper bits '
                'are ambiguous (dirty legacy header).')
        if prg_units == 0:
            limitations.append('PRG-ROM unit count is 0.')

    if prg_bytes == 0:
        limitations.append('PRG-ROM size is 0; a valid header needs nonzero PRG-ROM.')
    declared_end = offset + prg_bytes + chr_bytes
    if declared_end > size:
        limitations.append(
            f'Declared payload ends at byte {declared_end:,} but the file '
            f'is {size:,} bytes: truncated payload.')

    if prg_bytes:
        if prg_units is None:
            regions.append(('prg.bin', offset, prg_bytes))
            offset += prg_bytes
        else:
            for i in range(prg_units):
                regions.append((f'prg/{i:03d}.bin', offset, PRG_UNIT))
                offset += PRG_UNIT
    if chr_bytes:
        if chr_units is None:
            regions.append(('chr.bin', offset, chr_bytes))
            offset += chr_bytes
        else:
            for i in range(chr_units):
                regions.append((f'chr/{i:03d}.bin', offset, CHR_UNIT))
                offset += CHR_UNIT
    if offset < size:
        if is_nes2 and misc_count:
            regions.append(('misc-rom.bin', offset, size - offset))
        else:
            regions.append(('trailing.bin', offset, size - offset))
        offset = size

    L = []
    L.append(f'# iNES mine — {os.path.basename(args.image)}')
    L.append('')
    L.append('> Behaviour research only. Header facts only — never')
    L.append('> ROM contents, never credentials.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Size | {size:,} bytes |')
    L.append(f"| SHA-256 | `{sha256(args.image)}` |")
    L.append(f'| Format | `{fmt}` |')
    L.append(f'| Header hex | `{h.hex()}` |')
    L.append(f'| PRG-ROM | {prg_bytes:,} bytes'
             + (f' ({prg_units} x 16 KiB units)' if prg_units is not None else ' (exponent-multiplier size)') + ' |')
    L.append(f'| CHR-ROM | {chr_bytes:,} bytes'
             + (f' ({chr_units} x 8 KiB units)' if chr_units is not None else ' (exponent-multiplier size)') + ' |')
    L.append(f'| Mapper | {mapper} |')
    if submapper is not None:
        L.append(f'| Submapper | {submapper} |')
    L.append(f'| Flags 6 | `0x{flags6:02x}` |')
    L.append(f'| Flags 7 | `0x{flags7:02x}` |')
    L.append(f'| Trainer | {"yes (512 bytes)" if trainer else "no"} |')
    L.append(f'| Battery-backed RAM | {"yes" if battery else "no"} |')
    if is_nes2:
        L.append(f'| Nametable arrangement bit | {bool(flags6 & 0x01)} |')
        L.append(f'| Nametable alternative-layout bit | {bool(flags6 & 0x08)} |')
        L.append(f'| Console type | `{CONSOLE_TYPES[console_type]}` |')
        if console_type == 1:
            L.append(f'| Vs. PPU type | {h[13] & 0x0F} |')
            L.append(f'| Vs. hardware type | {h[13] >> 4} |')
        if console_type == 3:
            L.append(f'| Extended console type | {h[13] & 0x0F} |')
        L.append(f'| CPU/PPU timing | `{TIMINGS[timing]}` |')
        L.append(f'| PRG-RAM | {declared_ram(h[10] & 0x0F):,} bytes |')
        L.append(f'| PRG-NVRAM | {declared_ram(h[10] >> 4):,} bytes |')
        L.append(f'| CHR-RAM | {declared_ram(h[11] & 0x0F):,} bytes |')
        L.append(f'| CHR-NVRAM | {declared_ram(h[11] >> 4):,} bytes |')
        L.append(f'| Miscellaneous ROM count | {misc_count} |')
        L.append(f'| Default expansion device | {h[15] & 0x7F} |')
    else:
        L.append(f'| Mirroring | `{classic_mirroring(flags6)}` |')
    L.append('')
    L.append('## Regions')
    L.append('')
    L.append('| Region | Offset | Length |')
    L.append('|---|---|---|')
    for name, off, ln in regions:
        L.append(f'| `{name}` | {off:,} | {ln:,} |')
    L.append('')
    L.append('## Limitations')
    L.append('')
    if limitations:
        for lim in limitations:
            L.append(f'- {lim}')
    else:
        L.append('- None. Header and declared payload are internally consistent.')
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
