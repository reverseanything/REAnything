#!/usr/bin/env python3
"""make-test-macho-funcstarts.py — build a minimal valid 64-bit Mach-O
carrying LC_FUNCTION_STARTS and LC_DATA_IN_CODE.

Hand-assembled with the standard library only: no macOS toolchain
exists on this VM, so the file is built byte by byte from the
documented layouts (mach_header_64, segment_command_64,
linkedit_data_command, data_in_code_entry) and the linker's ULEB128
delta list. This is the test fixture for scripts/macho-mine.py.

Layout (ARM64, MH_EXECUTE):
- __TEXT segment, vmaddr 0x100000000, fileoff 0, one __text section
  (addr 0x100000000, size 0x200, file offset 0x200).
- __LINKEDIT segment, vmaddr 0x100004000, fileoff 0x400.
- LC_FUNCTION_STARTS at file offset 0x400, ULEB128 deltas
  0x10, 0x30, 0x80, 0x40, then the zero terminator — 4 starts:
  0x100000010, 0x100000040, 0x1000000c0, 0x100000100.
  (First delta is added to the __TEXT vmaddr, as documented.)
- LC_DATA_IN_CODE at file offset 0x408, 2 entries of 8 bytes:
  offset 0x48, length 16, kind JUMP_TABLE16 (owner: start 1);
  offset 0xc8, length 8, kind DICE_KIND_DATA (owner: start 2).
  (Entry offset is a delta from the mach_header address, which is
  the __TEXT vmaddr here because __TEXT maps file offset 0.)

Usage:
    python3 examples/make-test-macho-funcstarts.py [output-file]
"""
import struct
import sys

TEXT_VMADDR = 0x100000000
LINKEDIT_VMADDR = 0x100004000
LINKEDIT_FILEOFF = 0x400
TEXT_SECT_OFF = 0x200
TEXT_SECT_SIZE = 0x200

# ULEB128 deltas: 0x10, 0x30, 0x80 (two bytes: 0x80 0x01), 0x40, 0x00 end.
FUNCSTARTS = bytes([0x10, 0x30, 0x80, 0x01, 0x40, 0x00])
# data_in_code_entry: offset u32, length u16, kind u16.
# kind 3 = JUMP_TABLE16, kind 1 = DICE_KIND_DATA.
DATA_IN_CODE = struct.pack('<IHH', 0x48, 16, 3) + struct.pack('<IHH', 0xC8, 8, 1)


def segment_64(segname, vmaddr, vmsize, fileoff, filesize, maxprot, initprot,
               sections, flags=0):
    body = struct.pack('<16sQQQQiiII', segname, vmaddr, vmsize, fileoff,
                       filesize, maxprot, initprot, len(sections), flags)
    for sectname, addr, size, offset, align, sflags in sections:
        body += struct.pack('<16s16sQQIIIIIIII', sectname, segname, addr,
                            size, offset, align, 0, 0, sflags, 0, 0, 0)
    return struct.pack('<II', 0x19, len(body) + 8) + body


def linkedit_data(cmd, dataoff, datasize):
    return struct.pack('<IIII', cmd, 16, dataoff, datasize)


def build():
    text_seg = segment_64(b'__TEXT\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00',
                          TEXT_VMADDR, 0x4000, 0, 0x4000, 5, 5,
                          [(b'__text\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00',
                            TEXT_VMADDR, TEXT_SECT_SIZE, TEXT_SECT_OFF, 2,
                            0x80000400)])
    linkedit_seg = segment_64(
        b'__LINKEDIT\x00\x00\x00\x00\x00\x00',
        LINKEDIT_VMADDR, 0x1000, LINKEDIT_FILEOFF, 0x1000, 1, 1, [])
    funcstarts_off = LINKEDIT_FILEOFF
    dataincode_off = LINKEDIT_FILEOFF + len(FUNCSTARTS)
    funcstarts_cmd = linkedit_data(0x26, funcstarts_off, len(FUNCSTARTS))
    dataincode_cmd = linkedit_data(0x29, dataincode_off, len(DATA_IN_CODE))
    cmds = text_seg + linkedit_seg + funcstarts_cmd + dataincode_cmd
    header = struct.pack('<IiiIIIII', 0xFEEDFACF, 0x0100000C, 0, 2, 4,
                         len(cmds), 0, 0)
    blob = header + cmds
    blob += b'\x00' * (TEXT_SECT_OFF - len(blob))       # pad to __text
    blob += b'\x00' * TEXT_SECT_SIZE                    # __text bytes (zeros)
    blob += b'\x00' * (LINKEDIT_FILEOFF - len(blob))    # pad to __LINKEDIT
    blob += FUNCSTARTS + DATA_IN_CODE
    blob += b'\x00' * (LINKEDIT_FILEOFF + 0x1000 - len(blob))
    return blob


if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '/tmp/test-macho-funcstarts'
    data = build()
    with open(out, 'wb') as f:
        f.write(data)
    print(f'wrote {out} ({len(data)} bytes)')
