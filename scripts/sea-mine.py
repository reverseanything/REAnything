#!/usr/bin/env python3
"""sea-mine — Node.js single-executable application (SEA) inventory.

Locates the injected SEA blob in a Node.js standalone executable (or
reads a sea-prep.blob directly) and inventories it: the embedded main
script path and size, the V8 code cache if present, bundled asset
names and sizes, and the exec argv count. Names and sizes only —
never the embedded script or asset contents.

Container layout (Node.js v26.13.1, src/node_sea.h + src/node_sea.cc):
  ELF: the blob is injected as an ELF note named "NODE_SEA_BLOB"
  (section ".note.node.sea"); the fuse string
  "NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:0" in the plain
  node binary is flipped to ":1" once a blob is injected.
  Blob: u32 magic 0x0143da20, u32 flags, u8 exec_argv_extension
  (0 none, 1 env, 2 cli), u8 main_code_format (0 CommonJS, 1 ESM);
  then size_t-prefixed (u64 LE length + bytes) string views: the
  main code path, the main code (or snapshot when the snapshot flag
  is set), an optional code cache, an optional asset table
  (u64 count, then size_t-prefixed key + size_t-prefixed value per
  asset), and optional exec argv (u64 count, then size_t-prefixed
  strings). Flags: 1<<0 disable SEA warning, 1<<1 snapshot,
  1<<2 code cache, 1<<3 assets, 1<<4 exec argv, 1<<5 VFS,
  1<<6 VFS archive (stored under the asset key "node:sea:vfs.zip").

Behaviour research only. Inventory of a binary you own or are
authorized to examine.

Usage:
    python3 scripts/sea-mine.py hello-sea
    python3 scripts/sea-mine.py sea-prep.blob

Prerequisites: Python 3.8+. Exit 0 = sheet written.

Verified target: a real SEA built with the Node.js v26.13.1
installed under ~/workspace/app-venture/tools/node/
(`node --build-sea`), tools/re-method-fixtures/sea/hello-sea.
"""
import argparse
import hashlib
import os
import struct
import sys

MAGIC = 0x0143DA20
FUSE = b'NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:'
NOTE_NAME = b'NODE_SEA_BLOB'

FLAG_NAMES = (
    (1 << 0, 'disable_experimental_sea_warning'),
    (1 << 1, 'use_snapshot'),
    (1 << 2, 'use_code_cache'),
    (1 << 3, 'include_assets'),
    (1 << 4, 'include_exec_argv'),
    (1 << 5, 'enable_vfs'),
    (1 << 6, 'vfs_archive'),
)

EXEC_ARGV_EXT = {0: 'none', 1: 'env', 2: 'cli'}
MAIN_FORMAT = {0: 'commonjs', 1: 'module'}


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def align4(n):
    return (n + 3) & ~3


def parse_elf_sections(data):
    """Return {name: (file_offset, size)} for ELF64 section headers."""
    if len(data) < 64 or data[:4] != b'\x7fELF' or data[4] != 2:
        return {}
    e_shoff, = struct.unpack_from('<Q', data, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', data, 0x3A)
    if e_shoff == 0 or e_shnum == 0 or e_shentsize < 64:
        return {}
    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if off + 64 > len(data):
            break
        name, _typ, _flags, _addr, offset, size = struct.unpack_from(
            '<IIQQQQ', data, off)
        sections.append((name, offset, size))
    if e_shstrndx >= len(sections):
        return {}
    strtab_off = sections[e_shstrndx][1]
    out = {}
    for name_off, offset, size in sections:
        end = data.index(b'\x00', strtab_off + name_off)
        out[data[strtab_off + name_off:end].decode('utf-8', 'replace')] = (
            offset, size)
    return out


def parse_note_at(data, off):
    """Parse one ELF note at file offset; return (name, desc, desc_off)."""
    if off + 12 > len(data):
        return None
    namesz, descsz, _typ = struct.unpack_from('<III', data, off)
    if namesz > 4096 or descsz > len(data):
        return None
    name = data[off + 12:off + 12 + namesz].rstrip(b'\x00')
    desc_off = off + 12 + align4(namesz)
    return name, data[desc_off:desc_off + descsz], desc_off


def find_sea_note(data):
    """Find the NODE_SEA_BLOB note; return (blob, note_off, desc_off, how)."""
    sections = parse_elf_sections(data)
    if '.note.node.sea' in sections:
        off, _size = sections['.note.node.sea']
        note = parse_note_at(data, off)
        if note and note[0] == NOTE_NAME:
            return note[1], off, note[2], 'section .note.node.sea'
    # Fallback: walk PT_NOTE program headers (ELF64).
    if len(data) >= 64 and data[:4] == b'\x7fELF' and data[4] == 2:
        e_phoff, = struct.unpack_from('<Q', data, 0x20)
        e_phentsize, e_phnum = struct.unpack_from('<HH', data, 0x36)
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + 56 > len(data):
                break
            p_type, _flags, p_offset, _vaddr, _paddr, p_filesz = struct.unpack_from(
                '<IIQQQQ', data, off)
            if p_type != 4:  # PT_NOTE
                continue
            pos = p_offset
            end = p_offset + p_filesz
            while pos + 12 <= end:
                note = parse_note_at(data, pos)
                if note is None:
                    break
                _name, desc, _desc_off = note
                if _name == NOTE_NAME:
                    return desc, pos, _desc_off, 'PT_NOTE segment'
                namesz, descsz, _typ = struct.unpack_from('<III', data, pos)
                pos += 12 + align4(namesz) + align4(descsz)
    return None, None, None, None


class BlobReader:
    def __init__(self, blob):
        self.blob = blob
        self.pos = 0

    def u32(self):
        v, = struct.unpack_from('<I', self.blob, self.pos)
        self.pos += 4
        return v

    def u8(self):
        v = self.blob[self.pos]
        self.pos += 1
        return v

    def u64(self):
        v, = struct.unpack_from('<Q', self.blob, self.pos)
        self.pos += 8
        return v

    def strview(self):
        n = self.u64()
        if self.pos + n > len(self.blob):
            raise ValueError(f'string view length {n} overruns blob')
        v = self.blob[self.pos:self.pos + n]
        self.pos += n
        return v


def parse_blob(blob):
    r = BlobReader(blob)
    magic = r.u32()
    if magic != MAGIC:
        raise ValueError(f'bad SEA magic 0x{magic:08x}, expected 0x{MAGIC:08x}')
    flags = r.u32()
    ext = r.u8()
    fmt = r.u8()
    code_path = r.strview().decode('utf-8', 'replace')
    code = r.strview()
    code_cache = None
    if flags & (1 << 2):
        code_cache = r.strview()
    assets = []
    if flags & (1 << 3):
        count = r.u64()
        for _ in range(count):
            key = r.strview().decode('utf-8', 'replace')
            value = r.strview()
            assets.append((key, len(value)))
    exec_argv = []
    if flags & (1 << 4):
        count = r.u64()
        for _ in range(count):
            exec_argv.append(r.strview())
    if r.pos != len(blob):
        raise ValueError(
            f'blob parse ended at {r.pos} of {len(blob)} bytes')
    return {
        'flags': flags,
        'exec_argv_extension': ext,
        'main_format': fmt,
        'code_path': code_path,
        'code_size': len(code),
        'code_cache_size': None if code_cache is None else len(code_cache),
        'assets': assets,
        'exec_argv_count': len(exec_argv),
    }


def main():
    p = argparse.ArgumentParser(
        description='Node.js single-executable application (SEA) inventory.')
    p.add_argument('target', help='path to the SEA executable or sea-prep.blob')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.target):
        p.error(f'not a file: {args.target}')
    with open(args.target, 'rb') as f:
        data = f.read()

    fuse_hits = []
    start = 0
    while True:
        i = data.find(FUSE, start)
        if i < 0:
            break
        state = data[i + len(FUSE):i + len(FUSE) + 1]
        fuse_hits.append((i, state.decode('ascii', 'replace')))
        start = i + 1

    if len(data) >= 4 and struct.unpack_from('<I', data, 0)[0] == MAGIC:
        blob, note_off, how = data, 0, 'raw sea-prep.blob (magic at offset 0)'
    else:
        blob, note_off, _desc_off, how = find_sea_note(data)
        if blob is None:
            p.error(f'no NODE_SEA_BLOB note found in {args.target}')
    try:
        info = parse_blob(blob)
    except ValueError as e:
        p.error(str(e))

    flag_names = [n for bit, n in FLAG_NAMES if info['flags'] & bit]
    unknown_flags = info['flags'] & ~sum(bit for bit, _ in FLAG_NAMES)

    L = [f'# SEA mine — {os.path.basename(args.target)}', '']
    L.append('> Behaviour research only. Inventory of a Node.js single')
    L.append('> executable application you own or are authorized to examine.')
    L.append('> Names and sizes only — never embedded script or asset contents.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Blob source | {how} |')
    if note_off is not None:
        L.append(f'| Blob file offset | {note_off:,} |')
    L.append(f'| Blob size | {len(blob):,} bytes |')
    L.append(f'| Magic | 0x{MAGIC:08x} |')
    L.append(f'| Flags | 0x{info["flags"]:x} ({", ".join(flag_names) if flag_names else "none"}) |')
    if unknown_flags:
        L.append(f'| Unknown flag bits | 0x{unknown_flags:x} |')
    L.append(f'| Exec argv extension | {EXEC_ARGV_EXT.get(info["exec_argv_extension"], info["exec_argv_extension"])} |')
    L.append(f'| Main code format | {MAIN_FORMAT.get(info["main_format"], info["main_format"])} |')
    L.append(f'| Main code path | `{info["code_path"]}` |')
    L.append(f'| Main code size | {info["code_size"]:,} bytes{" (snapshot)" if info["flags"] & (1 << 1) else ""} |')
    if info['code_cache_size'] is not None:
        L.append(f'| Code cache size | {info["code_cache_size"]:,} bytes |')
    L.append(f'| Assets | {len(info["assets"])} |')
    L.append(f'| Exec argv entries | {info["exec_argv_count"]} |')
    if fuse_hits:
        states = ', '.join(f'@{off}: {s}' for off, s in fuse_hits)
        injected = any(s == '1' for _off, s in fuse_hits)
        L.append(f'| Fuse string | {len(fuse_hits)} hit(s), {states} → {"injected" if injected else "not injected"} |')
    else:
        L.append('| Fuse string | not found |')
    L.append(f'| File size | {os.path.getsize(args.target):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.target)}` |')
    L.append('')
    if info['assets']:
        L.append('## Embedded assets (names and sizes only)')
        L.append('')
        L.append('| Asset key | Size (bytes) |')
        L.append('|---|---|')
        for key, size in sorted(info['assets']):
            L.append(f'| `{key}` | {size:,} |')
        L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(info["assets"])} assets)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
