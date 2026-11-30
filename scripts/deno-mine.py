#!/usr/bin/env python3
"""deno-mine — Deno standalone executable (`deno compile`) inventory.

Locates the `.note.sui` ELF note in a `deno compile` output and
inventories it: the baked metadata (entry point, baked argv,
permission counts, preload/require modules), the specifier /
redirect / remote-module tables, and the virtual filesystem entries
(names, offsets, lengths). Names, counts and sizes only — never
embedded source, never permission host lists verbatim.

Container layout (Deno v2.9.8, cli/standalone/binary.rs +
cli/lib/standalone/binary.rs):
  ELF: the runtime gains two sections, `.sui.phdrs` and
  `.note.sui`. The note header is namesz=4, descsz, type
  0x53554901, name "SUI". Its description is the binary data
  section, framed by libsui as [u16 length=8]["d3n0l4nd"] and then:
    "d3n0l4nd"                     MAGIC_BYTES (8 bytes)
    u64 metadata_len + metadata    JSON (entrypoint_key, argv,
                                   permissions, workspace_resolver, ...)
    u64 npm_snapshot_len + bytes   (0 when no npm snapshot)
    u32 specifier count, then per entry: u32 string length +
      string + u32 SpecifierId
    u32 redirect count, then per entry: u32 from-id + u32 to-id
    u32 remote-module count, then per entry: u8 media type
      (0 js, 1 jsx, 2 mjs, 3 cjs, 4 ts, 5 mts, 6 cts, 7 dts,
      8 dmts, 9 dcts, 10 tsx, 11 json, ...), u32 data length +
      data, u8 flags (bit0 transpiled, bit1 source map,
      bit2 CJS analysis, bit3 valid UTF-8), then one u32-length
      blob per set flag, in that order
    u64 vfs_headers_len + headers  JSON list of VFS entries:
      {"File": {"n": name, "o": [offset, length],
      "u": valid-utf8, "t": timestamp}} (directories appear
      as their own entry kind)
    u64 vfs_file_data_len + bytes  the concatenated VFS file data
    "d3n0l4nd"                     trailing MAGIC_BYTES
  All integers little-endian. The parse is accepted only when the
  trailing magic lands exactly at the end of the note description.

Behaviour research only. Inventory of a binary you own or are
authorized to examine.

Usage:
    python3 scripts/deno-mine.py hello-deno

Prerequisites: Python 3.8+. Exit 0 = sheet written.

Verified target: a real standalone built with the Deno v2.9.8
installed under ~/workspace/app-venture/tools/deno/
(`deno compile`), tools/re-method-fixtures/deno/hello-deno.
"""
import argparse
import hashlib
import json
import os
import struct
import sys

MAGIC = b'd3n0l4nd'
NOTE_NAME = b'SUI'

MEDIA_TYPES = {
    0: 'js', 1: 'jsx', 2: 'mjs', 3: 'cjs', 4: 'ts', 5: 'mts', 6: 'cts',
    7: 'dts', 8: 'dmts', 9: 'dcts', 10: 'tsx', 11: 'json', 12: 'jsonc',
    13: 'json5', 14: 'markdown', 15: 'wasm', 16: 'css', 17: 'html',
    18: 'sourcemap', 19: 'sql', 20: 'unknown',
}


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


def find_sui_note(data):
    """Find the SUI note; return (desc, note_off, desc_off, note_type, how)."""
    sections = parse_elf_sections(data)
    if '.note.sui' in sections:
        off, _size = sections['.note.sui']
        note = parse_note_at(data, off)
        if note and note[0] == NOTE_NAME:
            _name, desc, desc_off = note
            typ, = struct.unpack_from('<I', data, off + 8)
            return desc, off, desc_off, typ, 'section .note.sui'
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
                _name, desc, desc_off = note
                if _name == NOTE_NAME:
                    typ, = struct.unpack_from('<I', data, pos + 8)
                    return desc, pos, desc_off, typ, 'PT_NOTE segment'
                namesz, descsz, _typ = struct.unpack_from('<III', data, pos)
                pos += 12 + align4(namesz) + align4(descsz)
    return None, None, None, None, None


class Cursor:
    def __init__(self, buf, base=0):
        self.buf = buf
        self.pos = 0
        self.base = base

    def _need(self, n):
        if self.pos + n > len(self.buf):
            raise ValueError(
                f'read of {n} bytes at note offset {self.base + self.pos} '
                f'overruns note description ({len(self.buf)} bytes)')

    def u8(self):
        self._need(1)
        v = self.buf[self.pos]
        self.pos += 1
        return v

    def u16(self):
        self._need(2)
        v, = struct.unpack_from('<H', self.buf, self.pos)
        self.pos += 2
        return v

    def u32(self):
        self._need(4)
        v, = struct.unpack_from('<I', self.buf, self.pos)
        self.pos += 4
        return v

    def u64(self):
        self._need(8)
        v, = struct.unpack_from('<Q', self.buf, self.pos)
        self.pos += 8
        return v

    def take(self, n):
        self._need(n)
        v = self.buf[self.pos:self.pos + n]
        self.pos += n
        return v

    def expect(self, magic, what):
        got = self.take(len(magic))
        if got != magic:
            raise ValueError(
                f'expected {what} {magic!r} at note offset '
                f'{self.base + self.pos - len(magic)}, got {got!r}')


def parse_desc(desc, desc_file_off):
    c = Cursor(desc, desc_file_off)
    prefix_len = c.u16()
    if prefix_len != len(MAGIC):
        raise ValueError(f'libsui magic prefix length {prefix_len}, expected 8')
    c.expect(MAGIC, 'libsui magic')
    c.expect(MAGIC, 'section magic')
    meta_len = c.u64()
    meta_raw = c.take(meta_len)
    try:
        meta = json.loads(meta_raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ValueError(f'metadata JSON does not parse: {e}')
    npm_len = c.u64()
    c.take(npm_len)
    spec_count = c.u32()
    specifiers = []
    for _ in range(spec_count):
        n = c.u32()
        specifiers.append(c.take(n).decode('utf-8', 'replace'))
        c.u32()  # SpecifierId
    redir_count = c.u32()
    for _ in range(redir_count):
        c.u32()
        c.u32()
    remote_count = c.u32()
    remotes = []
    for _ in range(remote_count):
        media = c.u8()
        data_len = c.u32()
        c.take(data_len)
        flags = c.u8()
        for bit in (0, 1, 2):
            if flags & (1 << bit):
                c.take(c.u32())
        remotes.append((media, data_len))
    vfs_headers_len = c.u64()
    vfs_raw = c.take(vfs_headers_len)
    try:
        vfs_entries = json.loads(vfs_raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ValueError(f'VFS headers JSON does not parse: {e}')
    vfs_data_len = c.u64()
    c.take(vfs_data_len)
    c.expect(MAGIC, 'trailing magic')
    if c.pos != len(desc):
        raise ValueError(
            f'parse ended at note offset {c.pos} of {len(desc)} bytes')
    return {
        'metadata': meta,
        'npm_snapshot_len': npm_len,
        'specifiers': specifiers,
        'redirect_count': redir_count,
        'remotes': remotes,
        'vfs_entries': vfs_entries,
        'vfs_data_len': vfs_data_len,
    }


def perm_summary(perms):
    """Counts per permission list; values are never reported verbatim."""
    out = []
    for key in sorted(perms):
        v = perms[key]
        if isinstance(v, list):
            out.append((key, f'{len(v)} entries'))
        elif v is None:
            out.append((key, 'unset'))
        else:
            out.append((key, str(v)))
    return out


def main():
    p = argparse.ArgumentParser(
        description='Deno standalone executable (`deno compile`) inventory.')
    p.add_argument('target', help='path to the deno compile output binary')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.target):
        p.error(f'not a file: {args.target}')
    with open(args.target, 'rb') as f:
        data = f.read()

    desc, note_off, desc_off, note_type, how = find_sui_note(data)
    if desc is None:
        p.error(f'no SUI note found in {args.target}')
    try:
        info = parse_desc(desc, desc_off)
    except ValueError as e:
        p.error(str(e))

    meta = info['metadata']
    files = []
    dirs = 0
    other_kinds = 0
    for entry in info['vfs_entries']:
        if 'File' in entry:
            f = entry['File']
            off, length = f.get('o', [None, None])
            files.append((f.get('n', '?'), off, length,
                          f.get('u'), f.get('t')))
        elif 'Dir' in entry:
            dirs += 1
        else:
            other_kinds += 1

    L = [f'# Deno mine — {os.path.basename(args.target)}', '']
    L.append('> Behaviour research only. Inventory of a `deno compile`')
    L.append('> standalone binary you own or are authorized to examine.')
    L.append('> Names, counts and sizes only — never embedded source,')
    L.append('> never permission values verbatim.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Note source | {how} |')
    L.append(f'| Note file offset | {note_off:,} |')
    L.append(f'| Note description offset | {desc_off:,} |')
    L.append(f'| Note type | 0x{note_type:08x} |')
    L.append(f'| Note description size | {len(desc):,} bytes |')
    L.append(f'| Entrypoint | `{meta.get("entrypoint_key", "?")}` |')
    if meta.get('app_name'):
        L.append(f'| App name | `{meta["app_name"]}` |')
    L.append(f'| Baked argv entries | {len(meta.get("argv", []))} |')
    L.append(f'| Seed set | {"yes" if meta.get("seed") is not None else "no"} |')
    L.append(f'| Code cache key set | {"yes" if meta.get("code_cache_key") is not None else "no"} |')
    L.append(f'| Preload modules | {len(meta.get("preload_modules", []))} |')
    L.append(f'| Require modules | {len(meta.get("require_modules", []))} |')
    L.append(f'| Node modules mode | {meta.get("node_modules") if meta.get("node_modules") is not None else "none"} |')
    L.append(f'| npm snapshot size | {info["npm_snapshot_len"]:,} bytes |')
    L.append(f'| Specifiers | {len(info["specifiers"])} |')
    L.append(f'| Redirects | {info["redirect_count"]} |')
    L.append(f'| Remote modules | {len(info["remotes"])} ({sum(n for _m, n in info["remotes"]):,} bytes) |')
    L.append(f'| VFS files | {len(files)} |')
    L.append(f'| VFS directories | {dirs} |')
    if other_kinds:
        L.append(f'| VFS other entries | {other_kinds} |')
    L.append(f'| VFS file data size | {info["vfs_data_len"]:,} bytes |')
    L.append(f'| File size | {os.path.getsize(args.target):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.target)}` |')
    L.append('')
    perms = meta.get('permissions', {})
    if perms:
        L.append('## Baked permissions (counts only)')
        L.append('')
        L.append('| Permission | Value |')
        L.append('|---|---|')
        for key, val in perm_summary(perms):
            L.append(f'| {key} | {val} |')
        L.append('')
    if info['specifiers']:
        L.append('## Specifiers')
        L.append('')
        for s in info['specifiers']:
            L.append(f'- `{s}`')
        L.append('')
    if info['remotes']:
        L.append('## Remote modules')
        L.append('')
        L.append('| Media type | Data size (bytes) |')
        L.append('|---|---|')
        for media, size in info['remotes']:
            L.append(f'| {MEDIA_TYPES.get(media, f"unknown({media})")} | {size:,} |')
        L.append('')
    if files:
        L.append('## VFS files (names, offsets, sizes)')
        L.append('')
        L.append('| Path | Offset in VFS data | Size (bytes) | UTF-8 |')
        L.append('|---|---|---|---|')
        for name, off, length, utf8, _ts in files:
            L.append(f'| `{name}` | {off:,} | {length:,} | {utf8} |')
        L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(files)} VFS files)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
