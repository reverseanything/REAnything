#!/usr/bin/env python3
"""go-mine.py — Go binary build-info evidence sheet.

Reads the ``.go.buildinfo`` blob the Go linker embeds in every Go
binary (ELF, PE, Mach-O — the blob is format-agnostic) and reports
the Go version, the main module, the dependency list, and the build
settings. No Go toolchain is needed: the blob is parsed directly.

Blob layout (from Go's own ``debug/buildinfo`` source, Go 1.27):
  32-byte header:
    [0:14]  magic ``\\xff Go buildinf:``
    [14]    pointer size (pre-1.18 pointer format only)
    [15]    flags — bit 0: endianness, bit 1 (0x2): inline format
    [16:32] version/modinfo pointers (pre-1.18 only)
  Inline format (Go >= 1.18, flags & 0x2):
    two varint-length-prefixed strings follow the header:
    the Go version string, then the modinfo string. The modinfo
    string is framed by 16-byte sentinels (infoStart/infoEnd)
    that are stripped before parsing.
  The modinfo text is the ``go version -m`` body: ``path``, ``mod``,
  ``dep`` and ``build`` lines (tab-separated).

Behaviour research only. Module paths, versions, and build
settings only — never code, never contents, never credentials.
A binary built before Go 1.18 uses the pointer format; this
miner reports that and stops instead of guessing.
"""
import argparse
import hashlib
import os
import re
import sys

MAGIC = b'\xff Go buildinf:'
HEADER_SIZE = 32
FLAGS_VERSION_INL = 0x2

VERSION_RE = re.compile(r'^go\d+\.\d+(\.\d+)?')


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def read_uvarint(data, off):
    """Read a Go varint (Uvarint) at off; returns (value, bytes used)."""
    result = 0
    shift = 0
    i = off
    while i < len(data) and i - off < 10:
        b = data[i]
        i += 1
        result |= (b & 0x7F) << shift
        if b < 0x80:
            return result, i - off
        shift += 7
    raise ValueError('bad varint')


def find_buildinfo(data):
    """Return the offset of the buildinfo magic, or None."""
    return data.find(MAGIC)


def parse_modinfo(text):
    """Parse the go version -m body into (path, mods, deps, settings)."""
    path = ''
    mods = []
    deps = []
    settings = []
    for line in text.split('\n'):
        if not line.strip():
            continue
        parts = line.split('\t')
        if len(parts) < 2:
            continue
        kind = parts[0]
        if kind == 'path' and len(parts) >= 2:
            path = parts[1]
        elif kind == 'mod' and len(parts) >= 3:
            mods.append((parts[1], parts[2]))
        elif kind == 'dep' and len(parts) >= 3:
            deps.append((parts[1], parts[2]))
        elif kind == 'build' and len(parts) >= 2:
            settings.append(parts[1])
    return path, mods, deps, settings


def main():
    p = argparse.ArgumentParser(
        description='Static evidence sheet for a Go binary (buildinfo).')
    p.add_argument('binary', help='path to the Go binary')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.binary):
        p.error(f'not a file: {args.binary}')
    with open(args.binary, 'rb') as f:
        data = f.read()

    off = find_buildinfo(data)
    if off < 0:
        p.error(f'no Go buildinfo blob found (not a Go binary?): {args.binary}')
    if off + HEADER_SIZE > len(data):
        p.error('buildinfo header truncated')

    header = data[off:off + HEADER_SIZE]
    flags = header[15]
    inline = bool(flags & FLAGS_VERSION_INL)
    if not inline:
        L = []
        L.append(f'# Go mine — {os.path.basename(args.binary)}')
        L.append('')
        L.append('> Behaviour research only. Module paths, versions, and')
        L.append('> build settings only — never code, never contents.')
        L.append('')
        L.append('| Field | Value |')
        L.append('|---|---|')
        L.append(f'| Size | {len(data):,} bytes |')
        L.append(f"| SHA-256 | `{sha256(args.binary)}` |")
        L.append('| Go buildinfo | present (pre-1.18 pointer format) |')
        L.append('')
        L.append('The binary predates Go 1.18: its version and module')
        L.append('strings live behind pointers in the header, and this')
        L.append('miner does not resolve them. Use `go version -m` on')
        L.append('a machine with Go installed for this binary.')
        L.append('')
        out = '\n'.join(L)
        if args.out:
            with open(args.out, 'w') as f:
                f.write(out)
            print(f'wrote {args.out}')
        else:
            print(out)
        return 0

    try:
        vlen, n = read_uvarint(data, off + HEADER_SIZE)
        vstart = off + HEADER_SIZE + n
        vers = data[vstart:vstart + vlen].decode('utf-8', 'replace')
        mstart = vstart + vlen
        mlen, n2 = read_uvarint(data, mstart)
        mtext = data[mstart + n2:mstart + n2 + mlen].decode('utf-8', 'replace')
    except (ValueError, IndexError):
        p.error('buildinfo strings are malformed')

    if not VERSION_RE.match(vers):
        p.error(f'buildinfo version string is not a Go version: {vers!r}')

    # Strip the 16-byte infoStart/infoEnd sentinels when present.
    if len(mtext) >= 33 and mtext[-17] == '\n':
        mtext = mtext[16:len(mtext) - 16]

    path, mods, deps, settings = parse_modinfo(mtext)

    L = []
    L.append(f'# Go mine — {os.path.basename(args.binary)}')
    L.append('')
    L.append('> Behaviour research only. Module paths, versions, and')
    L.append('> build settings only — never code, never contents.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Size | {len(data):,} bytes |')
    L.append(f"| SHA-256 | `{sha256(args.binary)}` |")
    L.append(f'| Go version | `{vers}` |')
    L.append(f'| Main module | `{path or "(none)"}` |')
    L.append(f'| Modules | {len(mods)} |')
    L.append(f'| Dependencies | {len(deps)} |')
    L.append(f'| Build settings | {len(settings)} |')
    L.append('')
    if mods:
        L.append('## Modules')
        L.append('')
        L.append('| Module | Version |')
        L.append('|---|---|')
        for mod, ver in mods:
            L.append(f'| `{mod}` | `{ver}` |')
        L.append('')
    if deps:
        L.append('## Dependencies (top 30)')
        L.append('')
        L.append('| Module | Version |')
        L.append('|---|---|')
        for mod, ver in deps[:30]:
            L.append(f'| `{mod}` | `{ver}` |')
        if len(deps) > 30:
            L.append(f'')
            L.append(f'({len(deps) - 30} more not shown)')
        L.append('')
    if settings:
        L.append('## Build settings')
        L.append('')
        L.append('| Setting |')
        L.append('|---|')
        for s in settings:
            L.append(f'| `{s}` |')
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
