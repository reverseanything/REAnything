#!/usr/bin/env python3
"""rust-mine.py — Rust binary evidence sheet.

Reads the markers a Rust toolchain leaves in an ELF binary:
the ``rustc version`` string in the ``.comment`` section and the
8-byte crate hash in the ``.rustc`` section (when present — a
stripped static build such as ripgrep's musl release has no
``.rustc`` section, only the ``.comment`` line). Also reports
the other ``.comment`` entries (mixed C toolchains) and whether
the binary is stripped.

Behaviour research only. Toolchain versions and hashes only —
never code, never contents, never credentials.
"""
import argparse
import hashlib
import os
import re
import subprocess
import sys

RUSTC_RE = re.compile(r'rustc version (\S+) \((\S+) (\S+)\)')


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else ''


def main():
    p = argparse.ArgumentParser(
        description='Static evidence sheet for a Rust binary (.comment/.rustc).')
    p.add_argument('binary', help='path to the Rust binary')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.binary):
        p.error(f'not a file: {args.binary}')
    if not open(args.binary, 'rb').read(4).startswith(b'\x7fELF'):
        p.error(f'not an ELF binary: {args.binary}')

    sections = run(['readelf', '-S', args.binary])
    has_rustc_section = '.rustc' in sections
    stripped = '.symtab' not in sections

    comment = run(['readelf', '-p', '.comment', args.binary])
    rustc = None
    others = []
    for line in comment.splitlines():
        m = re.search(r'\]\s+(.*)$', line)
        if not m:
            continue
        text = m.group(1).strip()
        if not text:
            continue
        rm = RUSTC_RE.search(text)
        if rm:
            rustc = (rm.group(1), rm.group(2), rm.group(3))
        else:
            others.append(text)

    crate_hash = None
    if has_rustc_section:
        dump = run(['readelf', '-x', '.rustc', args.binary])
        hexbytes = re.findall(r'\b([0-9a-f]{2}) [0-9a-f]{2} [0-9a-f]{2} [0-9a-f]{2}\b', dump)
        raw = re.findall(r'([0-9a-f]{8})\s', dump)
        # readelf -x prints 4 bytes per group; reassemble the raw hex.
        groups = re.findall(r'\b([0-9a-f]{8})\b', dump)
        if groups:
            crate_hash = ''.join(groups)[:16]

    if rustc is None and crate_hash is None:
        p.error(f'no rustc markers found (not a Rust binary?): {args.binary}')

    L = []
    L.append(f'# Rust mine — {os.path.basename(args.binary)}')
    L.append('')
    L.append('> Behaviour research only. Toolchain versions and hashes')
    L.append('> only — never code, never contents.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Size | {os.path.getsize(args.binary):,} bytes |')
    L.append(f"| SHA-256 | `{sha256(args.binary)}` |")
    if rustc:
        L.append(f'| rustc version | `{rustc[0]}` |')
        L.append(f'| rustc commit | `{rustc[1]}` |')
        L.append(f'| rustc date | `{rustc[2]}` |')
    else:
        L.append('| rustc version | not in .comment |')
    L.append(f"| .rustc section | {'present' if has_rustc_section else 'absent'} |")
    if crate_hash:
        L.append(f'| Crate hash | `{crate_hash}` |')
    L.append(f"| Stripped | {'yes' if stripped else 'no'} |")
    L.append('')
    if others:
        L.append('## Other .comment entries')
        L.append('')
        for o in others:
            L.append(f'- `{o}`')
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
