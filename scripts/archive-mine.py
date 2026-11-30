#!/usr/bin/env python3
"""archive-mine — static evidence sheet for a container: zip, tar, deb, ar.

Lists the members with sizes, totals, and the largest members. No
contents are extracted or printed — inventory only.

Behaviour research only. Static analysis of a file you own or are
authorized to examine.

Usage:
    python3 scripts/archive-mine.py package.deb
    python3 scripts/archive-mine.py bundle.zip --top 20

Prerequisites: Python 3.8+. `ar` on PATH for .deb/.ar; tarfile/zipfile
are standard library. Exit 0 = sheet written.
"""
import argparse
import hashlib
import os
import subprocess
import sys
import tarfile
import zipfile


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def zip_members(path):
    with zipfile.ZipFile(path) as z:
        return [(i.filename, i.file_size) for i in z.infolist()]


def tar_members(path):
    with tarfile.open(path) as t:
        return [(m.name, m.size) for m in t.getmembers() if m.isfile()]


def ar_members(path):
    # `ar tv` gives mode, uid/gid, size, date, time, year, name.
    r = subprocess.run(['ar', 'tv', path], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f'ar failed on {path}: {r.stderr.strip()}')
    out = []
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 8:
            try:
                out.append((parts[-1], int(parts[2])))
            except ValueError:
                continue
    if not out:
        raise RuntimeError(f'ar tv returned no members for {path}')
    return out


def main():
    p = argparse.ArgumentParser(description='Inventory sheet for zip/tar/deb/ar containers.')
    p.add_argument('archive', help='path to the container file')
    p.add_argument('--top', type=int, default=10, help='largest members to list (default: 10)')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.archive):
        p.error(f'not a file: {args.archive}')
    ext = os.path.splitext(args.archive)[1].lower()
    with open(args.archive, 'rb') as f:
        magic = f.read(8)
    try:
        if magic[:2] == b'PK':
            kind, members = 'ZIP', zip_members(args.archive)
        elif magic[:5] == b'ustar' or tarfile.is_tarfile(args.archive):
            kind, members = 'TAR', tar_members(args.archive)
        elif magic[:8] == b'!<arch>\n':
            kind, members = 'AR (.deb/.a)', ar_members(args.archive)
        else:
            p.error(f'unknown container (extension {ext or "none"}, magic {magic[:4]!r})')
    except (zipfile.BadZipFile, tarfile.TarError, RuntimeError) as e:
        p.error(str(e))

    total = sum(s for _, s in members)
    biggest = sorted(members, key=lambda t: -t[1])[:args.top]
    L = [f'# Archive mine — {os.path.basename(args.archive)}', '']
    L.append('> Behaviour research only. Inventory only — no contents are')
    L.append('> extracted or printed.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Format | {kind} |')
    L.append(f'| Members | {len(members):,} |')
    L.append(f'| Total member size | {total:,} bytes |')
    L.append(f'| File size | {os.path.getsize(args.archive):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.archive)}` |')
    L.append('')
    if biggest:
        L.append(f'## Largest members (top {len(biggest)})')
        L.append('')
        L.append('| Member | Size |')
        L.append('|---|---|')
        for name, size in biggest:
            L.append(f'| `{name}` | {size:,} |')
        L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(members)} members)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
