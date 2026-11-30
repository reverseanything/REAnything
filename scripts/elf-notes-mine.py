#!/usr/bin/env python3
"""elf-notes-mine.py — ELF notes / debug-link / unwind evidence sheet.

Reads an ELF binary with readelf and reports the note sections
(build ID, ABI tags), the `.gnu_debuglink` target (a separate
debug file is never opened or read), and the unwind sections
(`.eh_frame`, `.eh_frame_hdr`). Counts and names only.

Verified on /bin/ls (GNU/Linux, build ID present).

Behaviour research only. Note names and section facts only —
never code, never contents, never credentials.
"""
import argparse
import hashlib
import os
import re
import subprocess
import sys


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
        description='Static evidence sheet for ELF notes, debug-link, unwind.')
    p.add_argument('binary', help='path to the ELF binary')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.binary):
        p.error(f'not a file: {args.binary}')
    if not open(args.binary, 'rb').read(4).startswith(b'\x7fELF'):
        p.error(f'not an ELF binary: {args.binary}')

    notes = run(['readelf', '-n', args.binary])
    build_id = None
    abi = None
    note_types = []
    for line in notes.splitlines():
        m = re.search(r'Build ID:\s*([0-9a-f]+)', line)
        if m:
            build_id = m.group(1)
        m = re.search(r'OS:\s*(\S+),\s*ABI:\s*(\S+)', line)
        if m:
            abi = f'{m.group(1)} ABI {m.group(2)}'
        m = re.search(r'Displaying notes found in:\s*(\S+)', line)
        if m:
            note_types.append(m.group(1))

    sections = run(['readelf', '-S', args.binary])
    debuglink = None
    m = re.search(r'\.gnu_debuglink\b.*', sections)
    if '.gnu_debuglink' in sections:
        dump = run(['readelf', '-x', '.gnu_debuglink', args.binary])
        strings = re.findall(r'[\x20-\x7e]{3,}', dump)
        # The debuglink section holds a filename + CRC; the filename
        # is the longest printable string that looks like a file name.
        cands = [s for s in strings if '.' in s and '/' not in s]
        debuglink = cands[0] if cands else '(present, name unreadable)'
    eh_frame = '.eh_frame' in sections
    eh_frame_hdr = '.eh_frame_hdr' in sections

    L = []
    L.append(f'# ELF notes mine — {os.path.basename(args.binary)}')
    L.append('')
    L.append('> Behaviour research only. Note names and section facts')
    L.append('> only — never code, never contents.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Size | {os.path.getsize(args.binary):,} bytes |')
    L.append(f"| SHA-256 | `{sha256(args.binary)}` |")
    if build_id:
        L.append(f'| Build ID | `{build_id}` |')
    if abi:
        L.append(f'| ABI note | `{abi}` |')
    L.append(f'| Note sections | {len(note_types)} |')
    L.append(f"| .gnu_debuglink | `{debuglink or 'absent'}` |")
    L.append(f"| .eh_frame | {'present' if eh_frame else 'absent'} |")
    L.append(f"| .eh_frame_hdr | {'present' if eh_frame_hdr else 'absent'} |")
    L.append('')
    if note_types:
        L.append('## Note sections')
        L.append('')
        for n in note_types:
            L.append(f'- `{n}`')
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
