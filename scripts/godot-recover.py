#!/usr/bin/env python3
"""godot-recover — full Godot project recovery with GDRE Tools.

Runs GDRE's headless --recover on a PCK (or an extracted project
directory) and reports what came back: files by extension, scripts
decompiled, functions recovered. This is beyond REA, which only
inventories a PCK — recovery returns the project, scripts included.

Verified on a round trip: a PCK created with GDRE --pck-create from
a tiny project (project.godot + main.tscn + calc.gd) recovered
project.godot, main.tscn and calc.gd with the script byte-identical.

Behaviour research only. Recover only projects you own or are
authorized to examine. Counts and names only — never source dumps.

Usage:
    python3 scripts/godot-recover.py game.pck [--bytecode 4.3.0] [--out-dir DIR]

Prerequisites: GDRE Tools (free, github.com/GDRETools/gdsdecomp).
Exit 0 = sheet written.
"""
import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

DEFAULT_GDRE = os.path.expanduser('~/workspace/app-venture/tools/gdre_tools.x86_64')


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(description='Full Godot project recovery with GDRE Tools.')
    p.add_argument('pck', help='path to the .pck file (or extracted project directory)')
    p.add_argument('--bytecode', default=None,
                   help='bytecode version, e.g. 4.3.0 (default: auto-detect)')
    p.add_argument('--gdre', default=os.environ.get('GDRE', DEFAULT_GDRE),
                   help='GDRE binary (default: $GDRE or ~/workspace/app-venture/tools/gdre_tools.x86_64)')
    p.add_argument('--out-dir', help='keep the recovered project here (default: temp dir, deleted)')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.exists(args.pck):
        p.error(f'not found: {args.pck}')
    gdre = args.gdre if os.path.isfile(args.gdre) else shutil.which('gdre_tools')
    if not gdre:
        print('GDRE Tools is not installed. Download it from github.com/GDRETools/gdsdecomp/releases', file=sys.stderr)
        return 2
    keep = bool(args.out_dir)
    outdir = args.out_dir or tempfile.mkdtemp(prefix='godot-recover-')
    try:
        cmd = [gdre, '--headless', f'--recover={os.path.abspath(args.pck)}',
               f'--output={outdir}']
        if args.bytecode:
            cmd.append(f'--bytecode={args.bytecode}')
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
        if r.returncode != 0:
            print(f'GDRE recover failed: {(r.stdout + r.stderr).strip()[-500:]}', file=sys.stderr)
            return 1
        exts, gd_files, funcs, project = {}, [], 0, None
        for root, _dirs, files in os.walk(outdir):
            for name in files:
                if name == 'gdre_export.log':
                    continue
                ext = os.path.splitext(name)[1].lower() or '(none)'
                exts[ext] = exts.get(ext, 0) + 1
                path = os.path.join(root, name)
                if name == 'project.godot':
                    with open(path, errors='replace') as f:
                        m = re.search(r'config/name="([^"]+)"', f.read())
                        project = m.group(1) if m else None
                if name.endswith('.gd'):
                    gd_files.append(path)
                    with open(path, errors='replace') as f:
                        funcs += len(re.findall(r'^func\s+\w+\s*\(', f.read(), re.M))
    finally:
        if not keep:
            shutil.rmtree(outdir, ignore_errors=True)

    L = [f'# Godot recover — {os.path.basename(args.pck)}', '']
    L.append('> Behaviour research only. Inventory of a recovered project')
    L.append('> — counts and names only, never source dumps.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    if project:
        L.append(f'| Project | {project} |')
    L.append(f'| Files recovered | {sum(exts.values()):,} |')
    L.append(f'| Scripts decompiled | {len(gd_files)} |')
    L.append(f'| Functions recovered | {funcs:,} |')
    L.append(f'| Size | {os.path.getsize(args.pck):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.pck)}` |')
    L.append('')
    if exts:
        L.append('## Files by extension [DEC-TARGET]')
        L.append('')
        L.append('| Extension | Files |')
        L.append('|---|---|')
        for ext, n in sorted(exts.items(), key=lambda kv: -kv[1])[:15]:
            L.append(f'| {ext} | {n:,} |')
        L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({sum(exts.values())} files recovered)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
