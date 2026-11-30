#!/usr/bin/env python3
"""csharp-mine — real C# decompilation with ILSpy (ilspycmd).

Runs `ilspycmd` on a .NET assembly and reports what it recovers:
types decompiled, methods decompiled, and decompiled line count,
plus the first type and method. This goes beyond REA, which stops
at metadata + CIL — this is full source recovery.

Behaviour research only. Decompile only assemblies you own or are
authorized to examine. Counts and one signature only — never full
decompiled source in the report.

Usage:
    python3 scripts/csharp-mine.py library.dll

Prerequisites: .NET 8 SDK + ilspycmd 8.2 (`dotnet tool install -g
ilspycmd --version 8.2.0.7535`). ilspycmd 8.2 targets .NET 6, so
this wrapper sets DOTNET_ROLL_FORWARD=Major and DOTNET_ROOT for a
custom SDK location. Exit 0 = sheet written.
"""
import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

DEFAULT_DOTNET = os.path.expanduser('~/.dotnet')
DEFAULT_ILSPY = os.path.expanduser('~/.dotnet/tools/ilspycmd')


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(description='Real C# decompilation with ILSpy (ilspycmd).')
    p.add_argument('assembly', help='path to the .dll/.exe assembly')
    p.add_argument('--ilspycmd', default=os.environ.get('ILSPYCMD', DEFAULT_ILSPY),
                   help='ilspycmd binary (default: $ILSPYCMD or ~/.dotnet/tools/ilspycmd)')
    p.add_argument('--dotnet-root', default=os.environ.get('DOTNET_ROOT', DEFAULT_DOTNET),
                   help='.NET install dir (default: $DOTNET_ROOT or ~/.dotnet)')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.assembly):
        p.error(f'not a file: {args.assembly}')
    ilspycmd = args.ilspycmd if os.path.isfile(args.ilspycmd) else shutil.which('ilspycmd')
    if not ilspycmd:
        print('ilspycmd is not installed. Run: dotnet tool install -g ilspycmd --version 8.2.0.7535', file=sys.stderr)
        return 2
    env = dict(os.environ)
    env['DOTNET_ROOT'] = args.dotnet_root
    env['DOTNET_ROLL_FORWARD'] = 'Major'
    env['PATH'] = os.path.join(args.dotnet_root, 'tools') + ':' + env.get('PATH', '')
    tmp = tempfile.mkdtemp(prefix='csharp-mine-')
    try:
        r = subprocess.run([ilspycmd, args.assembly, '-o', tmp],
                           capture_output=True, text=True, env=env, timeout=900)
        cs_files = []
        for root, _dirs, files in os.walk(tmp):
            for name in files:
                if name.endswith('.cs'):
                    cs_files.append(os.path.join(root, name))
        if r.returncode != 0 or not cs_files:
            print(f'ilspycmd failed: {r.stderr.strip()[:500]}', file=sys.stderr)
            return 1
        methods, lines, first_type, first_method = 0, 0, None, None
        for path in cs_files:
            with open(path, errors='replace') as f:
                text = f.read()
            lines += len(text.splitlines())
            if first_type is None:
                m = re.search(r'^\s*(?:public\s+|internal\s+)?(?:sealed\s+|static\s+|abstract\s+)?(?:class|struct|interface|enum)\s+(\w+)', text, re.M)
                if m:
                    first_type = m.group(1)
            for line in text.splitlines():
                m = re.match(r'^\s*(?:public|private|internal|protected)\s+(?:static\s+|virtual\s+|override\s+|async\s+)?[\w<>\[\],\s]+\s+(\w+)\s*\(', line)
                if m and m.group(1) not in ('if', 'while', 'for', 'foreach', 'switch', 'catch', 'using', 'lock'):
                    methods += 1
                    if first_method is None:
                        first_method = line.strip()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    L = [f'# C# mine — {os.path.basename(args.assembly)}', '']
    L.append('> Behaviour research only. Decompiled line counts and one')
    L.append('> signature only — never full decompiled source.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Files decompiled | {len(cs_files)} |')
    L.append(f'| Methods decompiled | {methods:,} |')
    L.append(f'| Decompiled lines | {lines:,} |')
    if first_type:
        L.append(f'| First type | `{first_type}` |')
    if first_method:
        L.append(f'| First method | `{first_method}` |')
    L.append(f'| Size | {os.path.getsize(args.assembly):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.assembly)}` |')
    L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(cs_files)} files, {methods} methods)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
