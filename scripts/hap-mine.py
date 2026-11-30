#!/usr/bin/env python3
"""hap-mine.py — HarmonyOS .hap package evidence sheet.

A .hap is a ZIP containing a `config.json` at the root plus the module
entry (same zip+manifest shape as the IPA miner's Payload/Info.plist
approach). Parses `config.json` for the package (bundle) name, version,
module/entry info (module name, type, device types, main element,
abilities), and inventories the package members by directory.

Ability names and entry paths are identifiers and are listed as
inventory. Counts only — no file contents are printed.

Verified on a hand-built synthetic .hap (bundle com.example.demoapp,
version 1.1.0 code 2, module entry/entry, 2 abilities, 5 members).

Behaviour research only. Static analysis of a package you own or are
authorized to examine.

Usage:
    python3 scripts/hap-mine.py app.hap
    python3 scripts/hap-mine.py app.hap --out sheet.md

Prerequisites: Python 3.8+ (stdlib only). Exit 0 = sheet written,
exit 2 = not a .hap (not a ZIP, or no config.json).
"""
import argparse
import hashlib
import json
import os
import sys
import zipfile
from collections import Counter


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(
        description='Static evidence sheet for a HarmonyOS .hap package (counts only).')
    p.add_argument('hap', help='path to the .hap file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.hap):
        p.error(f'not a file: {args.hap}')
    if not zipfile.is_zipfile(args.hap):
        p.error(f'not a ZIP/.hap: {args.hap}')
    try:
        with zipfile.ZipFile(args.hap) as z:
            names = z.namelist()
            if 'config.json' not in names:
                p.error('no config.json at the root of this .hap')
            config_raw = z.read('config.json')
            members = [(i.filename, i.file_size) for i in z.infolist()]
    except zipfile.BadZipFile as e:
        p.error(f'cannot unzip {args.hap}: {e}')
    try:
        config = json.loads(config_raw.decode('utf-8'))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        p.error(f'config.json is not valid JSON: {e}')
    if not isinstance(config, dict) or 'app' not in config or 'module' not in config:
        p.error('config.json lacks app/module sections — not a HarmonyOS .hap')

    app = config.get('app', {}) or {}
    module = config.get('module', {}) or {}
    version = app.get('version', {}) or {}
    api = app.get('apiVersion', {}) or {}
    abilities = module.get('abilities', []) or []
    device_types = module.get('deviceTypes', []) or []

    total = sum(s for _, s in members)
    by_dir = Counter()
    for name, _ in members:
        top = name.split('/')[0] if '/' in name else '(root)'
        by_dir[top] += 1
    biggest = sorted(members, key=lambda t: -t[1])[:10]

    L = []
    L.append(f'# HAP mine — {os.path.basename(args.hap)}')
    L.append('')
    L.append('> Behaviour research only. Package inventory only —')
    L.append('> no file contents are extracted or printed.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Size | {os.path.getsize(args.hap):,} bytes |')
    L.append(f"| SHA-256 | `{sha256(args.hap)}` |")
    L.append(f"| Bundle name | `{app.get('bundleName', '(none)')}` |")
    L.append(f"| Vendor | `{app.get('vendor', '(none)')}` |")
    L.append(f"| Version | `{version.get('name', '(none)')}` (code {version.get('code', '(none)')}) |")
    L.append(f"| API version | compatible {api.get('compatible', '(none)')}, target {api.get('target', '(none)')}, {api.get('releaseType', '(none)')} |")
    L.append(f"| Module | `{module.get('name', '(none)')}` ({module.get('type', '(none)')}) |")
    L.append(f"| Main element | `{module.get('mainElement', '(none)')}` |")
    L.append(f"| Module entry | `{module.get('srcEntry', '(none)')}` |")
    L.append(f"| Device types | {', '.join(f'`{d}`' for d in device_types) or '(none)'} |")
    L.append(f'| Abilities | {len(abilities)} |')
    L.append(f'| Members | {len(members)} |')
    L.append(f'| Total member size | {total:,} bytes |')
    L.append('')
    if abilities:
        L.append('## Abilities [LAYOUT]')
        L.append('')
        L.append('| Name | Entry | Exported |')
        L.append('|---|---|---|')
        for a in abilities:
            L.append(f"| `{a.get('name', '(none)')}` | `{a.get('srcEntry', '(none)')}` | "
                     f"{'yes' if a.get('exported') else 'no'} |")
        L.append('')
    if by_dir:
        L.append('## Members by top-level directory [ASSET]')
        L.append('')
        for k, v in sorted(by_dir.items()):
            L.append(f'- `{k}`: {v}')
        L.append('')
    if biggest:
        L.append('## Largest members (top 10)')
        L.append('')
        L.append('| Member | Size |')
        L.append('|---|---|')
        for name, size in biggest:
            L.append(f'| `{name}` | {size:,} |')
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
