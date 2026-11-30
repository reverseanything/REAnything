#!/usr/bin/env python3
"""vsix-mine — VS Code .vsix package reader.

Reads a VS Code extension package (.vsix, a ZIP) without installing it
or running its code, and reports the identity from both manifests
(extension.vsixmanifest and extension/package.json), the engine range,
activation events, contributed commands/views, extension dependencies,
entry points, assets, signature presence, and the ZIP contents with
SHA-256 for code-like members.

Behaviour research only. Inventory of an extension you own or are
authorized to examine. No extension code is executed.

Format (VS Code extension packaging, verified against REA 7.0.0's
``inspect-vsix-package`` on the same fixture):
  A .vsix is a ZIP. The root carries ``extension.vsixmanifest``
  (XML: PackageManifest > Metadata > Identity: Id, Version,
  Publisher; DisplayName; Description; Tags; Properties) and an
  ``extension/`` folder carrying ``package.json`` (name, publisher,
  version, engines.vscode, activationEvents, contributes, main,
  browser, extensionDependencies, extensionPack, capabilities,
  enabledApiProposals).
  Identity agreement: the vsixmanifest Id ``<publisher>.<name>``
  is compared with ``<package_json.publisher>.<package_json.name>``;
  the version and the engine range are compared the same way, and
  every disagreement is listed, never hidden.
  Signature presence: a ``.p7s`` member, or a ``Signature`` element
  in the manifest.
  ZIP contents: every entry with uncompressed/compressed size and a
  kind (vsixmanifest, package_json, javascript, typescript,
  native addon, wasm, shell script, nested archive, other) plus a
  SHA-256 for code-like members up to 1 MiB; entries whose name
  escapes the package (``..`` or absolute) are flagged as traversal.

Verified targets: the hand-built fixture
``/tmp/test-sample-1.2.3.vsix`` (``examples/make-test-vsix.py`` —
vsixmanifest + package.json + extension.js + filler + README) —
identity, engine, activation events, contributes, commands, assets
and contents all match REA 7.0.0's output on the same file,
including the Id disagreement (``test.sample`` vs
``testpub.sample``).

Usage:
    python3 scripts/vsix-mine.py extension.vsix
    python3 scripts/vsix-mine.py extension.vsix --out sheet.md

Prerequisites: Python 3.8+ (standard library only).
Exit 0 = sheet written.
"""
import argparse
import hashlib
import json
import os
import sys
import zipfile
import xml.etree.ElementTree as ET

MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_ZIP_ENTRIES = 4096
MAX_MEMBER_BYTES = 1024 * 1024

CODE_EXTS = ('.js', '.mjs', '.cjs', '.ts', '.node', '.wasm', '.sh',
             '.py', '.ps1', '.bat', '.cmd', '.dll', '.so', '.dylib',
             '.exe', '.zip', '.vsix', '.tar', '.tgz')


class VsixError(Exception):
    pass


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def _kind(name):
    low = name.lower()
    if low == 'extension.vsixmanifest':
        return 'vsixmanifest'
    if low.endswith('package.json'):
        return 'package_json'
    if low.endswith(('.js', '.mjs', '.cjs')):
        return 'javascript'
    if low.endswith('.ts'):
        return 'typescript'
    if low.endswith('.node'):
        return 'native addon'
    if low.endswith('.wasm'):
        return 'wasm'
    if low.endswith(('.sh', '.py', '.ps1', '.bat', '.cmd')):
        return 'shell script'
    if low.endswith(('.zip', '.vsix', '.tar', '.tgz')):
        return 'nested archive'
    return 'other'


def _text(el, tag):
    if el is None:
        return None
    for child in el:
        if child.tag.split('}')[-1] == tag:
            return (child.text or '').strip() or None
    return None


def _find(el, *path):
    cur = el
    for tag in path:
        if cur is None:
            return None
        nxt = None
        for child in cur:
            if child.tag.split('}')[-1] == tag:
                nxt = child
                break
        cur = nxt
    return cur


def parse_vsix(path):
    if os.path.getsize(path) > MAX_FILE_BYTES:
        raise VsixError(f'file exceeds the supported bound {MAX_FILE_BYTES:,} bytes')
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        raise VsixError('not a ZIP file')
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_ENTRIES:
            raise VsixError(f'ZIP entry count exceeds the supported bound {MAX_ZIP_ENTRIES}')
        names = {i.filename for i in infos}
        out = {'bytes': os.path.getsize(path), 'sha256': sha256(path),
               'manifest': None, 'package_json': None, 'anomalies': [],
               'contents': [], 'signatures': {'p7s': False, 'manifest': False}}
        # Signature presence.
        out['signatures']['p7s'] = any(n.lower().endswith('.p7s') for n in names)
        # Contents inventory.
        for info in infos:
            name = info.filename
            traverses = name.startswith(('/', '\\')) or '..' in name.split('/')
            entry = {'name': name, 'path': name,
                     'uncompressed_size': info.file_size,
                     'compressed_size': info.compress_size,
                     'encrypted': bool(info.flag_bits & 0x1),
                     'kind': _kind(name), 'traverses': traverses,
                     'sha256': None}
            if traverses:
                out['anomalies'].append(f'entry "{name}" escapes the package directory')
            if name.lower().endswith(CODE_EXTS) and info.file_size <= MAX_MEMBER_BYTES:
                try:
                    entry['sha256'] = hashlib.sha256(zf.read(name)).hexdigest()
                except Exception as e:  # corrupt member
                    out['anomalies'].append(f'entry "{name}" unreadable: {e}')
            out['contents'].append(entry)
        # extension.vsixmanifest (XML).
        if 'extension.vsixmanifest' in names:
            try:
                root = ET.fromstring(zf.read('extension.vsixmanifest'))
            except ET.ParseError as e:
                out['anomalies'].append(f'extension.vsixmanifest is not valid XML: {e}')
                root = None
            if root is not None:
                meta = _find(root, 'Metadata')
                ident = _find(meta, 'Identity') if meta is not None else None
                props = _find(meta, 'Properties') if meta is not None else None
                prop_map = {}
                if props is not None:
                    for prop in props:
                        if prop.tag.split('}')[-1] == 'Property':
                            prop_map[prop.get('Id')] = (prop.get('Value') or '').strip()
                out['manifest'] = {
                    'id': ident.get('Id') if ident is not None else None,
                    'version': ident.get('Version') if ident is not None else None,
                    'publisher': ident.get('Publisher') if ident is not None else None,
                    'target_platform': ident.get('TargetPlatform') if ident is not None else None,
                    'display_name': _text(meta, 'DisplayName'),
                    'description': _text(meta, 'Description'),
                    'tags': _text(meta, 'Tags'),
                    'engine': prop_map.get('Engine'),
                    'assets': prop_map,
                }
                out['signatures']['manifest'] = any(
                    child.tag.split('}')[-1] == 'Signature' for child in root)
        else:
            out['anomalies'].append('extension.vsixmanifest missing')
        # extension/package.json.
        if 'extension/package.json' in names:
            try:
                out['package_json'] = json.loads(
                    zf.read('extension/package.json').decode('utf-8'))
            except (ValueError, UnicodeDecodeError) as e:
                out['anomalies'].append(f'extension/package.json is not valid JSON: {e}')
        else:
            out['anomalies'].append('extension/package.json missing')
    return out


def _disagreements(m, p):
    """Compare the two manifests; returns a list of {field, vsixmanifest, package_json}."""
    if not m or not p:
        return []
    rows = []
    vsix_id = m.get('id')
    pkg_id = f"{p.get('publisher')}.{p.get('name')}" if p.get('publisher') and p.get('name') else None
    if vsix_id and pkg_id and vsix_id != pkg_id:
        rows.append({'field': 'id', 'vsixmanifest': vsix_id, 'package_json': pkg_id})
    if m.get('version') and p.get('version') and m['version'] != p['version']:
        rows.append({'field': 'version', 'vsixmanifest': m['version'],
                     'package_json': p['version']})
    engine_m = m.get('engine')
    engine_p = (p.get('engines') or {}).get('vscode')
    if engine_m and engine_p and engine_m != engine_p:
        rows.append({'field': 'engine', 'vsixmanifest': engine_m,
                     'package_json': engine_p})
    return rows


def main():
    p = argparse.ArgumentParser(description='VS Code .vsix package reader (never installs, never runs code).')
    p.add_argument('vsix', help='path to the .vsix file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.vsix):
        p.error(f'not a file: {args.vsix}')
    try:
        r = parse_vsix(args.vsix)
    except VsixError as e:
        p.error(str(e))

    m = r['manifest'] or {}
    pj = r['package_json'] or {}
    disagreements = _disagreements(m, pj)
    contributes = pj.get('contributes') or {}
    commands = contributes.get('commands') or []
    main_entry = pj.get('main')
    browser_entry = pj.get('browser')

    L = [f'# vsix mine — {os.path.basename(args.vsix)}', '']
    L.append('> Behaviour research only. Inventory of an extension you')
    L.append('> own or are authorized to examine. No extension code is')
    L.append('> executed and nothing is installed.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f"| Size | {r['bytes']:,} bytes |")
    L.append(f"| SHA-256 | `{r['sha256']}` |")
    L.append(f"| Identity (vsixmanifest) | `{m.get('id') or '—'}` {m.get('version') or ''} by `{m.get('publisher') or '—'}` |")
    L.append(f"| Identity (package.json) | `{pj.get('publisher') or '—'}.{pj.get('name') or '—'}` {pj.get('version') or ''} |")
    L.append(f"| Display name | {m.get('display_name') or '—'} |")
    L.append(f"| Description | {m.get('description') or '—'} |")
    L.append(f"| Target platform | {m.get('target_platform') or '—'} |")
    L.append(f"| Engine | vsixmanifest `{m.get('engine') or '—'}` / package.json `{((pj.get('engines') or {}).get('vscode')) or '—'}` |")
    L.append(f"| Main entry | `{main_entry or '—'}` |")
    L.append(f"| Browser entry | `{browser_entry or '—'}` |")
    L.append(f"| Activation events | {len(pj.get('activationEvents') or [])} |")
    L.append(f"| Commands contributed | {len(commands)} |")
    L.append(f"| Signature (.p7s) | {'present' if r['signatures']['p7s'] else 'absent'} |")
    L.append(f"| Signature (manifest) | {'present' if r['signatures']['manifest'] else 'absent'} |")
    L.append(f"| ZIP entries | {len(r['contents'])} |")
    L.append(f"| Anomalies | {len(r['anomalies'])} |")
    L.append('')
    if disagreements:
        L.append('## Identity disagreements')
        L.append('')
        L.append('| Field | vsixmanifest | package.json |')
        L.append('|---|---|---|')
        for d in disagreements:
            L.append(f"| {d['field']} | `{d['vsixmanifest']}` | `{d['package_json']}` |")
        L.append('')
    events = pj.get('activationEvents') or []
    if events:
        L.append('## Activation events')
        L.append('')
        for ev in events:
            L.append(f'- `{ev}`')
        L.append('')
    if contributes:
        L.append('## Contributes')
        L.append('')
        L.append('| Key | Count |')
        L.append('|---|---|')
        for key in sorted(contributes):
            v = contributes[key]
            count = len(v) if isinstance(v, (list, dict)) else 1
            L.append(f"| `{key}` | {count} |")
        L.append('')
    if commands:
        L.append('## Commands')
        L.append('')
        L.append('| Command | Title |')
        L.append('|---|---|')
        for c in commands:
            if isinstance(c, dict):
                L.append(f"| `{c.get('command') or '—'}` | {c.get('title') or '—'} |")
        L.append('')
    for field in ('extensionDependencies', 'extensionPack'):
        deps = pj.get(field) or []
        if deps:
            L.append(f"## {field}")
            L.append('')
            for d in deps:
                L.append(f'- `{d}`')
            L.append('')
    caps = pj.get('capabilities') or {}
    if caps:
        L.append('## Capabilities')
        L.append('')
        for k, v in sorted(caps.items()):
            L.append(f'- `{k}`: {v}')
        L.append('')
    proposals = pj.get('enabledApiProposals') or []
    if proposals:
        L.append(f"Enabled API proposals: {', '.join(f'`{x}`' for x in proposals)}")
        L.append('')
    L.append('## Contents')
    L.append('')
    L.append('| Entry | Kind | Size | Compressed | SHA-256 | Traverses |')
    L.append('|---|---|---|---|---|---|')
    for e in r['contents']:
        L.append(f"| `{e['name']}` | {e['kind']} | {e['uncompressed_size']} | "
                 f"{e['compressed_size']} | {('`' + e['sha256'][:16] + '…`') if e['sha256'] else '—'} | "
                 f"{'YES' if e['traverses'] else 'no'} |")
    L.append('')
    if r['anomalies']:
        L.append('## Anomalies')
        L.append('')
        for a in r['anomalies']:
            L.append(f'- {a}')
        L.append('')
    L.append('## Limitations')
    L.append('')
    L.append('- Extension signatures are checked for presence only; they')
    L.append('  are not validated against any certificate.')
    L.append('- Entry SHA-256 is computed only for code-like members up')
    L.append('  to 1 MiB; larger members are listed without a hash.')
    L.append('- The extension is never installed or executed.')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f"sheet written to {args.out} ({len(r['contents'])} entries, "
              f"{len(commands)} command(s))")
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
