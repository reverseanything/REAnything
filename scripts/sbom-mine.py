#!/usr/bin/env python3
"""sbom-mine.py — CycloneDX SBOM evidence sheet.

Parses a CycloneDX SBOM (JSON) and reports the component
inventory: counts by type and ecosystem, license ids, and the
dependency edges. The SBOM itself is a manifest of components,
so names and versions are the evidence — the same as a package
inventory.

Verified on a spec-valid hand-built CycloneDX 1.6 file
(3 components, 2 license ids).

Behaviour research only. Component inventory only — never
contents, never credentials.
"""
import argparse
import hashlib
import json
import os
import sys
from collections import Counter
from urllib.parse import urlparse


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def ecosystem(purl):
    if not purl:
        return '(none)'
    if purl.startswith('pkg:'):
        rest = purl[4:]
        return rest.split('/')[0].split('@')[0]
    return '(none)'


def main():
    p = argparse.ArgumentParser(
        description='Static evidence sheet for a CycloneDX SBOM (JSON).')
    p.add_argument('sbom', help='path to the .json SBOM file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.sbom):
        p.error(f'not a file: {args.sbom}')
    try:
        with open(args.sbom) as f:
            doc = json.load(f)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        p.error(f'not valid JSON: {e}')
    if doc.get('bomFormat') != 'CycloneDX':
        p.error('not a CycloneDX SBOM (missing bomFormat)')

    components = doc.get('components', [])
    deps = doc.get('dependencies', [])
    meta = doc.get('metadata', {}).get('component', {})

    by_type = Counter(c.get('type', '(none)') for c in components)
    by_eco = Counter(ecosystem(c.get('purl', '')) for c in components)
    licenses = Counter()
    for c in components:
        for lic in c.get('licenses', []):
            lic = lic.get('license', {})
            if lic.get('id'):
                licenses[lic['id']] += 1
            elif lic.get('name'):
                licenses[lic['name']] += 1
    edges = sum(len(d.get('dependsOn', [])) for d in deps)

    L = []
    L.append(f'# SBOM mine — {os.path.basename(args.sbom)}')
    L.append('')
    L.append('> Behaviour research only. Component inventory only —')
    L.append('> never contents, never credentials.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Size | {os.path.getsize(args.sbom):,} bytes |')
    L.append(f"| SHA-256 | `{sha256(args.sbom)}` |")
    L.append(f"| Spec version | `{doc.get('specVersion', '(none)')}` |")
    L.append(f"| Root component | `{meta.get('name', '(none)')} {meta.get('version', '')}` |")
    L.append(f'| Components | {len(components)} |')
    L.append(f'| Dependency edges | {edges} |')
    L.append('')
    if by_type:
        L.append('## Components by type')
        L.append('')
        for k, v in sorted(by_type.items()):
            L.append(f'- `{k}`: {v}')
        L.append('')
    if by_eco:
        L.append('## Components by ecosystem')
        L.append('')
        for k, v in sorted(by_eco.items()):
            L.append(f'- `{k}`: {v}')
        L.append('')
    if licenses:
        L.append('## Licenses')
        L.append('')
        for k, v in sorted(licenses.items()):
            L.append(f'- `{k}`: {v}')
        L.append('')
    if components:
        L.append('## Components (top 30)')
        L.append('')
        L.append('| Name | Version | Type |')
        L.append('|---|---|---|')
        for c in components[:30]:
            L.append(f"| `{c.get('name', '(none)')}` | `{c.get('version', '')}` | `{c.get('type', '')}` |")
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
