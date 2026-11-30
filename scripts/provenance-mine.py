#!/usr/bin/env python3
"""provenance-mine.py — SLSA build provenance attestation evidence sheet.

Parses an in-toto Statement carrying SLSA provenance (v1
`https://slsa.dev/provenance/v1`, or v0.2 with a `materials` array).
Reports the builder id, material counts by URI scheme and digest
algorithm, subject counts by digest algorithm, and the SLSA level when
the attestation states one. Subject digest values are content hashes
of the built artifacts — they are listed as inventory, the same way
this repo lists file SHA-256s.

Counts/structure only — never build parameters, never credentials.

Verified on a hand-built valid SLSA v1 attestation (1 builder,
3 materials, 2 subjects, level SLSA_LEVEL_3).

Behaviour research only. Static analysis of an attestation you own or
are authorized to examine.

Usage:
    python3 scripts/provenance-mine.py provenance.json
    python3 scripts/provenance-mine.py provenance.json --out sheet.md

Prerequisites: Python 3.8+ (stdlib only). Exit 0 = sheet written,
exit 2 = not an SLSA provenance attestation.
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


def scheme(uri):
    if not uri:
        return '(none)'
    parsed = urlparse(uri)
    return parsed.scheme or '(none)'


def find_level(pred):
    for path in (
        lambda d: d.get('metadata', {}).get('slsaLevel'),
        lambda d: d.get('slsaLevel'),
        lambda d: d.get('buildDefinition', {}).get('externalParameters', {}).get('slsaLevel'),
        lambda d: d.get('metadata', {}).get('slsa_level'),
    ):
        try:
            v = path(pred)
        except AttributeError:
            continue
        if v:
            return v
    return None


def main():
    p = argparse.ArgumentParser(
        description='Static evidence sheet for an SLSA provenance attestation (JSON).')
    p.add_argument('attestation', help='path to the provenance .json file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.attestation):
        p.error(f'not a file: {args.attestation}')
    try:
        with open(args.attestation) as f:
            doc = json.load(f)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        p.error(f'not valid JSON: {e}')
    if doc.get('_type') != 'https://in-toto.io/Statement/v1':
        p.error('not an in-toto Statement (missing _type)')
    pred_type = doc.get('predicateType', '')
    if pred_type not in ('https://slsa.dev/provenance/v1',
                         'https://slsa.dev/provenance/v0.2'):
        p.error(f'not SLSA provenance (predicateType={pred_type!r})')
    pred = doc.get('predicate', {}) or {}

    subjects = doc.get('subject', []) or []
    if pred_type.endswith('/v1'):
        bd = pred.get('buildDefinition', {}) or {}
        materials = bd.get('resolvedDependencies', []) or []
        run = pred.get('runDetails', {}) or {}
        builder = (run.get('builder', {}) or {}).get('id', '(none)')
        build_type = bd.get('buildType', '(none)')
    else:  # v0.2
        materials = pred.get('materials', []) or []
        builder = (pred.get('builder', {}) or {}).get('id', '(none)')
        build_type = pred.get('buildType', '(none)')
    level = find_level(pred)

    mat_schemes = Counter(scheme(m.get('uri', '')) for m in materials)
    mat_digests = Counter()
    for m in materials:
        for alg in (m.get('digest', {}) or {}):
            mat_digests[alg] += 1
    subj_digests = Counter()
    for s in subjects:
        for alg in (s.get('digest', {}) or {}):
            subj_digests[alg] += 1

    L = []
    L.append(f'# SLSA provenance mine — {os.path.basename(args.attestation)}')
    L.append('')
    L.append('> Behaviour research only. Attestation inventory only —')
    L.append('> never build parameters, never credentials.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Size | {os.path.getsize(args.attestation):,} bytes |')
    L.append(f"| SHA-256 | `{sha256(args.attestation)}` |")
    L.append(f'| Predicate type | `{pred_type}` |')
    L.append(f'| Build type | `{build_type}` |')
    L.append(f'| Builder id | `{builder}` |')
    L.append(f'| SLSA level | `{level}` |' if level else '| SLSA level | (not stated) |')
    L.append(f'| Materials | {len(materials)} |')
    L.append(f'| Subjects | {len(subjects)} |')
    L.append('')
    if mat_schemes:
        L.append('## Materials by URI scheme [LAYOUT]')
        L.append('')
        for k, v in sorted(mat_schemes.items()):
            L.append(f'- `{k}`: {v}')
        L.append('')
    if mat_digests:
        L.append('## Material digest algorithms')
        L.append('')
        for k, v in sorted(mat_digests.items()):
            L.append(f'- `{k}`: {v}')
        L.append('')
    if subj_digests:
        L.append('## Subject digest algorithms')
        L.append('')
        for k, v in sorted(subj_digests.items()):
            L.append(f'- `{k}`: {v}')
        L.append('')
    if subjects:
        L.append('## Subjects')
        L.append('')
        L.append('| Name | Digests |')
        L.append('|---|---|')
        for s in subjects[:30]:
            dig = ', '.join(f"{a}: `{d}`" for a, d in (s.get('digest', {}) or {}).items())
            L.append(f"| `{s.get('name', '(none)')}` | {dig or '(none)'} |")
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
