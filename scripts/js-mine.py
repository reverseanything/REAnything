#!/usr/bin/env python3
"""js-mine — static evidence sheet for a JavaScript bundle or module.

Counts what a bundle is made of: lines, minification signal (average line
length), function/arrow/import/export/require counts, and whether a
source map is referenced. Plus size, hash, and string counts. No code is
printed — counts only.

Behaviour research only. Static analysis of a file you own or are
authorized to examine.

Usage:
    python3 scripts/js-mine.py bundle.js
    python3 scripts/js-mine.py app.mjs --keywords login,session

Prerequisites: Python 3.8+, `strings` (binutils) on PATH.
Exit 0 = sheet written.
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


def count(pattern, text):
    return len(re.findall(pattern, text))


def main():
    p = argparse.ArgumentParser(description='Static evidence sheet for a JavaScript bundle/module.')
    p.add_argument('js', help='path to the .js/.mjs/.cjs file')
    p.add_argument('--keywords', help='comma-separated keywords to count')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.js):
        p.error(f'not a file: {args.js}')
    with open(args.js, 'r', encoding='utf-8', errors='replace') as f:
        text = f.read()
    lines = text.splitlines()
    non_empty = [ln for ln in lines if ln.strip()]
    avg_len = round(sum(len(ln) for ln in non_empty) / max(len(non_empty), 1), 1)
    stats = {
        'lines': len(lines),
        'non-empty lines': len(non_empty),
        'average line length': avg_len,
        'minified?': 'likely (avg line > 500 chars)' if avg_len > 500 else 'no',
        'function keywords': count(r'\bfunction\b', text),
        'arrow functions (=>)': count(r'=>', text),
        'import statements': count(r'^\s*import\b', text, ) + count(r'\bimport\s*\(', text),
        'export statements': count(r'^\s*export\b', text),
        'require() calls': count(r'\brequire\s*\(', text),
        'sourceMappingURL': 'yes' if 'sourceMappingURL' in text else 'no',
    }
    r = subprocess.run(['strings', '-n', '4', args.js], capture_output=True, text=True)
    pool = r.stdout.splitlines()
    keywords = [w.strip() for w in (args.keywords or '').split(',') if w.strip()]
    lowered = [s.lower() for s in pool]
    hits = {w: sum(1 for s in lowered if w.lower() in s) for w in keywords}

    L = [f'# JS mine — {os.path.basename(args.js)}', '']
    L.append('> Behaviour research only. Static analysis of a file you own or')
    L.append('> are authorized to examine.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Size | {os.path.getsize(args.js):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.js)}` |')
    L.append(f'| Strings (len >= 4) | {len(pool):,} |')
    for k, v in stats.items():
        L.append(f'| {k} | {v} |')
    L.append('')
    if hits:
        L.append('## Keyword hits (counts only, [STRINGS])')
        L.append('')
        L.append('| Keyword | Matches |')
        L.append('|---|---|')
        for w, n in hits.items():
            L.append(f'| {w} | {n} |')
        L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(lines)} lines, {len(pool)} strings)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
