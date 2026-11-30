#!/usr/bin/env python3
"""Generic static miner for any binary or package file.

Produces an evidence sheet (Markdown) with structure-level facts only:
file type, size, hash, string statistics, and *counts* of matches per
user-supplied keyword group. It never dumps verbatim strings into the
sheet — string-pool findings in reports must be paraphrased, never quoted.

Usage:
    python3 scripts/static-mine.py target.bin --keywords login,session,export
    python3 scripts/static-mine.py app.apk --keyword-file keywords.txt --out sheet.md

keywords.txt format: one group per line, `group: word1, word2`:
    auth: login, session, token
    export: share, pdf, drive

Prerequisites: `file` and `strings` (binutils) on PATH.
"""
import argparse
import hashlib
import math
import os
import subprocess
import sys


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f'{" ".join(cmd)} failed: {r.stderr.strip()}')
    return r.stdout


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def entropy(path, n=1 << 20):
    with open(path, 'rb') as f:
        data = f.read(n)
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    ent = 0.0
    for c in freq:
        if c:
            p = c / len(data)
            ent -= p * math.log2(p)
    return round(ent, 2)


def parse_keywords(args):
    groups = {}
    if args.keywords:
        for word in args.keywords.split(','):
            word = word.strip()
            if word:
                groups.setdefault('keywords', []).append(word)
    if args.keyword_file:
        with open(args.keyword_file) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                if ':' in line:
                    name, words = line.split(':', 1)
                    groups[name.strip()] = [w.strip() for w in words.split(',') if w.strip()]
                else:
                    groups.setdefault('keywords', []).append(line)
    return groups


def main():
    p = argparse.ArgumentParser(
        description='Static evidence sheet for any binary (counts, not verbatim strings).')
    p.add_argument('target', help='file to mine')
    p.add_argument('--keywords', help='comma-separated keywords to count')
    p.add_argument('--keyword-file', help='file with "group: word1, word2" lines')
    p.add_argument('--min-len', type=int, default=4, help='minimum string length (default: 4)')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    target = args.target
    if not os.path.isfile(target):
        p.error(f'not a file: {target}')
    groups = parse_keywords(args)

    file_type = run(['file', '-b', target]).strip()
    size = os.path.getsize(target)
    digest = sha256(target)
    ent = entropy(target)

    strings_out = run(['strings', '-n', str(args.min_len), target])
    lines = strings_out.splitlines()
    total = len(lines)
    lowered = [s.lower() for s in lines]

    counts = {}
    for name, words in groups.items():
        hits = {}
        for w in words:
            wl = w.lower()
            hits[w] = sum(1 for s in lowered if wl in s)
        counts[name] = hits

    avg_len = round(sum(len(s) for s in lines) / total, 1) if total else 0
    longest = max((len(s) for s in lines), default=0)

    sheet = []
    sheet.append(f'# Static mine — {os.path.basename(target)}')
    sheet.append('')
    sheet.append('> Behaviour research only. String-pool findings in reports must be')
    sheet.append('> paraphrased patterns, never verbatim text from the target.')
    sheet.append('')
    sheet.append('| Field | Value |')
    sheet.append('|---|---|')
    sheet.append(f'| File type | `{file_type}` |')
    sheet.append(f'| Size | {size} bytes |')
    sheet.append(f'| SHA-256 | `{digest}` |')
    sheet.append(f'| Entropy (first 1 MB) | {ent} / 8.0 |')
    sheet.append(f'| Strings (len >= {args.min_len}) | {total} |')
    sheet.append(f'| Avg string length | {avg_len} |')
    sheet.append(f'| Longest string | {longest} chars |')
    sheet.append('')
    if counts:
        sheet.append('## Keyword-group hits (counts only, [STRINGS])')
        sheet.append('')
        sheet.append('| Group | Keyword | Matches |')
        sheet.append('|---|---|---|')
        for name, hits in counts.items():
            for word, n in hits.items():
                sheet.append(f'| {name} | {word} | {n} |')
        sheet.append('')
    sheet.append('## Evidence tags used')
    sheet.append('')
    sheet.append('- `[STRINGS]` — counts above; run `strings` + `grep` yourself for')
    sheet.append('  the matching lines, then paraphrase before reporting.')
    sheet.append('- `[ASSET]` — file type / size / hash above.')
    text = '\n'.join(sheet) + '\n'

    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({total} strings, {len(groups)} keyword groups)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
