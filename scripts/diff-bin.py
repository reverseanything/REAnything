#!/usr/bin/env python3
"""diff-bin — what changed between two versions of ANY binary.

The generic twin of diff-apk: size and hash, entropy delta, and the
string-pool delta — how many strings appeared, how many vanished, and
how long the new ones are. Counts and lengths only, never verbatim
strings: the report tells you where to look, not what it says.

Behaviour research only. Compare two versions of a file you own or are
authorized to examine.

Usage:
    python3 scripts/diff-bin.py old.bin new.bin
    python3 scripts/diff-bin.py old.dex new.dex --out diff.md

Prerequisites: Python 3.8+, `strings` (binutils) on PATH.
Exit 0 = report written.
"""
import argparse
import hashlib
import math
import os
import subprocess
import sys


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def entropy(path):
    with open(path, 'rb') as f:
        data = f.read(1 << 20)
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    ent = 0.0
    for c in counts:
        if c:
            p = c / len(data)
            ent -= p * math.log2(p)
    return round(ent, 2)


def string_pool(path, min_len=4):
    r = subprocess.run(['strings', '-n', str(min_len), path],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f'strings failed on {path}: {r.stderr.strip()}')
    return set(r.stdout.splitlines())


def fmt(n):
    sign = '+' if n >= 0 else '-'
    return f'{sign}{abs(n):,}'


def main():
    p = argparse.ArgumentParser(description='Diff two versions of any binary: size, entropy, string-pool delta.')
    p.add_argument('old', help='older file')
    p.add_argument('new', help='newer file')
    p.add_argument('--min-len', type=int, default=4, help='minimum string length (default: 4)')
    p.add_argument('--out', help='write the Markdown report here (default: stdout)')
    args = p.parse_args()

    for f in (args.old, args.new):
        if not os.path.isfile(f):
            p.error(f'not a file: {f}')

    old_size, new_size = os.path.getsize(args.old), os.path.getsize(args.new)
    old_ent, new_ent = entropy(args.old), entropy(args.new)
    old_pool, new_pool = string_pool(args.old, args.min_len), string_pool(args.new, args.min_len)
    added = new_pool - old_pool
    removed = old_pool - new_pool
    kept = len(old_pool & new_pool)
    new_longest = max((len(s) for s in added), default=0)
    removed_longest = max((len(s) for s in removed), default=0)

    L = [f'# Binary diff — {os.path.basename(args.old)} → {os.path.basename(args.new)}', '']
    L.append(f'**Size:** {old_size:,} → {new_size:,} bytes ({fmt(new_size - old_size)}). '
             f'**Entropy:** {old_ent} → {new_ent}.')
    L.append(f'**Strings:** {len(old_pool):,} → {len(new_pool):,} '
             f'({fmt(len(new_pool) - len(old_pool))}); {len(added):,} new, '
             f'{len(removed):,} removed, {kept:,} kept.')
    L.append('')
    L.append('| Field | Old | New |')
    L.append('|---|---|---|')
    L.append(f'| File SHA-256 | `{sha256(args.old)[:16]}…` | `{sha256(args.new)[:16]}…` |')
    L.append(f'| Size | {old_size:,} | {new_size:,} |')
    L.append(f'| Entropy (first 1 MB) | {old_ent} / 8.0 | {new_ent} / 8.0 |')
    L.append(f'| Strings (unique, len >= {args.min_len}) | {len(old_pool):,} | {len(new_pool):,} |')
    L.append(f'| New strings | — | {len(added):,} (longest {new_longest} chars) |')
    L.append(f'| Removed strings | {len(removed):,} (longest {removed_longest} chars) | — |')
    L.append('')
    L.append('> Counts and lengths only — never verbatim strings. To see what a')
    L.append('> new string actually is, run `strings` + `grep` yourself on the')
    L.append('> new file, then paraphrase before reporting.')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'diff written to {args.out}')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
