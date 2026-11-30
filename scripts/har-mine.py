#!/usr/bin/env python3
"""har-mine — HTTP Archive inventory.

Reads a recorded .har file (from a browser export or the
live-intercept workflow) and reports hosts, methods, statuses,
content types, total bytes and the slowest request. Own traffic
only — never a capture you are not authorized to examine.

Behaviour research only. Hosts and counts only — never request
bodies, headers with tokens, or response content.

Usage:
    python3 scripts/har-mine.py capture.har

Prerequisites: Python 3.8+. Exit 0 = sheet written.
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


def main():
    p = argparse.ArgumentParser(description='HTTP Archive inventory.')
    p.add_argument('har', help='path to the .har file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.har):
        p.error(f'not a file: {args.har}')
    with open(args.har) as f:
        data = json.load(f)
    entries = data.get('log', {}).get('entries', [])
    hosts, methods, statuses, mimes = Counter(), Counter(), Counter(), Counter()
    total_bytes, slowest = 0, None
    for e in entries:
        req, resp = e.get('request', {}), e.get('response', {})
        hosts[urlparse(req.get('url', '')).netloc or '(none)'] += 1
        methods[req.get('method', '(none)')] += 1
        statuses[str(resp.get('status', '(none)'))] += 1
        mimes[resp.get('content', {}).get('mimeType', '(none)')] += 1
        total_bytes += resp.get('content', {}).get('size', 0) or 0
        if slowest is None or e.get('time', 0) > slowest[1]:
            slowest = (req.get('url', '(none)'), e.get('time', 0))

    L = [f'# HAR mine — {os.path.basename(args.har)}', '']
    L.append('> Behaviour research only. Hosts and counts from your own')
    L.append('> recorded traffic — never bodies or tokens.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Entries | {len(entries):,} |')
    L.append(f'| Total response bytes | {total_bytes:,} |')
    if slowest:
        L.append(f'| Slowest request | {slowest[1]:,} ms — `{slowest[0][:80]}` |')
    L.append(f'| Size | {os.path.getsize(args.har):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.har)}` |')
    L.append('')
    for title, counter in (('Hosts', hosts), ('Methods', methods),
                           ('Statuses', statuses), ('Content types', mimes)):
        if counter:
            L.append(f'## {title} [DEC-TARGET]')
            L.append('')
            L.append('| Value | Count |')
            L.append('|---|---|')
            for k, n in counter.most_common(10):
                L.append(f'| {k} | {n:,} |')
            L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(entries)} entries)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
