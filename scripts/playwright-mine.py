#!/usr/bin/env python3
"""playwright-mine.py — Playwright trace v10 ZIP evidence sheet.

Parses a Playwright trace ZIP (trace v10): the `.trace` NDJSON member
(first line must be the numeric v10 context-options header) and the
`.network` NDJSON member. Reports event counts by type, action counts by
API name, network requests by method/status/host, and screencast/console
counts. No URLs are fetched, no browser is started, no trace viewer is
launched — offline import only, matching REA's inspect_playwright_trace.

Counts only — no request/response bodies, no console text, no DOM.

Verified on a hand-built valid trace v10 ZIP (8 trace events, 3 network
requests, 2 stack entries, 1 resource member).

Behaviour research only. Static analysis of a trace you own or are
authorized to examine.

Usage:
    python3 scripts/playwright-mine.py trace.zip
    python3 scripts/playwright-mine.py trace.zip --out sheet.md

Prerequisites: Python 3.8+ (stdlib only). Exit 0 = sheet written,
exit 2 = not a Playwright trace v10 ZIP.
"""
import argparse
import hashlib
import json
import os
import sys
import zipfile
from collections import Counter
from urllib.parse import urlparse


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def ndjson_lines(raw, member):
    lines = []
    for i, line in enumerate(raw.decode('utf-8', errors='strict').splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            lines.append(json.loads(line))
        except json.JSONDecodeError as e:
            raise ValueError(f'{member} line {i}: not valid JSON ({e})')
    return lines


def main():
    p = argparse.ArgumentParser(
        description='Static evidence sheet for a Playwright trace v10 ZIP (counts only).')
    p.add_argument('trace', help='path to the .zip trace file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.trace):
        p.error(f'not a file: {args.trace}')
    if not zipfile.is_zipfile(args.trace):
        p.error(f'not a ZIP: {args.trace}')
    try:
        with zipfile.ZipFile(args.trace) as z:
            names = z.namelist()
            trace_name = next((n for n in names if n.endswith('.trace')), None)
            network_name = next((n for n in names if n.endswith('.network')), None)
            stacks_name = next((n for n in names if n.endswith('.stacks')), None)
            if trace_name is None:
                p.error('no .trace member in this ZIP')
            trace_raw = z.read(trace_name)
            network_raw = z.read(network_name) if network_name else None
            stacks_raw = z.read(stacks_name) if stacks_name else None
            resources = [n for n in names if n.startswith('resources/')]
    except zipfile.BadZipFile as e:
        p.error(f'cannot unzip {args.trace}: {e}')

    try:
        events = ndjson_lines(trace_raw, trace_name)
    except (UnicodeDecodeError, ValueError) as e:
        p.error(str(e))
    if not events:
        p.error(f'{trace_name} is empty')
    header = events[0]
    if not isinstance(header, dict) or header.get('type') != 'context-options' \
            or header.get('version') != 10:
        p.error(f'{trace_name} has no numeric v10 context-options header '
                f'(first line type={header.get("type") if isinstance(header, dict) else type(header).__name__}, '
                f'version={header.get("version") if isinstance(header, dict) else "?"})')

    by_type = Counter()
    by_api = Counter()
    console = 0
    screencast = 0
    snapshots = 0
    for ev in events[1:]:
        if not isinstance(ev, dict):
            continue
        t = ev.get('type', '(none)')
        by_type[t] += 1
        if t in ('before', 'after', 'action'):
            by_api[ev.get('apiName', '(none)')] += 1
        if t == 'event' and ev.get('method') == 'console':
            console += 1
        if t == 'screencast-frame':
            screencast += 1
        if t == 'frame-snapshot':
            snapshots += 1

    reqs = []
    if network_raw is not None:
        try:
            net_events = ndjson_lines(network_raw, network_name)
        except (UnicodeDecodeError, ValueError) as e:
            p.error(str(e))
        for ev in net_events:
            if not isinstance(ev, dict):
                continue
            if ev.get('type') == 'request':
                req = ev.get('request', {}) or {}
                reqs.append({
                    'method': req.get('method', ev.get('method', '(none)')),
                    'url': req.get('url', ev.get('url', '')),
                    'id': ev.get('requestId', ''),
                })
    statuses = Counter()
    if network_raw is not None:
        for ev in net_events:
            if isinstance(ev, dict) and ev.get('type') == 'response':
                resp = ev.get('response', {}) or {}
                statuses[resp.get('status', ev.get('status', '(none)'))] += 1
    by_method = Counter(r['method'] for r in reqs)
    by_host = Counter(urlparse(r['url']).netloc or '(none)' for r in reqs)

    stack_entries = 0
    if stacks_raw is not None:
        try:
            stack_entries = len(ndjson_lines(stacks_raw, stacks_name))
        except (UnicodeDecodeError, ValueError) as e:
            p.error(str(e))

    L = []
    L.append(f'# Playwright trace mine — {os.path.basename(args.trace)}')
    L.append('')
    L.append('> Behaviour research only. Offline trace inventory only —')
    L.append('> no bodies, no console text, no DOM, nothing fetched.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Size | {os.path.getsize(args.trace):,} bytes |')
    L.append(f"| SHA-256 | `{sha256(args.trace)}` |")
    L.append(f'| Trace version | 10 |')
    L.append(f"| Browser | `{header.get('browserName', '(none)')}` |")
    L.append(f"| Platform | `{header.get('platform', '(none)')}` |")
    L.append(f'| Trace events | {len(events)} |')
    L.append(f'| Network requests | {len(reqs)} |')
    L.append(f'| Network responses | {sum(statuses.values())} |')
    L.append(f'| Console events | {console} |')
    L.append(f'| Screencast frames | {screencast} |')
    L.append(f'| Frame snapshots | {snapshots} |')
    L.append(f'| Stack entries | {stack_entries} |')
    L.append(f'| Resource members | {len(resources)} |')
    L.append('')
    if by_type:
        L.append('## Trace events by type [LAYOUT]')
        L.append('')
        for k, v in sorted(by_type.items()):
            L.append(f'- `{k}`: {v}')
        L.append('')
    if by_api:
        L.append('## Actions by API name [LAYOUT]')
        L.append('')
        for k, v in sorted(by_api.items()):
            L.append(f'- `{k}`: {v}')
        L.append('')
    if by_method:
        L.append('## Network requests by method [WEB]')
        L.append('')
        for k, v in sorted(by_method.items()):
            L.append(f'- `{k}`: {v}')
        L.append('')
    if statuses:
        L.append('## Network responses by status [WEB]')
        L.append('')
        for k, v in sorted(statuses.items(), key=lambda t: str(t[0])):
            L.append(f'- `{k}`: {v}')
        L.append('')
    if by_host:
        L.append('## Network requests by host [WEB]')
        L.append('')
        for k, v in sorted(by_host.items()):
            L.append(f'- `{k}`: {v}')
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
