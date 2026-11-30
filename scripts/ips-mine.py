#!/usr/bin/env python3
"""ips-mine.py — Apple .ips crash log evidence sheet.

Parses an Apple .ips crash report: a first-line JSON metadata object
followed by the JSON crash body. Only `bug_type` "309" (crash report)
bodies are parsed; other types (e.g. "288" stackshots) are refused.
Reports the process, exception, termination, faulting thread, thread
inventory (names, frame counts, register names), image inventory
(names, arch, source), and the crash class (exception type + signal).

Thread names, image names and register names are identifiers (like
symbol names) and are listed as inventory. Crash-log body text beyond
counts is never printed.

Verified on a hand-built valid-format .ips file (3 threads, 6 frames,
3 images, EXC_CRASH / SIGABRT, faulting thread 0).

Behaviour research only. Static analysis of a crash log you own or are
authorized to examine.

Usage:
    python3 scripts/ips-mine.py report.ips
    python3 scripts/ips-mine.py report.ips --out sheet.md

Prerequisites: Python 3.8+ (stdlib only). Exit 0 = sheet written,
exit 2 = not an Apple .ips crash report.
"""
import argparse
import hashlib
import json
import os
import sys
from collections import Counter

# Documented crash classes (REA apple-ips doc): exception type + signal.
# Anything else is reported as unclassified.
CLASSIFIED = {
    ('EXC_CRASH', 'SIGABRT'): 'abort (SIGABRT)',
    ('EXC_CRASH', 'SIGKILL'): 'killed (SIGKILL)',
    ('EXC_CRASH', 'SIGTRAP'): 'trap (SIGTRAP)',
    ('EXC_CRASH', 'SIGILL'): 'illegal instruction (SIGILL)',
    ('EXC_CRASH', 'SIGBUS'): 'bus error (SIGBUS)',
    ('EXC_CRASH', 'SIGSEGV'): 'segmentation fault (SIGSEGV)',
    ('EXC_CRASH', 'SIGFPE'): 'floating-point exception (SIGFPE)',
    ('EXC_BAD_ACCESS', 'SIGSEGV'): 'bad access (SIGSEGV)',
    ('EXC_BAD_ACCESS', 'SIGBUS'): 'bad access (SIGBUS)',
    ('EXC_GUARD', None): 'guard exception (EXC_GUARD)',
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def reg_names(state):
    """Register names in a threadState object (names only, never values)."""
    names = []
    if not isinstance(state, dict):
        return names
    for key, val in state.items():
        if key in ('flavor',):
            continue
        if key == 'x' and isinstance(val, list):
            names.extend(f'x{i}' for i in range(len(val)))
        elif key == 'rosetta' and isinstance(val, dict):
            names.extend(f'rosetta.{k}' for k in sorted(val))
        elif isinstance(val, dict) and 'value' in val:
            names.append(key)
    return names


def main():
    p = argparse.ArgumentParser(
        description='Static evidence sheet for an Apple .ips crash report (counts only).')
    p.add_argument('ips', help='path to the .ips file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.ips):
        p.error(f'not a file: {args.ips}')
    try:
        with open(args.ips, 'rb') as f:
            raw = f.read()
    except OSError as e:
        p.error(str(e))
    if b'\x00' in raw:
        p.error('NUL byte in file — not a valid .ips text report')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as e:
        p.error(f'not valid UTF-8: {e}')
    lines = text.splitlines()
    if not lines:
        p.error('empty file')
    try:
        metadata = json.loads(lines[0])
    except json.JSONDecodeError as e:
        p.error(f'first line is not JSON metadata: {e}')
    if not isinstance(metadata, dict) or 'bug_type' not in metadata:
        p.error('first line is not .ips metadata (missing bug_type)')
    bug_type = str(metadata.get('bug_type'))
    if bug_type != '309':
        p.error(f'not a crash report (bug_type {bug_type!r}; only "309" is parsed)')
    body_text = '\n'.join(lines[1:])
    try:
        body = json.loads(body_text)
    except json.JSONDecodeError as e:
        p.error(f'crash body is not valid JSON: {e}')
    if not isinstance(body, dict):
        p.error('crash body is not a JSON object')

    exc = body.get('exception', {}) or {}
    term = body.get('termination', {}) or {}
    threads = body.get('threads', []) or []
    images = body.get('usedImages', []) or []
    faulting = body.get('faultingThread')

    exc_type = exc.get('type', '(none)')
    exc_signal = exc.get('signal', '(none)')
    crash_class = CLASSIFIED.get((exc_type, exc_signal)) \
        or CLASSIFIED.get((exc_type, None)) or 'unclassified'

    total_frames = sum(len(t.get('frames', []) or []) for t in threads)
    total_regs = 0
    fault_regs = []
    for t in threads:
        names = reg_names(t.get('threadState', {}) or {})
        total_regs += len(names)
        if t.get('id') == faulting:
            fault_regs = names

    by_arch = Counter(i.get('arch', '(none)') for i in images)
    by_source = Counter(i.get('source', '(none)') for i in images)

    L = []
    L.append(f'# IPS crash mine — {os.path.basename(args.ips)}')
    L.append('')
    L.append('> Behaviour research only. Crash inventory only —')
    L.append('> counts and identifiers, never crash-log body text.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Size | {os.path.getsize(args.ips):,} bytes |')
    L.append(f"| SHA-256 | `{sha256(args.ips)}` |")
    L.append(f"| Bug type | `{bug_type}` (crash report) |")
    L.append(f"| App | `{metadata.get('app_name', '(none)')} {metadata.get('app_version', '')}` |")
    L.append(f"| Bundle ID | `{metadata.get('bundleID', '(none)')}` |")
    L.append(f"| OS version | `{metadata.get('os_version', '(none)')}` |")
    L.append(f"| Process | `{body.get('procName', '(none)')}` (parent `{body.get('parentProc', '(none)')}`, pid {body.get('parentPid', '(none)')}) |")
    L.append(f'| Exception | `{exc_type}` / `{exc_signal}` |')
    L.append(f'| Crash class | {crash_class} |')
    L.append(f"| Termination | `{term.get('namespace', '(none)')}` code {term.get('code', '(none)')} (by `{term.get('byProc', '(none)')}`, pid {term.get('byPid', '(none)')}) |")
    L.append(f'| Faulting thread | {faulting} |')
    L.append(f'| Threads | {len(threads)} |')
    L.append(f'| Frames | {total_frames} |')
    L.append(f'| Register slots | {total_regs} |')
    L.append(f'| Images | {len(images)} |')
    L.append('')
    if threads:
        L.append('## Threads [LAYOUT]')
        L.append('')
        L.append('| ID | Name | Triggered | Frames | Registers |')
        L.append('|---|---|---|---|---|')
        for t in threads:
            names = reg_names(t.get('threadState', {}) or {})
            L.append(f"| {t.get('id', '(none)')} | `{t.get('name', '(none)')}` | "
                     f"{'yes' if t.get('triggered') else 'no'} | "
                     f"{len(t.get('frames', []) or [])} | {len(names)} |")
        L.append('')
    if fault_regs:
        L.append(f'## Faulting thread registers ({len(fault_regs)} names, values never printed)')
        L.append('')
        L.append(', '.join(f'`{r}`' for r in fault_regs))
        L.append('')
    if images:
        L.append('## Images [LAYOUT]')
        L.append('')
        L.append('| Name | Arch | Source | Size |')
        L.append('|---|---|---|---|')
        for i in images:
            L.append(f"| `{i.get('name', '(none)')}` | `{i.get('arch', '(none)')}` | "
                     f"`{i.get('source', '(none)')}` | {i.get('size', '(none)')} |")
        L.append('')
    if by_arch:
        L.append('## Images by arch')
        L.append('')
        for k, v in sorted(by_arch.items()):
            L.append(f'- `{k}`: {v}')
        L.append('')
    if by_source:
        L.append('## Images by source')
        L.append('')
        for k, v in sorted(by_source.items()):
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
