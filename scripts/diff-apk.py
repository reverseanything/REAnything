#!/usr/bin/env python3
"""diff-apk — what changed between two versions of an APK.

The question every app update raises: what is new, what is gone, what got
bigger, and is it still signed by the same key? This answers it in one
report: added/removed/changed files, size deltas, dex/.so counts, and a
signer comparison.

Behaviour research / integrity checking only. No patching, no re-signing.

Usage:
    python3 scripts/diff-apk.py old.apk new.apk
    python3 scripts/diff-apk.py old.apk new.apk --out diff.md

Prerequisites: Python 3.8+. `apksigner` (Android SDK build-tools) and
Java on PATH for the signer comparison; `aapt2` for version info.
Both are optional — the file diff always runs, missing tools are
reported as such.

Exit 0 = report written.
"""
import argparse
import hashlib
import os
import re
import subprocess
import sys
import zipfile


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def inventory(path):
    """name -> (size, crc32) for every zip entry."""
    inv = {}
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            inv[info.filename] = (info.file_size, info.CRC)
    return inv


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def signer(path):
    """(dn, cert_sha256) or (None, None) when apksigner is unavailable."""
    rc, out = run(['apksigner', 'verify', '--print-certs', path])
    if rc != 0:
        return None, None
    dn = sha = None
    for line in out.splitlines():
        m = re.match(r'Signer #1 certificate DN: (.*)', line)
        if m:
            dn = m.group(1).strip()
        m = re.match(r'Signer #1 certificate SHA-256 digest: ([0-9a-fA-F]+)', line)
        if m:
            sha = m.group(1).lower()
    return dn, sha


def badging(path):
    """(package, versionCode, versionName) or (None, None, None)."""
    rc, out = run(['aapt2', 'dump', 'badging', path])
    if rc != 0:
        return None, None, None
    m = re.search(r"package: name='([^']+)' versionCode='([^']+)' versionName='([^']+)'", out)
    if not m:
        return None, None, None
    return m.group(1), m.group(2), m.group(3)


def fmt(n):
    sign = '+' if n >= 0 else '-'
    return f'{sign}{abs(n):,}'


def main():
    p = argparse.ArgumentParser(description='Diff two APK versions: files, sizes, signer.')
    p.add_argument('old', help='older .apk')
    p.add_argument('new', help='newer .apk')
    p.add_argument('--out', help='write the Markdown report here (default: stdout)')
    p.add_argument('--top', type=int, default=10, help='largest changes to list (default: 10)')
    args = p.parse_args()

    for f in (args.old, args.new):
        if not os.path.isfile(f):
            p.error(f'not a file: {f}')
        if not zipfile.is_zipfile(f):
            p.error(f'not a ZIP/APK: {f}')

    old_inv, new_inv = inventory(args.old), inventory(args.new)
    old_names, new_names = set(old_inv), set(new_inv)
    added = sorted(new_names - old_names)
    removed = sorted(old_names - new_names)
    changed = sorted(n for n in old_names & new_names
                     if old_inv[n][1] != new_inv[n][1])
    unchanged = len(old_names & new_names) - len(changed)
    deltas = sorted(((new_inv[n][0] - old_inv[n][0], n) for n in changed),
                    key=lambda t: -abs(t[0]))

    def counts(inv):
        return (sum(1 for n in inv if n.endswith('.dex')),
                sum(1 for n in inv if n.endswith('.so')))

    old_dex, old_so = counts(old_inv)
    new_dex, new_so = counts(new_inv)
    old_size, new_size = os.path.getsize(args.old), os.path.getsize(args.new)
    old_dn, old_sha = signer(args.old)
    new_dn, new_sha = signer(args.new)
    same_signer = (old_sha is not None and old_sha == new_sha)
    old_pkg, old_vc, old_vn = badging(args.old)
    new_pkg, new_vc, new_vn = badging(args.new)

    L = [f'# APK diff — {os.path.basename(args.old)} → {os.path.basename(args.new)}', '']
    L.append(f'**Files:** {len(added)} added, {len(removed)} removed, '
             f'{len(changed)} changed, {unchanged} unchanged. '
             f'**Size:** {old_size:,} → {new_size:,} bytes ({fmt(new_size - old_size)}).')
    L.append(f'**Signer:** {"SAME" if same_signer else ("DIFFERENT" if old_sha and new_sha else "unknown (apksigner unavailable)")}.')
    if old_pkg or new_pkg:
        L.append(f'**Package:** {old_pkg or "—"} → {new_pkg or "—"}; '
                 f'**versionCode:** {old_vc or "—"} → {new_vc or "—"}; '
                 f'**versionName:** {old_vn or "—"} → {new_vn or "—"}.')
    L.append('')
    L.append('| Field | Old | New |')
    L.append('|---|---|---|')
    L.append(f'| File SHA-256 | `{sha256(args.old)[:16]}…` | `{sha256(args.new)[:16]}…` |')
    L.append(f'| Size | {old_size:,} | {new_size:,} |')
    L.append(f'| Zip entries | {len(old_inv):,} | {len(new_inv):,} |')
    L.append(f'| .dex files | {old_dex} | {new_dex} |')
    L.append(f'| .so files | {old_so} | {new_so} |')
    L.append(f'| Signer cert SHA-256 | `{old_sha or "—"}` | `{new_sha or "—"}` |')
    L.append('')
    if deltas:
        L.append(f'## Largest changes (top {min(args.top, len(deltas))})')
        L.append('')
        L.append('| File | Size delta |')
        L.append('|---|---|')
        for d, n in deltas[:args.top]:
            L.append(f'| `{n}` | {fmt(d)} |')
        L.append('')
    if added:
        L.append(f'## Added ({len(added)})')
        L.append('')
        for n in added[:50]:
            L.append(f'- `{n}` ({new_inv[n][0]:,} bytes)')
        if len(added) > 50:
            L.append(f'- …and {len(added) - 50} more')
        L.append('')
    if removed:
        L.append(f'## Removed ({len(removed)})')
        L.append('')
        for n in removed[:50]:
            L.append(f'- `{n}`')
        if len(removed) > 50:
            L.append(f'- …and {len(removed) - 50} more')
        L.append('')
    L.append('> A DIFFERENT signer between versions means the new build is not')
    L.append('> from the same key as the old one — treat it as untrusted until')
    L.append('> proven otherwise.')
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
