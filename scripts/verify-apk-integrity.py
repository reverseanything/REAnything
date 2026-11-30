#!/usr/bin/env python3
"""Verify an APK's integrity — detect tampering and re-signing.

Reports the file hash, the signer certificate (DN + SHA-256), which
signature schemes verified, and a zip inventory. With --expect-cert it
compares the signer against a known-good certificate hash and FAILs on
mismatch — that is how you tell an official build from a re-signed mod.

Behaviour research / integrity checking only. No patching, no re-signing,
no bypass. Use it to check a build you received, or to prove your own
build is signed with your own key.

Usage:
    python3 scripts/verify-apk-integrity.py app.apk
    python3 scripts/verify-apk-integrity.py app.apk --expect-cert a73554...ec2d
    python3 scripts/verify-apk-integrity.py app.apk --out report.md

Prerequisites: `apksigner` (Android SDK build-tools) and Java on PATH.
Exit 0 = verified OK, 1 = FAILED (bad signature or cert mismatch),
2 = could not check (missing tool / bad input).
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


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def main():
    p = argparse.ArgumentParser(description='Check an APK signature and integrity.')
    p.add_argument('apk', help='path to the .apk file')
    p.add_argument('--expect-cert', help='expected signer cert SHA-256 (hex, case-insensitive)')
    p.add_argument('--apksigner', default='apksigner', help='apksigner binary (default: from PATH)')
    p.add_argument('--out', help='write the Markdown report here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.apk):
        p.error(f'not a file: {args.apk}')
    if not zipfile.is_zipfile(args.apk):
        p.error(f'not a ZIP/APK: {args.apk}')

    problems = []
    notes = []
    file_sha = sha256(args.apk)
    file_size = os.path.getsize(args.apk)

    # Zip inventory (counts only).
    with zipfile.ZipFile(args.apk) as z:
        names = z.namelist()
    dex = sum(1 for n in names if n.endswith('.dex'))
    so = sum(1 for n in names if n.endswith('.so'))
    notes.append(f'zip entries: {len(names)} ({dex} dex, {so} .so)')

    # Signature check.
    signer_dn = None
    signer_sha = None
    schemes = {}
    rc, out = run([args.apksigner, 'verify', '--print-certs', '-v', args.apk])
    if rc != 0:
        problems.append('apksigner verify FAILED (or apksigner/java not on PATH)')
        notes.append(out.strip().splitlines()[-1] if out.strip() else 'no apksigner output')
    else:
        for line in out.splitlines():
            m = re.match(r'Verified using v(\d) scheme.*: (true|false)', line)
            if m:
                schemes[f'v{m.group(1)}'] = m.group(2) == 'true'
            m = re.match(r'Signer #1 certificate DN: (.*)', line)
            if m:
                signer_dn = m.group(1).strip()
            m = re.match(r'Signer #1 certificate SHA-256 digest: ([0-9a-fA-F]+)', line)
            if m:
                signer_sha = m.group(1).lower()
        if not schemes:
            problems.append('no signature-scheme result parsed from apksigner')
        elif not any(schemes.values()):
            problems.append('no signature scheme verified')

    cert_match = None
    if args.expect_cert:
        expect = args.expect_cert.lower().replace(':', '')
        if signer_sha is None:
            problems.append('cannot compare cert: no signer digest found')
        elif signer_sha == expect:
            cert_match = True
        else:
            cert_match = False
            problems.append(f'cert MISMATCH: signer {signer_sha} != expected {expect}')

    verdict = 'OK' if not problems else 'FAILED'
    lines = [f'# APK integrity — {os.path.basename(args.apk)}', '']
    lines.append(f'**Verdict: {verdict}**')
    lines.append('')
    lines.append('| Field | Value |')
    lines.append('|---|---|')
    lines.append(f'| File SHA-256 | `{file_sha}` |')
    lines.append(f'| File size | {file_size} bytes |')
    lines.append(f'| Signer DN | {signer_dn or "—"} |')
    lines.append(f'| Signer cert SHA-256 | `{signer_sha or "—"}` |')
    lines.append(f'| Signature schemes | {", ".join(f"{k}={str(v).lower()}" for k, v in schemes.items()) or "—"} |')
    if cert_match is not None:
        lines.append(f'| Expected cert | {"MATCH" if cert_match else "MISMATCH"} |')
    for n in notes:
        lines.append(f'| Inventory | {n} |')
    lines.append('')
    if problems:
        lines.append('## Problems')
        lines.append('')
        for pr in problems:
            lines.append(f'- {pr}')
        lines.append('')
    lines.append('> A FAILED verdict means: do not trust this APK as the official build.')
    lines.append('> Re-signed mods look identical in a file manager — the certificate is')
    lines.append('> the only thing that tells them apart.')
    text = '\n'.join(lines) + '\n'

    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
    else:
        print(text, end='')
    return 0 if verdict == 'OK' else 1


if __name__ == '__main__':
    sys.exit(main())
