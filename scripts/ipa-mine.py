#!/usr/bin/env python3
"""iOS IPA static miner — REA's biggest gap, filled here.

Unpacks an .ipa, parses the app's Info.plist, inventories the bundle,
checks the main executable (Mach-O or not), and counts strings by keyword
group. Output is an evidence sheet (Markdown) with structure-level facts
only — counts, never verbatim strings.

Behaviour research only. Static analysis of an app you own or are
authorized to examine. No jailbreak, no DRM bypass, no sideloading, no
modded builds, no re-signing.

Usage:
    python3 scripts/ipa-mine.py app.ipa --out sheet.md
    python3 scripts/ipa-mine.py app.ipa --keywords login,session,export

Prerequisites: Python 3.8+, `file` and `strings` (binutils) on PATH.
"""
import argparse
import hashlib
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import zipfile

MACHO_MAGICS = {
    b'\xfe\xed\xfa\xce': 'Mach-O 32-bit',
    b'\xfe\xed\xfa\xcf': 'Mach-O 64-bit',
    b'\xce\xfa\xed\xfe': 'Mach-O 32-bit (reverse)',
    b'\xcf\xfa\xed\xfe': 'Mach-O 64-bit (reverse)',
    b'\xca\xfe\xba\xbe': 'Mach-O universal (fat)',
    b'\xca\xfe\xba\xbf': 'Mach-O universal 64 (fat)',
}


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


def macho_kind(path):
    with open(path, 'rb') as f:
        magic = f.read(4)
    return MACHO_MAGICS.get(magic)


def main():
    p = argparse.ArgumentParser(
        description='Static evidence sheet for an iOS .ipa (counts, not verbatim strings).')
    p.add_argument('ipa', help='path to the .ipa file')
    p.add_argument('--keywords', help='comma-separated keywords to count in the executable')
    p.add_argument('--min-len', type=int, default=4, help='minimum string length (default: 4)')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.ipa):
        p.error(f'not a file: {args.ipa}')
    if not zipfile.is_zipfile(args.ipa):
        p.error(f'not a ZIP/IPA: {args.ipa}')

    keywords = [w.strip() for w in (args.keywords or '').split(',') if w.strip()]
    tmp = tempfile.mkdtemp(prefix='ipa-mine-')
    try:
        with zipfile.ZipFile(args.ipa) as z:
            names = z.namelist()
            z.extractall(tmp)
    except zipfile.BadZipFile as e:
        shutil.rmtree(tmp, ignore_errors=True)
        p.error(f'cannot unzip {args.ipa}: {e}')

    payload = os.path.join(tmp, 'Payload')
    apps = []
    if os.path.isdir(payload):
        apps = [d for d in os.listdir(payload) if d.endswith('.app')]
    if not apps:
        shutil.rmtree(tmp, ignore_errors=True)
        p.error('no Payload/*.app found in this .ipa')
    app_dir = os.path.join(payload, sorted(apps)[0])

    plist_path = os.path.join(app_dir, 'Info.plist')
    info = {}
    if os.path.isfile(plist_path):
        try:
            with open(plist_path, 'rb') as f:
                info = plistlib.load(f)
        except Exception as e:
            info = {'_plist_error': str(e)}

    total_files = 0
    total_size = 0
    frameworks = []
    for root, _dirs, files in os.walk(app_dir):
        for fn in files:
            fp = os.path.join(root, fn)
            total_files += 1
            total_size += os.path.getsize(fp)
            if fn.endswith('.framework'):
                frameworks.append(fn)
    frameworks_dir = os.path.join(app_dir, 'Frameworks')
    if os.path.isdir(frameworks_dir):
        frameworks = sorted(os.listdir(frameworks_dir))

    exe_name = info.get('CFBundleExecutable')
    exe_path = os.path.join(app_dir, exe_name) if exe_name else None
    exe_kind = macho_kind(exe_path) if exe_path and os.path.isfile(exe_path) else None
    exe_size = os.path.getsize(exe_path) if exe_path and os.path.isfile(exe_path) else 0
    exe_sha = sha256(exe_path) if exe_path and os.path.isfile(exe_path) else None

    str_total = 0
    hits = {}
    if exe_path and os.path.isfile(exe_path):
        strings_out = run(['strings', '-n', str(args.min_len), exe_path])
        lines = strings_out.splitlines()
        str_total = len(lines)
        lowered = [s.lower() for s in lines]
        for w in keywords:
            hits[w] = sum(1 for s in lowered if w.lower() in s)

    def g(key, default='—'):
        v = info.get(key, default)
        return v if v != '' else default

    sheet = []
    sheet.append(f'# IPA mine — {os.path.basename(args.ipa)}')
    sheet.append('')
    sheet.append('> Behaviour research only. Static analysis of an app you own or are')
    sheet.append('> authorized to examine. No jailbreak, no DRM bypass, no modded builds.')
    sheet.append('')
    sheet.append('| Field | Value |')
    sheet.append('|---|---|')
    sheet.append(f'| Bundle ID | `{g("CFBundleIdentifier")}` |')
    sheet.append(f'| App name | {g("CFBundleName")} |')
    sheet.append(f'| Version | {g("CFBundleShortVersionString")} ({g("CFBundleVersion")}) |')
    sheet.append(f'| Minimum iOS | {g("MinimumOSVersion")} |')
    sheet.append(f'| Device family | {g("UIDeviceFamily")} |')
    sheet.append(f'| Executable | `{exe_name or "—"}` |')
    sheet.append(f'| Executable type | {exe_kind or "not a Mach-O binary"} |')
    sheet.append(f'| Executable size | {exe_size} bytes |')
    if exe_sha:
        sheet.append(f'| Executable SHA-256 | `{exe_sha}` |')
    sheet.append(f'| Bundle files | {total_files} |')
    sheet.append(f'| Bundle size | {total_size} bytes |')
    sheet.append(f'| Frameworks | {", ".join(frameworks) if frameworks else "—"} |')
    sheet.append(f'| Strings in executable (len >= {args.min_len}) | {str_total} |')
    sheet.append('')
    if hits:
        sheet.append('## Keyword hits in executable (counts only, [STRINGS])')
        sheet.append('')
        sheet.append('| Keyword | Matches |')
        sheet.append('|---|---|')
        for word, n in hits.items():
            sheet.append(f'| {word} | {n} |')
        sheet.append('')
    sheet.append('## Evidence tags used')
    sheet.append('')
    sheet.append('- `[ASSET]` — bundle inventory, sizes, hashes above.')
    sheet.append('- `[LAYOUT]` — Info.plist structure above.')
    sheet.append('- `[STRINGS]` — counts above; run `strings` + `grep` yourself for')
    sheet.append('  the matching lines, then paraphrase before reporting.')
    text = '\n'.join(sheet) + '\n'
    shutil.rmtree(tmp, ignore_errors=True)

    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({total_files} bundle files, {str_total} strings)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
