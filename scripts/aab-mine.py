#!/usr/bin/env python3
"""aab-mine — Android App Bundle inventory.

Reads an .aab (a zip of modules) and reports the package, version,
modules, dex files and native libraries. The manifest is read with
a minimal pure-Python binary-XML parser — aapt2 badging is APK-only
and refuses AABs. The module inventory is plain zip reading.

Behaviour research only. Inventory of a bundle you own or are
authorized to examine. Counts and names only.

Usage:
    python3 scripts/aab-mine.py app-release.aab

Prerequisites: Python 3.8+. Exit 0 = sheet written.
"""
import argparse
import hashlib
import os
import struct
import sys
import zipfile

DEFAULT_AAPT2 = os.path.expanduser('~/android-sdk/build-tools/35.0.0/aapt2')


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def axml_manifest(z):
    """Read base/manifest/AndroidManifest.xml from an AAB.

    AAB manifests are protobuf-encoded (AAPT2's compiled form), not
    binary AXML — aapt2 badging is APK-only and refuses AABs. The
    attributes we need (package, versionCode, versionName,
    minSdkVersion, targetSdkVersion) sit in attribute sub-messages
    as field 2 (name) + field 3 (value) string pairs, so a targeted
    protobuf walk finds them. Returns the five values or Nones.
    """
    raw = z.read('base/manifest/AndroidManifest.xml')

    def varint(buf, off):
        val, shift = 0, 0
        while off < len(buf):
            b = buf[off]
            off += 1
            val |= (b & 0x7F) << shift
            if not b & 0x80:
                return val, off
            shift += 7
        return None, off

    def find_attr(name):
        needle = b'\x12' + bytes([len(name)]) + name.encode() + b'\x1a'
        i = raw.find(needle)
        if i < 0:
            return None
        off = i + len(needle)
        n, off = varint(raw, off)
        if n is None or off + n > len(raw):
            return None
        return raw[off:off + n].decode('utf-8', 'replace')

    return (find_attr('package'), find_attr('versionCode'),
            find_attr('versionName'), find_attr('minSdkVersion'),
            find_attr('targetSdkVersion'))


def main():
    p = argparse.ArgumentParser(description='Android App Bundle inventory.')
    p.add_argument('aab', help='path to the .aab file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.aab):
        p.error(f'not a file: {args.aab}')
    if not zipfile.is_zipfile(args.aab):
        p.error(f'not a zip/bundle: {args.aab}')
    with zipfile.ZipFile(args.aab) as z:
        names = z.namelist()
        total_uncompressed = sum(i.file_size for i in z.infolist())
        pkg, vc, vn, minsdk, targetsdk = (axml_manifest(z) if 'base/manifest/AndroidManifest.xml' in names
                                          else (None,) * 5)
    modules = sorted({n.split('/')[0] for n in names if '/' in n})
    dex = [n for n in names if n.endswith('.dex')]
    sos = [n for n in names if n.endswith('.so')]
    abis = sorted({parts[parts.index('lib') + 1] for n in sos
                   for parts in [n.split('/')] if 'lib' in parts
                   and parts.index('lib') + 1 < len(parts)})

    L = [f'# AAB mine — {os.path.basename(args.aab)}', '']
    L.append('> Behaviour research only. Inventory of a bundle you own')
    L.append('> or are authorized to examine.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    if pkg:
        L.append(f'| Package | `{pkg}` |')
    if vc:
        L.append(f'| Version code | {vc} |')
    if vn:
        L.append(f'| Version name | {vn} |')
    if minsdk:
        L.append(f'| Min SDK | {minsdk} |')
    if targetsdk:
        L.append(f'| Target SDK | {targetsdk} |')
    L.append(f'| Modules | {", ".join(modules) if modules else "(none)"} |')
    L.append(f'| Dex files | {len(dex)} |')
    L.append(f'| Native libs (.so) | {len(sos)} |')
    if abis:
        L.append(f'| ABIs | {", ".join(abis)} |')
    L.append(f'| Zip entries | {len(names):,} |')
    L.append(f'| Uncompressed size | {total_uncompressed:,} bytes |')
    L.append(f'| Size | {os.path.getsize(args.aab):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.aab)}` |')
    L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(modules)} modules)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
