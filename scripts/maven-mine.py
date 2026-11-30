#!/usr/bin/env python3
"""maven-mine.py — Maven metadata / POM evidence sheet.

Parses a Maven ``maven-metadata.xml`` (group, artifact, latest
and release versions, version list) or a ``pom.xml`` (coordinates,
dependencies, plugins). Only coordinates and counts — never
downloaded artifacts.

Verified on real Maven Central files: the commons-lang3
``maven-metadata.xml`` (latest 3.22.0) and the
commons-lang3 3.14.0 ``pom.xml``.

Behaviour research only. Coordinates and counts only — never
contents, never credentials.
"""
import argparse
import hashlib
import os
import sys
import xml.etree.ElementTree as ET


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def text(el, tag):
    c = el.find(tag)
    return c.text.strip() if c is not None and c.text else ''


def main():
    p = argparse.ArgumentParser(
        description='Static evidence sheet for Maven metadata.xml / pom.xml.')
    p.add_argument('xml', help='path to the .xml file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.xml):
        p.error(f'not a file: {args.xml}')
    try:
        root = ET.parse(args.xml).getroot()
    except ET.ParseError as e:
        p.error(f'not valid XML: {e}')
    # Real POMs carry the Maven namespace ({http://maven.apache.org/...}project).
    # Strip namespaces so plain tag names work for both file types.
    for el in root.iter():
        if '}' in el.tag:
            el.tag = el.tag.split('}', 1)[1]

    L = []
    L.append(f'# Maven mine — {os.path.basename(args.xml)}')
    L.append('')
    L.append('> Behaviour research only. Coordinates and counts only —')
    L.append('> never contents, never credentials.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Size | {os.path.getsize(args.xml):,} bytes |')
    L.append(f"| SHA-256 | `{sha256(args.xml)}` |")

    if root.tag == 'metadata':
        group = text(root, 'groupId')
        art = text(root, 'artifactId')
        ver = root.find('versioning')
        latest = text(ver, 'latest') if ver is not None else ''
        release = text(ver, 'release') if ver is not None else ''
        versions = [v.text for v in ver.findall('versions/version')
                    if ver is not None and v.text]
        L.append(f'| Group | `{group}` |')
        L.append(f'| Artifact | `{art}` |')
        L.append(f'| Latest | `{latest}` |')
        L.append(f'| Release | `{release}` |')
        L.append(f'| Versions listed | {len(versions)} |')
        L.append('')
        if versions:
            L.append('## Versions (newest 10)')
            L.append('')
            for v in versions[-10:][::-1]:
                L.append(f'- `{v}`')
            L.append('')
    elif root.tag == 'project':
        group = text(root, 'groupId') or text(root.find('parent'), 'groupId') if root.find('parent') is not None else text(root, 'groupId')
        art = text(root, 'artifactId')
        ver = text(root, 'version') or text(root.find('parent'), 'version') if root.find('parent') is not None else text(root, 'version')
        deps = root.findall('dependencies/dependency')
        plugins = root.findall('build/plugins/plugin')
        L.append(f'| Group | `{group}` |')
        L.append(f'| Artifact | `{art}` |')
        L.append(f'| Version | `{ver}` |')
        L.append(f'| Dependencies | {len(deps)} |')
        L.append(f'| Plugins | {len(plugins)} |')
        L.append('')
        if deps:
            L.append('## Dependencies')
            L.append('')
            L.append('| Group | Artifact | Version | Scope |')
            L.append('|---|---|---|---|')
            for d in deps:
                L.append(f"| `{text(d, 'groupId')}` | `{text(d, 'artifactId')}` | `{text(d, 'version')}` | `{text(d, 'scope') or 'compile'}` |")
            L.append('')
    else:
        p.error(f'not a Maven metadata.xml or pom.xml (root tag {root.tag!r})')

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
