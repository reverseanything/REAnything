#!/usr/bin/env python3
"""make-test-vsix.py — hand-build a minimal VS Code .vsix fixture for
scripts/vsix-mine.py.

Layout (public VSIX format: a ZIP with two manifests):

- ``extension.vsixmanifest``: XML PackageManifest 2.0.0 — Metadata
  (Identity Id/Version/Publisher, DisplayName, Description, Categories,
  Tags, GalleryBanner, License, Icon), Installation (InstallationTarget
  Microsoft.VisualStudio.Code), Dependencies, Assets (the manifest asset
  and the package.json asset).
- ``extension/package.json``: name, publisher, version, engines.vscode,
  displayName, description, categories, activationEvents, main,
  contributes (commands + views).
- ``extension/dist/extension.js``: a small JS entrypoint.
- ``extension/native/addon.node``: opaque native-addon filler bytes
  (hashed, never executed).
- ``extension/README.md``: short readme text.

Cross-check: the builder re-opens the ZIP, asserts the entry list,
parses the XML manifest and the JSON, and asserts the identity fields
match before finishing.

Usage:
    python3 examples/make-test-vsix.py [--out /tmp/test-sample-1.2.3.vsix]
"""
import argparse
import hashlib
import json
import sys
import zipfile
import xml.etree.ElementTree as ET

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011" xmlns:d="http://schemas.microsoft.com/developer/vsx-schema/2011">
  <Metadata>
    <Identity Language="en-US" Id="test.sample" Version="1.2.3" Publisher="testpub" />
    <DisplayName>Test Sample</DisplayName>
    <Description xml:space="preserve">A test extension for vsix-mine.</Description>
    <Categories>Other</Categories>
    <Tags>test,sample</Tags>
    <GalleryBanner Color="#123456" Icon="extension/icon.png" />
    <License>extension/LICENSE.txt</License>
    <Icon>extension/icon.png</Icon>
  </Metadata>
  <Installation>
    <InstallationTarget Id="Microsoft.VisualStudio.Code" Version="[1.85.0,)" />
  </Installation>
  <Dependencies />
  <Assets>
    <Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true" />
    <Asset Type="Microsoft.VisualStudio.Services.Content.Details" Path="extension/README.md" Addressable="true" />
  </Assets>
</PackageManifest>
"""

PACKAGE_JSON = {
    'name': 'sample',
    'publisher': 'testpub',
    'version': '1.2.3',
    'displayName': 'Test Sample',
    'description': 'A test extension for vsix-mine.',
    'categories': ['Other'],
    'engines': {'vscode': '^1.85.0'},
    'activationEvents': ['onCommand:sample.hello'],
    'main': './dist/extension.js',
    'contributes': {
        'commands': [{'command': 'sample.hello', 'title': 'Hello Sample'}],
        'views': {'explorer': [{'id': 'sampleView', 'name': 'Sample'}]},
    },
}

JS = b'"use strict";\nfunction activate(){}\nmodule.exports = {activate};\n'
NODE_FILLER = bytes(range(256)) * 2
README = b'# Test Sample\n\nA test extension.\n'


def build(path):
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as zf:
        zf.writestr('extension.vsixmanifest', MANIFEST)
        zf.writestr('extension/package.json', json.dumps(PACKAGE_JSON, indent=2))
        zf.writestr('extension/dist/extension.js', JS)
        zf.writestr('extension/native/addon.node', NODE_FILLER)
        zf.writestr('extension/README.md', README)
    with open(path, 'rb') as f:
        return f.read()


def cross_check(path, data):
    with zipfile.ZipFile(path) as zf:
        names = zf.namelist()
        assert names == ['extension.vsixmanifest', 'extension/package.json',
                         'extension/dist/extension.js', 'extension/native/addon.node',
                         'extension/README.md'], names
        root = ET.fromstring(zf.read('extension.vsixmanifest').decode())
        ns = {'v': 'http://schemas.microsoft.com/developer/vsx-schema/2011'}
        ident = root.find('.//v:Identity', ns)
        assert ident is not None
        assert ident.get('Id') == 'test.sample'
        assert ident.get('Version') == '1.2.3'
        assert ident.get('Publisher') == 'testpub'
        pkg = json.loads(zf.read('extension/package.json'))
        assert pkg['name'] == 'sample' and pkg['version'] == '1.2.3'
        assert pkg['engines']['vscode'] == '^1.85.0'
    print('cross-check OK: ZIP entries, XML identity, package.json all verified')


def main():
    p = argparse.ArgumentParser(description='Build a .vsix fixture for vsix-mine.py.')
    p.add_argument('--out', default='/tmp/test-sample-1.2.3.vsix')
    args = p.parse_args()
    data = build(args.out)
    cross_check(args.out, data)
    print(f'wrote {args.out} ({len(data):,} bytes, sha256 {hashlib.sha256(data).hexdigest()[:16]}...)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
