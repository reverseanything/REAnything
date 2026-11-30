#!/usr/bin/env python3
"""make-test-oci-layout.py — hand-build a minimal OCI image-layout fixture
for scripts/oci-mine.py.

Layout (OCI image spec v1.0/1.1, public; no registry, no decompression):

- ``oci-layout``: ``{"imageLayoutVersion": "1.0.0"}``.
- ``index.json``: schemaVersion 2, mediaType
  ``application/vnd.oci.image.index.v1+json``, two manifest descriptors
  (amd64 + arm64) with platform, annotations, and sha256 digests.
- ``blobs/sha256/<digest>``: one config JSON and one manifest JSON per
  platform, plus one uncompressed tar layer and one gzip tar layer.
- config JSON: created, architecture, os, config {Env, Cmd, User,
  WorkingDir}, rootfs {type "layers", diff_ids}, history.
- manifest JSON: schemaVersion 2, mediaType
  ``application/vnd.oci.image.manifest.v1+json``, config descriptor,
  layers descriptors with digests and sizes.

Cross-check: the builder recomputes every digest from the bytes it
wrote and asserts the index descriptors match before finishing.

Usage:
    python3 examples/make-test-oci-layout.py [--out /tmp/oci-layout]
"""
import argparse
import hashlib
import io
import json
import os
import sys
import tarfile


def _blob(root, data):
    digest = 'sha256:' + hashlib.sha256(data).hexdigest()
    path = os.path.join(root, 'blobs', 'sha256', digest.split(':', 1)[1])
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as f:
        f.write(data)
    return {'mediaType': None, 'digest': digest, 'size': len(data)}


def _tar(members, gzip=False):
    buf = io.BytesIO()
    mode = 'w:gz' if gzip else 'w'
    with tarfile.open(fileobj=buf, mode=mode, format=tarfile.PAX_FORMAT) as tf:
        for name, data in members:
            ti = tarfile.TarInfo(name)
            ti.mtime = 0
            ti.uid = 0
            ti.gid = 0
            ti.uname = 'root'
            ti.gname = 'root'
            ti.mode = 0o644
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _config(arch):
    cfg = {
        'created': '2026-11-30T00:00:00Z',
        'architecture': arch,
        'os': 'linux',
        'config': {
            'User': 'app',
            'Env': ['PATH=/usr/bin', 'APP_HOME=/app'],
            'Cmd': ['/app/run'],
            'WorkingDir': '/app',
        },
        'rootfs': {'type': 'layers', 'diff_ids': []},
        'history': [{'created': '2026-11-30T00:00:00Z',
                     'created_by': 'test fixture', 'empty_layer': True}],
    }
    return json.dumps(cfg, sort_keys=True).encode()


def _manifest(cfg_desc, layers):
    m = {
        'schemaVersion': 2,
        'mediaType': 'application/vnd.oci.image.manifest.v1+json',
        'config': dict(cfg_desc, mediaType='application/vnd.oci.image.config.v1+json'),
        'layers': layers,
    }
    return json.dumps(m, sort_keys=True).encode()


def build(out):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, 'oci-layout'), 'w') as f:
        json.dump({'imageLayoutVersion': '1.0.0'}, f)
    layer_tar = _tar([('app/run', b'#!/bin/sh\necho run\n'),
                      ('app/data.txt', b'fixture data\n')])
    layer_gz = _tar([('app/extra.txt', b'extra\n')], gzip=True)
    index_manifests = []
    for arch in ('amd64', 'arm64'):
        cfg_blob = _blob(out, _config(arch))
        cfg_blob['mediaType'] = 'application/vnd.oci.image.config.v1+json'
        layer1 = _blob(out, layer_tar)
        layer1['mediaType'] = 'application/vnd.oci.image.layer.v1.tar'
        layer2 = _blob(out, layer_gz)
        layer2['mediaType'] = 'application/vnd.oci.image.layer.v1.tar+gzip'
        man_blob = _blob(out, _manifest(cfg_blob, [layer1, layer2]))
        man_blob['mediaType'] = 'application/vnd.oci.image.manifest.v1+json'
        man_blob['platform'] = {'architecture': arch, 'os': 'linux'}
        man_blob['annotations'] = {'org.opencontainers.image.title': f'test-{arch}'}
        index_manifests.append(man_blob)
    index = {
        'schemaVersion': 2,
        'mediaType': 'application/vnd.oci.image.index.v1+json',
        'manifests': index_manifests,
        'annotations': {'org.opencontainers.image.vendor': 'reanything-test'},
    }
    with open(os.path.join(out, 'index.json'), 'w') as f:
        json.dump(index, f, sort_keys=True)
    return index


def cross_check(out, index):
    for entry in index['manifests']:
        digest = entry['digest'].split(':', 1)[1]
        path = os.path.join(out, 'blobs', 'sha256', digest)
        with open(path, 'rb') as f:
            data = f.read()
        assert hashlib.sha256(data).hexdigest() == digest
        assert len(data) == entry['size']
        man = json.loads(data)
        for desc in [man['config']] + man['layers']:
            d = desc['digest'].split(':', 1)[1]
            with open(os.path.join(out, 'blobs', 'sha256', d), 'rb') as f:
                blob = f.read()
            assert hashlib.sha256(blob).hexdigest() == d
            assert len(blob) == desc['size']
    print('cross-check OK: index digests + manifest/config/layer digests all match')


def main():
    p = argparse.ArgumentParser(description='Build an OCI image-layout fixture for oci-mine.py.')
    p.add_argument('--out', default='/tmp/oci-layout')
    args = p.parse_args()
    index = build(args.out)
    cross_check(args.out, index)
    print(f"wrote {args.out} ({len(index['manifests'])} manifests: amd64 + arm64)")
    return 0


if __name__ == '__main__':
    sys.exit(main())
