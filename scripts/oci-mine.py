#!/usr/bin/env python3
"""oci-mine — OCI image-layout directory reader.

Reads an OCI image-layout directory (``oci-layout`` + ``index.json`` +
content-addressable blobs) without decompressing any layer and without
any registry access, and reports the layout version, the index tree,
every image (config, architecture, platform, layers with digest
verification), and every blob (media type, size, digest check).

Behaviour research only. Inventory of an image layout you own or are
authorized to examine. No layer is extracted, no registry is
contacted, no image is run.

Format (OCI image spec, verified against REA 7.0.0's
``inspect-oci-image-layout`` on the same fixture):
  ``oci-layout``: ``{"imageLayoutVersion": "1.0.0"}``.
  ``index.json``: an index (media type
    ``application/vnd.oci.image.index.v1+json``) whose manifests
    point at image manifests or nested indexes; nested indexes are
    followed to depth 4.
  Image manifest: config descriptor + layer descriptors; the config
    blob is an image configuration (architecture, os, variant,
    created, author, user, env, entrypoint, cmd, working dir, exposed
    ports, volumes, labels, rootfs diff_ids, history).
  Every descriptor digest is recomputed over the stored blob and
    reported valid or INVALID; a missing blob is reported, not
    invented. ``oci-layout`` and ``index.json`` digests are reported
    for the whole directory snapshot.

Verified targets: the hand-built fixture ``/tmp/oci-layout``
(``examples/make-test-oci-layout.py`` — layout 1.0.0, index with
amd64 + arm64 manifests, config + manifest + layer blobs, digest
cross-check) — every digest, platform, config field and layer
matches REA 7.0.0's output on the same directory.

Usage:
    python3 scripts/oci-mine.py /path/to/oci-layout-dir
    python3 scripts/oci-mine.py /path/to/oci-layout-dir --out sheet.md

Prerequisites: Python 3.8+ (standard library only).
Exit 0 = sheet written.
"""
import argparse
import hashlib
import json
import os
import sys

MAX_JSON_BYTES = 1024 * 1024
MAX_BLOB_BYTES = 64 * 1024 * 1024
MAX_ENTRIES = 4096
MAX_INDEX_DEPTH = 4

INDEX_MEDIA = 'application/vnd.oci.image.index.v1+json'
MANIFEST_MEDIA = 'application/vnd.oci.image.manifest.v1+json'


class OciError(Exception):
    pass


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def _digest_ok(digest, path):
    if not digest or not digest.startswith('sha256:'):
        return None
    return _sha256_file(path) == digest[len('sha256:'):]


def _load_json(path, what):
    if os.path.getsize(path) > MAX_JSON_BYTES:
        raise OciError(f'{what} exceeds the supported bound {MAX_JSON_BYTES:,} bytes')
    with open(path, 'r', encoding='utf-8') as f:
        try:
            return json.load(f)
        except json.JSONDecodeError as e:
            raise OciError(f'{what} is not valid JSON: {e}')


def _blob_path(root, digest):
    if not digest or ':' not in digest:
        return None
    algo, _, hexpart = digest.partition(':')
    if algo != 'sha256':
        return None
    path = os.path.join(root, 'blobs', 'sha256', hexpart)
    return path if os.path.isfile(path) else None


def parse_layout(root):
    if not os.path.isdir(root):
        raise OciError(f'not a directory: {root}')
    layout_path = os.path.join(root, 'oci-layout')
    if not os.path.isfile(layout_path):
        raise OciError('no oci-layout file — not an OCI image-layout directory')
    layout = _load_json(layout_path, 'oci-layout')
    index_path = os.path.join(root, 'index.json')
    if not os.path.isfile(index_path):
        raise OciError('no index.json file')
    index = _load_json(index_path, 'index.json')

    blobs = {}
    blobs_dir = os.path.join(root, 'blobs', 'sha256')
    if os.path.isdir(blobs_dir):
        for name in os.listdir(blobs_dir):
            p = os.path.join(blobs_dir, name)
            if os.path.isfile(p):
                blobs[f'sha256:{name}'] = {'path': p, 'size': os.path.getsize(p)}

    out = {'layout_version': layout.get('imageLayoutVersion'),
           'layout_digest': 'sha256:' + _sha256_file(layout_path),
           'index_digest': 'sha256:' + _sha256_file(index_path),
           'indexes': [], 'images': [], 'anomalies': []}

    def _read_blob(desc, what):
        digest = desc.get('digest')
        path = _blob_path(root, digest)
        if path is None:
            out['anomalies'].append(f'{what}: blob {digest} missing from blobs/sha256/')
            return None, None
        if os.path.getsize(path) > MAX_BLOB_BYTES:
            out['anomalies'].append(f'{what}: blob {digest} exceeds the supported bound')
            return None, None
        ok = _digest_ok(digest, path)
        if ok is False:
            out['anomalies'].append(f'{what}: blob {digest} digest mismatch')
        return path, ok

    def _walk_index(idx, depth, path_label):
        if depth > MAX_INDEX_DEPTH:
            out['anomalies'].append(f'{path_label}: index nesting exceeds depth {MAX_INDEX_DEPTH}')
            return
        rec = {'digest': idx.get('digest'), 'media_type': idx.get('mediaType'),
               'schema_version': idx.get('schemaVersion'), 'depth': depth,
               'entries': []}
        for m in idx.get('manifests', []):
            entry = {'media_type': m.get('mediaType'), 'digest': m.get('digest'),
                     'size': m.get('size'), 'platform': m.get('platform') or {},
                     'annotations': m.get('annotations') or {}}
            rec['entries'].append(entry)
            if m.get('mediaType') == INDEX_MEDIA:
                path, _ = _read_blob(m, f'nested index {m.get("digest")}')
                if path:
                    _walk_index(_load_json(path, 'nested index'), depth + 1,
                                f'nested index {m.get("digest")}')
            elif m.get('mediaType') == MANIFEST_MEDIA:
                _read_manifest(m)
        out['indexes'].append(rec)

    def _read_manifest(manifest_desc):
        path, _ = _read_blob(manifest_desc, f'manifest {manifest_desc.get("digest")}')
        if path is None:
            return
        manifest = _load_json(path, 'image manifest')
        img = {'digest': manifest_desc.get('digest'),
               'media_type': manifest_desc.get('mediaType'),
               'config_digest': (manifest.get('config') or {}).get('digest'),
               'layers': [], 'config': None}
        for layer in manifest.get('layers', []):
            lpath = _blob_path(root, layer.get('digest'))
            ok = None
            if lpath is not None:
                ok = _digest_ok(layer.get('digest'), lpath)
                if ok is False:
                    out['anomalies'].append(
                        f"layer {layer.get('digest')}: digest mismatch")
            else:
                out['anomalies'].append(
                    f"layer {layer.get('digest')}: blob missing from blobs/sha256/")
            img['layers'].append({'media_type': layer.get('mediaType'),
                                  'digest': layer.get('digest'),
                                  'size': layer.get('size'),
                                  'digest_valid': ok})
        cfg_desc = manifest.get('config') or {}
        cpath, _ = _read_blob(cfg_desc, f'config {cfg_desc.get("digest")}')
        if cpath:
            cfg = _load_json(cpath, 'image config')
            img['config'] = {
                'architecture': cfg.get('architecture'), 'os': cfg.get('os'),
                'variant': cfg.get('variant'), 'created': cfg.get('created'),
                'author': cfg.get('author'),
                'config': cfg.get('config') or {},
                'rootfs_diff_ids': (cfg.get('rootfs') or {}).get('diff_ids') or [],
                'history': cfg.get('history') or []}
        out['images'].append(img)

    _walk_index(index, 0, 'index.json')
    if len(out['indexes']) + len(out['images']) > MAX_ENTRIES:
        raise OciError(f'entry count exceeds the supported bound {MAX_ENTRIES}')
    return out


def _platform(p):
    parts = [p.get('os'), p.get('architecture'), p.get('variant')]
    return '/'.join(x for x in parts if x) or '—'


def main():
    p = argparse.ArgumentParser(description='OCI image-layout directory reader (no decompression, no registry).')
    p.add_argument('layout', help='path to the OCI image-layout directory')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    try:
        r = parse_layout(args.layout)
    except OciError as e:
        p.error(str(e))

    L = [f'# oci mine — {os.path.basename(os.path.abspath(args.layout))}', '']
    L.append('> Behaviour research only. Inventory of an image layout you')
    L.append('> own or are authorized to examine. No layer is decompressed,')
    L.append('> no registry is contacted, no image is run.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f"| Layout version | {r['layout_version'] or '—'} |")
    L.append(f"| oci-layout digest | `{r['layout_digest']}` |")
    L.append(f"| index.json digest | `{r['index_digest']}` |")
    L.append(f"| Indexes | {len(r['indexes'])} |")
    L.append(f"| Images | {len(r['images'])} |")
    L.append(f"| Anomalies | {len(r['anomalies'])} |")
    L.append('')
    L.append('## Indexes')
    L.append('')
    for idx in r['indexes']:
        L.append(f"### Index (depth {idx['depth']})")
        L.append('')
        L.append('| Manifest | Media type | Size | Platform |')
        L.append('|---|---|---|---|')
        for e in idx['entries']:
            ann = e['annotations']
            title = ann.get('org.opencontainers.image.title', '')
            label = f" `{title}`" if title else ''
            L.append(f"| `{e['digest'] or '—'}`{label} | {e['media_type'] or '—'} | "
                     f"{e['size'] if e['size'] is not None else '—'} | {_platform(e['platform'])} |")
        L.append('')
    for img in r['images']:
        L.append(f"## Image `{img['digest']}`")
        L.append('')
        cfg = img['config'] or {}
        c = cfg.get('config') or {}
        L.append(f"- Architecture: {cfg.get('architecture') or '—'} / {cfg.get('os') or '—'}"
                 + (f" / {cfg['variant']}" if cfg.get('variant') else ''))
        L.append(f"- Created: {cfg.get('created') or '—'}")
        L.append(f"- Author: {cfg.get('author') or '—'}")
        L.append(f"- Config digest: `{img['config_digest'] or '—'}`")
        env = c.get('Env') or []
        env_names = [e.split('=', 1)[0] for e in env]
        L.append(f"- Env: {len(env)} variable(s) — names only: "
                 + (', '.join(f'`{n}`' for n in env_names) if env_names else 'none'))
        L.append(f"- Entrypoint: {c.get('Entrypoint') or '—'}")
        L.append(f"- Cmd: {c.get('Cmd') or '—'}")
        L.append(f"- Working dir: {c.get('WorkingDir') or '—'}")
        L.append(f"- User: {c.get('User') or '—'}")
        ports = c.get('ExposedPorts') or {}
        L.append(f"- Exposed ports: {', '.join(sorted(ports)) if ports else 'none'}")
        vols = c.get('Volumes') or {}
        L.append(f"- Volumes: {', '.join(sorted(vols)) if vols else 'none'}")
        labels = c.get('Labels') or {}
        L.append(f"- Labels: {len(labels)}")
        for k in sorted(labels):
            L.append(f"  - `{k}`: {labels[k]}")
        L.append(f"- rootfs diff_ids: {len(cfg.get('rootfs_diff_ids') or [])}")
        hist = cfg.get('history') or []
        L.append(f"- History: {len(hist)} entr{'y' if len(hist) == 1 else 'ies'}")
        for h in hist:
            by = h.get('created_by') or ''
            L.append(f"  - {h.get('created') or '—'}: {by}"
                     + (' (empty layer)' if h.get('empty_layer') else ''))
        L.append('')
        L.append('| Layer | Media type | Size | Digest valid |')
        L.append('|---|---|---|---|')
        for l in img['layers']:
            valid = '—' if l['digest_valid'] is None else ('yes' if l['digest_valid'] else 'NO')
            L.append(f"| `{l['digest'] or '—'}` | {l['media_type'] or '—'} | "
                     f"{l['size'] if l['size'] is not None else '—'} | {valid} |")
        L.append('')
    if r['anomalies']:
        L.append('## Anomalies')
        L.append('')
        for a in r['anomalies']:
            L.append(f'- {a}')
        L.append('')
    L.append('## Limitations')
    L.append('')
    L.append('- Layers are never decompressed or extracted; only their')
    L.append('  descriptors and digest checks are reported.')
    L.append('- No registry is contacted; blobs must be present under')
    L.append('  blobs/sha256/ to be digest-checked.')
    L.append('- Environment-variable values are withheld by design; only')
    L.append('  names are listed.')
    L.append('- Index nesting is followed to depth 4.')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f"sheet written to {args.out} ({len(r['images'])} image(s), "
              f"{sum(len(i['layers']) for i in r['images'])} layer(s))")
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
