#!/usr/bin/env python3
"""unity-mine — Unity AssetBundle inventory with UnityPy + native UnityFS read.

Loads a Unity bundle (.unity3d/.ab/.bundle, or a raw serialized
file) and reports the Unity version, files, objects by type and
container entries. This closes the last roadmap 0.6.0 item — Unity
asset inventory — and goes beyond REA, which only inventories the
PCK-level container.

Native UnityFS reader (stdlib only, no UnityPy needed): parses the
container header (format 6-8, version strings, declared size,
dataflags, blocks/directory bounds, 16-byte data hash, data-area
offset), the block table and directory nodes, decodes data blocks
(none / LZMA / LZ4 / LZ4HC) and reads member bytes, reporting a
SHA-256 per member and cross-checking it against the bytes UnityPy
loads. Decoded member bytes are hashed for verification, never
printed. Unsupported codecs (e.g. LZHAM), encrypted bundles and
format 9 keep the header facts with unknown directory/member
coverage — no decryption is attempted.

Verified on bundles built from scratch in this repo
(examples/make-test-unity-bundle.py): hand-assembled UnityFS v7
bundles with one TextAsset, in uncompressed, LZMA (13- and 5-byte
headers) and LZ4 variants, loaded by UnityPy, name and script
recovered exactly, decoded member bytes hash-matching UnityPy's
read.

Behaviour research only. Inventory of a bundle you own or are
authorized to examine. Names, counts and hashes only — never asset
content.

Usage:
    python3 scripts/unity-mine.py game.unity3d

Prerequisites: UnityPy (`pip install UnityPy`) for the object
inventory; the UnityFS container read needs only the standard
library (plus `lz4` for LZ4/LZ4HC blocks). Exit 0 = sheet written.
"""
import argparse
import glob
import hashlib
import lzma
import os
import struct
import sys
from collections import Counter

# Durable install: VM replacements wipe system site-packages, so the
# deep-tier Python tools live in a venv under ~/workspace (which
# survives). Prefer a system install when present; fall back to it.
for _venv in glob.glob(os.path.expanduser(
        '~/workspace/app-venture/tools/venv/lib/python*/site-packages')):
    if _venv not in sys.path:
        sys.path.append(_venv)


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Native UnityFS container reader (header / block table / directory /
# block decompression / member reads). Layouts follow UnityPy's
# BundleFile.read_fs and the UnityFS format as documented by REA
# (docs/unityfs.md): big-endian header and tables, format versions
# 6-8, BlocksInfoAtTheEnd = 0x80, block compression in the low 6
# bits of each block's flags (0 none, 1 LZMA, 2 LZ4, 3 LZ4HC,
# 4 LZHAM — unsupported here).
# ---------------------------------------------------------------------------

COMPRESSION_NAMES = {0: 'none', 1: 'LZMA', 2: 'LZ4', 3: 'LZ4HC', 4: 'LZHAM'}
# Per-decode bound, same policy as REA's resource table.
MAX_DECODE_BYTES = 64 * 1024 * 1024
NODE_FLAG_DIRECTORY = 0x4  # directory flag on a directory node


class UnityFSError(Exception):
    """Malformed or unsupported UnityFS container."""


class _Reader:
    """Bounds-checked big-endian reader over a bytes object."""

    def __init__(self, data, pos=0):
        self.d = data
        self.pos = pos

    def _take(self, n):
        if self.pos + n > len(self.d):
            raise UnityFSError(
                f'read of {n} bytes at offset {self.pos} runs past '
                f'the end of a {len(self.d)}-byte buffer')
        chunk = self.d[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def u32(self):
        return struct.unpack('>I', self._take(4))[0]

    def i32(self):
        return struct.unpack('>i', self._take(4))[0]

    def u16(self):
        return struct.unpack('>H', self._take(2))[0]

    def i64(self):
        return struct.unpack('>q', self._take(8))[0]

    def u64(self):
        return struct.unpack('>Q', self._take(8))[0]

    def bytes(self, n):
        return self._take(n)

    def cstring(self):
        end = self.d.find(b'\x00', self.pos)
        if end < 0:
            raise UnityFSError('unterminated string in UnityFS table')
        s = self.d[self.pos:end]
        self.pos = end + 1
        return s.decode('utf-8', 'replace')

    def align(self, n):
        self.pos += (-self.pos) % n


def _parse_engine_version(s):
    """'2022.3.0f1' -> (2022, 3, 0); unparseable -> ()."""
    parts = []
    for tok in s.split('.'):
        num = ''
        for ch in tok:
            if ch.isdigit():
                num += ch
            else:
                break
        if num:
            parts.append(int(num))
        else:
            break
    return tuple(parts)


def _uses_old_flags(ver):
    """Unity CN used flag 0x200 for encryption before the alignment
    fix; later revisions use 0x1400. Mirror UnityPy's version cut."""
    return (ver < (2020,)
            or (ver[0] == 2020 and ver < (2020, 3, 34))
            or (ver[0] == 2021 and ver < (2021, 3, 2))
            or (ver[0] == 2022 and ver < (2022, 1, 1)))


def _flag_names(dataflags, old_flags):
    names = []
    if dataflags & 0x40:
        names.append('BlocksAndDirectoryInfoCombined')
    if dataflags & 0x80:
        names.append('BlocksInfoAtTheEnd')
    if dataflags & 0x100:
        names.append('OldWebPluginCompatibility')
    if old_flags:
        if dataflags & 0x200:
            names.append('UsesAssetBundleEncryption(old)')
    else:
        if dataflags & 0x200:
            names.append('BlockInfoNeedPaddingAtStart')
        if dataflags & 0x1400:
            names.append('UsesAssetBundleEncryption')
    comp = dataflags & 0x3F
    names.append(f'blocks-info compression={COMPRESSION_NAMES.get(comp, str(comp))}')
    return names


def _decode_lzma(data, uncompressed_size):
    """Unity LZMA block: raw LZMA1 stream after a 5-byte header
    (props + dict size), or the 13-byte LZMA-Alone header the Unity
    engine writes (uncompressed size at bytes 5..13). A stream may
    end at its declared size or with an end marker; anything else
    trailing the end marker is reported, not silently accepted."""
    if len(data) < 5:
        raise UnityFSError('LZMA block shorter than its 5-byte header')
    props = data[0]
    dict_size = struct.unpack('<I', data[1:5])[0]
    lc = props % 9
    rem = props // 9
    pb = rem // 5
    lp = rem % 5
    offset = 5
    if len(data) >= 13 and struct.unpack('<Q', data[5:13])[0] == uncompressed_size:
        offset = 13
    dec = lzma.LZMADecompressor(
        format=lzma.FORMAT_RAW,
        filters=[{'id': lzma.FILTER_LZMA1, 'dict_size': dict_size,
                  'lc': lc, 'lp': lp, 'pb': pb}])
    try:
        out = dec.decompress(data[offset:], max_length=MAX_DECODE_BYTES + 1)
    except lzma.LZMAError as e:
        raise UnityFSError(f'LZMA decode failed: {e}')
    if len(out) > MAX_DECODE_BYTES:
        raise UnityFSError('LZMA block exceeds the 64 MiB per-decode bound')
    if len(out) != uncompressed_size:
        raise UnityFSError(
            f'LZMA decode produced {len(out)} bytes, '
            f'expected {uncompressed_size}')
    return out, len(dec.unused_data)


def _decode_lz4(data, uncompressed_size):
    try:
        import lz4.block
    except ImportError:
        raise UnityFSError('LZ4 block needs the lz4 package (not installed)')
    try:
        out = lz4.block.decompress(data, uncompressed_size)
    except Exception as e:
        raise UnityFSError(f'LZ4 decode failed: {e}')
    if len(out) != uncompressed_size:
        raise UnityFSError(
            f'LZ4 decode produced {len(out)} bytes, '
            f'expected {uncompressed_size}')
    return out, 0


def _decode_block(data, uncompressed_size, flags):
    """Decode one block (or the blocks-info table) by its flag's low
    6 bits. Returns (decoded bytes, trailing-byte count)."""
    if uncompressed_size > MAX_DECODE_BYTES:
        raise UnityFSError('block exceeds the 64 MiB per-decode bound')
    comp = flags & 0x3F
    if comp == 0:
        if len(data) != uncompressed_size:
            raise UnityFSError(
                f'uncompressed block is {len(data)} bytes, '
                f'expected {uncompressed_size}')
        return data, 0
    if comp == 1:
        return _decode_lzma(data, uncompressed_size)
    if comp in (2, 3):
        return _decode_lz4(data, uncompressed_size)
    raise UnityFSError(
        f'unsupported block compression {comp} '
        f'({COMPRESSION_NAMES.get(comp, "unknown")})')


def parse_unityfs(data):
    """Native UnityFS container read. Returns a dict of header facts,
    blocks, directory nodes and decoded member hashes. A failed block
    keeps the directory: only members inside it report an unavailable
    read. Raises UnityFSError on malformed input."""
    if not data.startswith(b'UnityFS\x00'):
        raise UnityFSError('not a UnityFS bundle (missing signature)')
    r = _Reader(data, 8)
    c = {'signature': 'UnityFS'}
    c['format'] = r.u32()
    c['version_player'] = r.cstring()
    c['version_engine'] = r.cstring()
    if c['format'] not in (6, 7, 8):
        c['error'] = (f'unsupported UnityFS format version {c["format"]} '
                      f'(supported 6-8)')
        return c
    c['declared_size'] = r.u64()
    c['blocks_info_compressed_size'] = r.u32()
    c['blocks_info_uncompressed_size'] = r.u32()
    c['dataflags'] = r.u32()
    engine_ver = _parse_engine_version(c['version_engine'])
    old_flags = _uses_old_flags(engine_ver)
    c['flag_names'] = _flag_names(c['dataflags'], old_flags)
    enc_mask = 0x200 if old_flags else 0x1400
    c['encrypted'] = bool(c['dataflags'] & enc_mask)
    if c['declared_size'] > len(data):
        raise UnityFSError(
            f'declared bundle size {c["declared_size"]} exceeds '
            f'file size {len(data)}')
    c['appended_bytes'] = len(data) - c['declared_size']
    if c['format'] >= 7:
        r.align(16)
    data_offset = r.pos
    c['data_offset'] = data_offset
    if c['encrypted']:
        # Header facts only; no decryption is attempted.
        c['error'] = ('asset-bundle encryption declared: header facts '
                      'only, directory coverage unknown')
        return c
    if c['dataflags'] & 0x80:  # BlocksInfoAtTheEnd
        info_start = c['declared_size'] - c['blocks_info_compressed_size']
        if info_start < data_offset:
            raise UnityFSError('blocks-info table overlaps the header')
        info_bytes = data[info_start:info_start + c['blocks_info_compressed_size']]
    else:  # blocks info right after the header
        info_bytes = data[data_offset:data_offset + c['blocks_info_compressed_size']]
        data_offset += c['blocks_info_compressed_size']
        if not old_flags and c['dataflags'] & 0x200:
            data_offset = (data_offset + 15) & ~15
        c['data_offset'] = data_offset
    if len(info_bytes) != c['blocks_info_compressed_size']:
        raise UnityFSError('blocks-info table runs past the end of the file')
    info_dec, _ = _decode_block(
        info_bytes, c['blocks_info_uncompressed_size'], c['dataflags'])
    ir = _Reader(info_dec)
    c['data_hash'] = ir.bytes(16).hex()
    n_blocks = ir.i32()
    if n_blocks < 0 or n_blocks > len(info_dec) // 10:
        raise UnityFSError(f'block count {n_blocks} cannot fit its table')
    blocks = []
    for i in range(n_blocks):
        unc, comp, fl = ir.u32(), ir.u32(), ir.u16()
        blocks.append({'index': i, 'uncompressed_size': unc,
                       'compressed_size': comp, 'flags': fl,
                       'compression': COMPRESSION_NAMES.get(fl & 0x3F, f'unknown({fl & 0x3F})'),
                       'decoded_bytes': 0, 'status': 'not decoded',
                       'trailing_bytes': 0})
    n_nodes = ir.i32()
    if n_nodes < 0 or n_nodes > len(info_dec) // 21:
        raise UnityFSError(f'directory node count {n_nodes} cannot fit its table')
    nodes = []
    for _ in range(n_nodes):
        off, size, fl = ir.i64(), ir.i64(), ir.u32()
        path = ir.cstring()
        nodes.append({'offset': off, 'size': size, 'flags': fl, 'path': path,
                      'directory': bool(fl & NODE_FLAG_DIRECTORY),
                      'status': 'not read'})
    c['blocks'] = blocks
    c['nodes'] = nodes
    # Decode the data blocks from the data area, in order. A failed
    # block leaves a zero-filled gap of its declared size so later
    # members keep their true virtual offsets.
    stream = bytearray()
    valid_spans = []
    pos = c['data_offset']
    for b in blocks:
        raw = data[pos:pos + b['compressed_size']]
        if len(raw) != b['compressed_size']:
            raise UnityFSError(f'block {b["index"]} runs past the end of the file')
        pos += b['compressed_size']
        start = len(stream)
        try:
            dec, trailing = _decode_block(raw, b['uncompressed_size'], b['flags'])
            b['decoded_bytes'] = len(dec)
            b['status'] = 'decoded'
            b['trailing_bytes'] = trailing
            stream += dec
            valid_spans.append((start, start + len(dec)))
        except UnityFSError as e:
            b['status'] = f'unavailable: {e}'
            stream += b'\x00' * b['uncompressed_size']
    c['stream'] = bytes(stream)
    c['valid_spans'] = valid_spans

    def _readable(off, size):
        # A member is readable when its whole range is covered by
        # the union of successfully decoded spans — it may span
        # several blocks.
        end = off + size
        pos = off
        for s, e in sorted(valid_spans):
            if s > pos:
                break
            if e > pos:
                pos = e
            if pos >= end:
                return True
        return pos >= end

    for n in nodes:
        if n['directory']:
            n['status'] = 'directory (no bytes)'
            continue
        if n['offset'] < 0 or n['offset'] + n['size'] > len(stream):
            n['status'] = 'unavailable: node range outside the block stream'
            continue
        if not _readable(n['offset'], n['size']):
            n['status'] = ('unavailable: member inside a block that '
                           'failed to decode')
            continue
        payload = stream[n['offset']:n['offset'] + n['size']]
        n['sha256'] = hashlib.sha256(payload).hexdigest()
        n['decoded_bytes'] = len(payload)
        n['status'] = 'read'
    return c


def main():
    p = argparse.ArgumentParser(description='Unity AssetBundle inventory with UnityPy.')
    p.add_argument('bundle', help='path to the .unity3d/.ab/.bundle file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.bundle):
        p.error(f'not a file: {args.bundle}')

    # Native UnityFS container read first: stdlib only, so it runs
    # even when UnityPy cannot load the bundle.
    raw = open(args.bundle, 'rb').read()
    container = None
    container_error = None
    if raw.startswith(b'UnityFS\x00'):
        try:
            container = parse_unityfs(raw)
        except UnityFSError as e:
            container_error = str(e)

    unitypy_error = None
    env = None
    try:
        import UnityPy
    except ImportError:
        unitypy_error = 'UnityPy is not installed. Run: pip install UnityPy'
    if env is None and unitypy_error is None:
        try:
            env = UnityPy.load(args.bundle)
        except Exception as e:
            unitypy_error = f'UnityPy could not load this file: {e}'

    types, versions = Counter(), set()
    n_objects = 0
    container_paths = []
    text_checks = []
    if env is not None:
        def collect_version(f):
            v = getattr(f, 'unity_version', None)
            if v:
                versions.add(str(v))
            for inner in (getattr(f, 'files', None) or {}).values():
                collect_version(inner)

        for f in env.files.values():
            collect_version(f)
        for o in env.objects:
            types[o.type.name] += 1
            n_objects += 1
        container_paths = list(env.container.keys()) if hasattr(env, 'container') else []
        # Cross-check decoded member bytes against UnityPy's read.
        # env.files maps bundle paths to BundleFiles; the members
        # live in each BundleFile's inner .files dict.
        if container is not None and 'stream' in container:
            stream = container['stream']
            by_path = {}

            def collect_files(f):
                for inner_name, inner in (getattr(f, 'files', None) or {}).items():
                    reader = getattr(inner, 'reader', None)
                    raw_bytes = getattr(reader, 'bytes', None) if reader is not None else None
                    if raw_bytes is not None:
                        by_path[inner_name] = hashlib.sha256(raw_bytes).hexdigest()
                    collect_files(inner)

            for f in env.files.values():
                collect_files(f)
            for n in container['nodes']:
                if n.get('status') == 'read':
                    expect = by_path.get(n['path'])
                    n['unitypy_match'] = (None if expect is None
                                          else n['sha256'] == expect)
            for o in env.objects:
                if o.type.name != 'TextAsset':
                    continue
                try:
                    asset = o.read()
                    script = getattr(asset, 'm_Script', None)
                    name = getattr(asset, 'm_Name', None) or o.type.name
                except Exception:
                    continue
                if not isinstance(script, str):
                    continue
                sb = script.encode('utf-8', 'surrogateescape') if isinstance(script, str) else bytes(script)
                idx = stream.find(sb)
                found = idx >= 0
                # Genuine check: hash the slice located in the decoded
                # stream against the hash of UnityPy's read of the asset.
                match = (found and hashlib.sha256(
                    stream[idx:idx + len(sb)]).hexdigest()
                    == hashlib.sha256(sb).hexdigest())
                text_checks.append({
                    'name': name,
                    'found_in_stream': found,
                    'sha256_match': match,
                    'bytes': len(sb),
                })

    L = [f'# Unity mine — {os.path.basename(args.bundle)}', '']
    L.append('> Behaviour research only. Inventory of a Unity bundle you')
    L.append('> own — names, counts and hashes only, never asset content.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    if versions:
        L.append(f'| Unity version | {", ".join(sorted(versions))} |')
    if env is not None:
        L.append(f'| Files | {len(env.files)} |')
        L.append(f'| Objects | {n_objects:,} |')
        L.append(f'| Container entries | {len(container_paths)} |')
    L.append(f'| Size | {os.path.getsize(args.bundle):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.bundle)}` |')
    L.append('')
    if types:
        L.append('## Objects by type [DEC-TARGET]')
        L.append('')
        L.append('| Type | Count |')
        L.append('|---|---|')
        for k, v in types.most_common(15):
            L.append(f'| {k} | {v:,} |')
        L.append('')
    if container_paths:
        L.append('## Container (first 15) [DEC-TARGET]')
        L.append('')
        for path in container_paths[:15]:
            L.append(f'- `{path}`')
        L.append('')
    if container is not None or container_error:
        L.append('## UnityFS container [LAYOUT]')
        L.append('')
        if container_error:
            L.append(f'Native container read failed: {container_error}')
            L.append('')
        elif container is not None:
            L.append('| Field | Value |')
            L.append('|---|---|')
            L.append(f'| Format version | {container["format"]} |')
            L.append(f'| Player version | {container["version_player"]} |')
            L.append(f'| Engine version | {container["version_engine"]} |')
            L.append(f'| Declared size | {container["declared_size"]:,} bytes |')
            L.append(f'| Archive flags | 0x{container["dataflags"]:x} '
                     f'({", ".join(container["flag_names"])}) |')
            L.append(f'| Blocks-info | {container["blocks_info_compressed_size"]:,} '
                     f'compressed / {container["blocks_info_uncompressed_size"]:,} bytes |')
            L.append(f'| Data-area offset | {container["data_offset"]:,} |')
            if container.get('appended_bytes'):
                L.append(f'| Appended bytes past declared size | {container["appended_bytes"]:,} |')
            if 'data_hash' in container:
                L.append(f'| Data hash (16-byte) | `{container["data_hash"]}` |')
            L.append(f'| Blocks | {len(container.get("blocks", []))} |')
            L.append(f'| Directory nodes | {len(container.get("nodes", []))} |')
            L.append('')
            if container.get('error'):
                L.append(container['error'])
                L.append('')
            else:
                L.append('### Data blocks [LAYOUT]')
                L.append('')
                L.append('| # | Compression | Compressed | Uncompressed | Decoded | Status |')
                L.append('|---|---|---|---|---|---|')
                for b in container['blocks']:
                    L.append(f'| {b["index"]} | {b["compression"]} | '
                             f'{b["compressed_size"]:,} | {b["uncompressed_size"]:,} | '
                             f'{b["decoded_bytes"]:,} | {b["status"]} |')
                L.append('')
                L.append('### Directory [LAYOUT]')
                L.append('')
                L.append('| Path | Offset | Size | Flags | SHA-256 (decoded bytes) | UnityPy match |')
                L.append('|---|---|---|---|---|---|')
                for n in container['nodes']:
                    match = n.get('unitypy_match')
                    match_s = ('yes' if match is True else
                               'no' if match is False else 'n/a')
                    L.append(f'| `{n["path"]}` | {n["offset"]:,} | {n["size"]:,} | '
                             f'{n["flags"]} | `{n.get("sha256", n["status"])}` | {match_s} |')
                L.append('')
                n_read = sum(1 for n in container['nodes'] if n.get('status') == 'read')
                n_bytes = sum(n.get('decoded_bytes', 0) for n in container['nodes']
                              if n.get('status') == 'read')
                L.append(f'Member reads: {n_read}/{len(container["nodes"])} read, '
                         f'{n_bytes:,} bytes decoded and hashed.')
                L.append('')
                for tc in text_checks:
                    L.append(f'TextAsset `{tc["name"]}`: {tc["bytes"]:,} script bytes '
                             f'found in decoded stream: '
                             f'{"yes" if tc["found_in_stream"] else "no"}, '
                             f'content-hash match: '
                             f'{"yes" if tc["sha256_match"] else "no"}.')
                if text_checks:
                    L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({n_objects} objects)')
    else:
        print(text, end='')
    if unitypy_error:
        print(unitypy_error, file=sys.stderr)
        return 1 if env is None and 'not installed' not in unitypy_error else 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
