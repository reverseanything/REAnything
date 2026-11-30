#!/usr/bin/env python3
"""make-test-unity-bundle.py — build a minimal real Unity AssetBundle.

Hand-assembles a UnityFS v7 bundle containing one serialized file
with one TextAsset, using the exact layouts UnityPy's own reader
expects. This is the test fixture for scripts/unity-mine.py — no
Unity editor, no downloaded game, just the documented formats.

Lessons baked in (each one cost a failed load):
- The bundle header and blocks info are BIG-endian (UnityPy's
  EndianBinaryReader defaults to ">").
- The serialized file header is BIG-endian too; the endian byte
  after it switches the body to little-endian.
- ObjectReader.align_stream() aligns to 4, not 8 — the path_id
  must sit at a 4-aligned offset.
- Files under 128 bytes are classified ResourceFile by UnityPy's
  check_file_type, so the script text is long enough to push the
  serialized file past 128 bytes.
- ArchiveFlags (new): BlocksInfoAtTheEnd is 0x80, not 0x40.
- In a GGUF-style trap of the same kind: field order matters —
  tensor info is name, n_dims, dims, type, offset.
- Block compression: the blocks-info table stays uncompressed
  (dataflags 0x80 only); each data block carries its own
  compression in its flags' low 6 bits (0 none, 1 LZMA, 2 LZ4,
  3 LZ4HC). LZMA uses the 5-byte header Unity writes (props +
  dict size, uncompressed size taken from the block table) by
  default; --lzma-header 13 writes the generic LZMA-Alone header
  with the size field instead, which UnityPy rejects but the
  native reader still decodes. LZ4/LZ4HC use lz4.block with
  store_size=False. --blocks splits the serialized file across N
  blocks so member reads spanning blocks are exercised; the
  default (none, 1 block) is byte-identical to the original
  builder output.

Usage:
    python3 examples/make-test-unity-bundle.py [output.unity3d]
        [--compression {none,lzma,lz4,lz4hc}] [--lzma-header {13,5}]
        [--blocks N]
"""
import argparse
import lzma
import struct

COMPRESSION_FLAGS = {'none': 0, 'lzma': 1, 'lz4': 2, 'lz4hc': 3}


def _compress_lzma(data, header=5):
    """Unity LZMA block: raw LZMA1 stream, same filter settings
    UnityPy's compressor uses (dict 8 MiB, lc 3, lp 0, pb 2).
    Default 5-byte header is what Unity writes; 13 adds the
    LZMA-Alone uncompressed-size field (generic form)."""
    comp = lzma.LZMACompressor(
        format=lzma.FORMAT_RAW,
        filters=[{'id': lzma.FILTER_LZMA1, 'dict_size': 0x800000,
                  'lc': 3, 'lp': 0, 'pb': 2,
                  'mode': lzma.MODE_NORMAL, 'mf': lzma.MF_BT4,
                  'nice_len': 123}])
    body = comp.compress(data) + comp.flush()
    if header == 13:
        return struct.pack('<BIQ', 0x5D, 0x800000, len(data)) + body
    return struct.pack('<BI', 0x5D, 0x800000) + body


def _compress_lz4(data, hc=False):
    import lz4.block
    mode = 'high_compression' if hc else 'default'
    return lz4.block.compress(data, mode=mode, store_size=False)


def _compress(data, compression, lzma_header):
    if compression == 'none':
        return data
    if compression == 'lzma':
        return _compress_lzma(data, lzma_header)
    if compression == 'lz4':
        return _compress_lz4(data, hc=False)
    if compression == 'lz4hc':
        return _compress_lz4(data, hc=True)
    raise ValueError(f'unknown compression: {compression}')


def align(b, n):
    return b + b'\x00' * ((-len(b)) % n)


def ustr(s):
    return struct.pack('<I', len(s)) + s + b'\x00' * ((-len(s)) % 4)


def build(script_text, compression='none', lzma_header=5, n_blocks=1):
    if n_blocks < 1:
        raise ValueError('blocks must be >= 1')
    obj = ustr(b'greeting') + ustr(script_text)
    meta = struct.pack('<IIII', 0, 0, 17, 0)
    meta += b'\x00' + b'\x00\x00\x00'
    meta += b'2022.3.0f1\x00'
    meta += struct.pack('<i', 19)  # StandaloneWindows64
    meta += b'\x00'  # enable_type_tree = False
    meta += struct.pack('<i', 1)  # type count
    meta += struct.pack('<i', 49) + b'\x00' + struct.pack('<h', -1) + b'\x00' * 16
    meta += struct.pack('<i', 1)  # object count
    meta = align(meta, 4)  # ObjectReader.align_stream() aligns to 4
    meta += struct.pack('<q', 1001)  # path_id
    meta += struct.pack('<I', 0)  # byte_start
    meta += struct.pack('<I', len(obj))  # byte_size
    meta += struct.pack('<i', 0)  # type_id
    meta += struct.pack('<i', 0)  # script count
    meta += struct.pack('<i', 0)  # externals count
    meta += b'\x00'  # userInformation
    meta = align(meta, 8)
    data_offset = len(meta)
    serialized = struct.pack('>IIII', len(meta), len(meta) + len(obj), 17, data_offset) + meta[16:] + obj

    # Split the serialized file across N data blocks (each block
    # compressed on its own) and describe them in the blocks info.
    flag = COMPRESSION_FLAGS[compression]
    bounds = [round(i * len(serialized) / n_blocks) for i in range(n_blocks + 1)]
    chunks = [serialized[bounds[i]:bounds[i + 1]] for i in range(n_blocks)]
    block_entries = []
    data_area = b''
    for chunk in chunks:
        comp = _compress(chunk, compression, lzma_header)
        block_entries.append((len(chunk), len(comp), flag))
        data_area += comp
    blocks_info = b'\x00' * 16 + struct.pack('>i', len(block_entries))
    for unc, comp, fl in block_entries:
        blocks_info += struct.pack('>IIH', unc, comp, fl)
    blocks_info += struct.pack('>i', 1)
    blocks_info += struct.pack('>qqI', 0, len(serialized), 0) + b'CAB-test\x00'
    hdr = b'UnityFS\x00' + struct.pack('>I', 7) + b'2022.3.0f1\x00' + b'2022.3.0f1\x00'
    body = hdr + struct.pack('>Q', 0) + struct.pack('>III', len(blocks_info), len(blocks_info), 0x80)
    body = align(body, 16)
    start = len(body)
    total = start + len(data_area) + len(blocks_info)
    body = body[:len(hdr)] + struct.pack('>Q', total) + body[len(hdr) + 8:]
    return body + data_area + blocks_info


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description='Build a minimal real Unity AssetBundle fixture.')
    ap.add_argument('output', nargs='?', default='/tmp/test.unity3d')
    ap.add_argument('--compression', choices=list(COMPRESSION_FLAGS),
                    default='none', help='data-block compression (default: none)')
    ap.add_argument('--lzma-header', type=int, choices=[13, 5], default=5,
                    help='LZMA header bytes: 5 (Unity) or 13 (generic LZMA-Alone)')
    ap.add_argument('--blocks', type=int, default=1,
                    help='split the serialized file across N data blocks')
    args = ap.parse_args()
    data = build(b'hello unity - this is a test text asset for the REAnything unity miner',
                 compression=args.compression, lzma_header=args.lzma_header,
                 n_blocks=args.blocks)
    with open(args.output, 'wb') as f:
        f.write(data)
    print(f'wrote {args.output} ({len(data)} bytes, {args.compression}, {args.blocks} block(s))')
