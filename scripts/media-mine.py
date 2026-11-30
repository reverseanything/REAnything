#!/usr/bin/env python3
"""media-mine.py — media asset header evidence sheet (RIFF/WAV, Ogg, Bink 2,
Vulkan pipeline cache).

Parses media container headers only — no audio is decoded, no samples
are printed, no frame or cache payload bytes are read:

- RIFF/WAVE: chunk inventory (id + size), audio format, channels,
  sample rate, frame count, duration.
- Ogg: per-page capture pattern, version, header type, granule
  position, bitstream serial, page sequence, segment count, payload
  size, and CRC validity (Ogg CRC-32, poly 0x04C11DB7, CRC field
  zeroed for the check).
- Bink 2: signature + revision, frame count, largest frame size,
  width, height, frame rate, video flags, audio track count, and per
  track max decoded size, sample rate, raw flags and ID; frame-offset
  table region. Field offsets follow FFmpeg libavformat/bink.c
  read_header and vgmstream src/meta/bik.c (all little-endian):
  revision at 3, file size at 4 (stored value + 8), frame count at 8,
  largest frame at 12, width at 20, height at 24, fps num/den at
  28/32, video flags at 36, audio track count at 40; revisions i/j/k
  carry one more header word at 44 before the track tables; then per
  track max decoded size (u32), sample rate + flags (u16 + u16),
  track ID (u32); the frame-offset table holds frame_count + 1 u32
  entries, the last equal to the file size. Tables are not located
  when the revision is outside FFmpeg's probe set (a,d,f,g,h,i,j,k)
  or when video flags 0x4 or 0x10000 are set — vgmstream reads
  further header words there that FFmpeg does not, so the FFmpeg
  walk cannot place the tables. More than 256 audio tracks is
  malformed, as in both demuxers.
- Vulkan pipeline cache: VersionOne header (VkPipelineCacheHeader-
  VersionOne, all little-endian): headerSize u32 = 32 at 0,
  headerVersion u32 = 1 at 4, vendorID u32 at 8, deviceID u32 at 12,
  pipelineCacheUUID 16 bytes at 16; the header is 32 bytes and the
  rest of the file is opaque vendor-private cache data.

Verified on a real .wav written by Python's `wave` module (1 channel,
16-bit, 8000 Hz, 8000 frames, 1.0 s), a hand-built valid OggS page
(serial 0x12345678, sequence 0, 1 segment, CRC valid), a hand-built
Bink 2 file (revision i, 3 frames, 640x360, 30000/1001 fps, 1 audio
track at 48000 Hz stereo DCT, frame-offset table of 4 entries) and a
hand-built Vulkan pipeline-cache file (headerSize 32, headerVersion 1,
vendorID 0x10de, deviceID 0x2684, 16-byte UUID, 64 opaque bytes) —
see examples/make-test-bink-vulkan.py, which also re-checks every
Bink 2 field at its absolute offset independently of its own builder.

Behaviour research only. Static analysis of a media file you own or
are authorized to examine.

Usage:
    python3 scripts/media-mine.py clip.wav
    python3 scripts/media-mine.py clip.bk2 --out sheet.md
    python3 scripts/media-mine.py cache.bin --out sheet.md

Prerequisites: Python 3.8+ (stdlib only). Exit 0 = sheet written,
exit 2 = not a RIFF/WAVE, Ogg, Bink 2 or Vulkan pipeline-cache file
(or a truncated/malformed header of one).
"""
import argparse
import hashlib
import os
import struct
import sys
import wave
from collections import Counter

OGG_POLY = 0x04C11DB7

# FFmpeg bink.c probe(): the KB2 revisions it recognises. vgmstream notes
# bik2 revisions a,d,f,g,h,i,j,k,m,n exist, but for m/n it skips one more
# header word that FFmpeg does not, so the FFmpeg walk cannot place the
# tables there either.
BINK_FFMPEG_REVISIONS = frozenset('adfghijk')
BINK_EXTRA_WORD_REVISIONS = frozenset('ijk')  # FFmpeg skips 4 bytes
BINK_MAX_AUDIO_TRACKS = 256
BINK_FIXED_HEADER_SIZE = 44

VULKAN_HEADER_SIZE = 32
VULKAN_HEADER_VERSION_ONE = 1


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def _ogg_table():
    table = []
    for i in range(256):
        r = i << 24
        for _ in range(8):
            r = ((r << 1) ^ OGG_POLY) & 0xFFFFFFFF if r & 0x80000000 else (r << 1) & 0xFFFFFFFF
        table.append(r)
    return table


OGG_TABLE = _ogg_table()


def ogg_crc(data):
    crc = 0
    for b in data:
        crc = ((crc << 8) & 0xFFFFFFFF) ^ OGG_TABLE[((crc >> 24) ^ b) & 0xFF]
    return crc


def parse_riff(path):
    """Return (chunks, wave_params) or raise ValueError."""
    with open(path, 'rb') as f:
        head = f.read(12)
    if len(head) < 12 or head[0:4] != b'RIFF' or head[8:12] != b'WAVE':
        raise ValueError('not RIFF/WAVE')
    chunks = []
    with open(path, 'rb') as f:
        f.seek(12)
        size = os.path.getsize(path)
        while f.tell() + 8 <= size:
            cid, csize = struct.unpack('<4sI', f.read(8))
            try:
                name = cid.decode('ascii')
            except UnicodeDecodeError:
                name = repr(cid)
            chunks.append((name, csize))
            f.seek(csize + (csize % 2), 1)  # chunks are word-aligned
    try:
        with wave.open(path, 'rb') as w:
            params = {
                'channels': w.getnchannels(),
                'sampwidth': w.getsampwidth(),
                'framerate': w.getframerate(),
                'frames': w.getnframes(),
            }
    except wave.Error as e:
        raise ValueError(f'wave module cannot parse this RIFF: {e}')
    params['duration_s'] = params['frames'] / params['framerate'] if params['framerate'] else 0
    return chunks, params


def parse_ogg(path):
    """Return a list of page dicts or raise ValueError."""
    with open(path, 'rb') as f:
        data = f.read()
    if len(data) < 27 or data[0:4] != b'OggS':
        raise ValueError('not Ogg (missing OggS capture pattern)')
    pages = []
    off = 0
    while off + 27 <= len(data):
        if data[off:off + 4] != b'OggS':
            break
        version = data[off + 4]
        htype = data[off + 5]
        granule = struct.unpack('<q', data[off + 6:off + 14])[0]
        serial = struct.unpack('<I', data[off + 14:off + 18])[0]
        seq = struct.unpack('<I', data[off + 18:off + 22])[0]
        stored_crc = struct.unpack('<I', data[off + 22:off + 26])[0]
        nseg = data[off + 26]
        seg_table = data[off + 27:off + 27 + nseg]
        if len(seg_table) < nseg:
            raise ValueError(f'Ogg page at offset {off}: truncated segment table')
        payload_len = sum(seg_table)
        page_end = off + 27 + nseg + payload_len
        if page_end > len(data):
            raise ValueError(f'Ogg page at offset {off}: truncated payload')
        zeroed = bytearray(data[off:page_end])
        zeroed[22:26] = b'\x00\x00\x00\x00'
        pages.append({
            'offset': off, 'version': version, 'header_type': htype,
            'granule': granule, 'serial': serial, 'sequence': seq,
            'segments': nseg, 'payload': payload_len,
            'crc_ok': ogg_crc(bytes(zeroed)) == stored_crc,
        })
        off = page_end
    if not pages:
        raise ValueError('no complete Ogg pages found')
    return pages


def _u32(data, off):
    return struct.unpack_from('<I', data, off)[0]


def _u16(data, off):
    return struct.unpack_from('<H', data, off)[0]


def parse_bink2(path):
    """Return a Bink 2 header dict or raise ValueError.

    Layout (FFmpeg bink.c read_header, vgmstream bik.c, multimedia.cx
    Bink Container wiki): all values little-endian, offsets absolute.
    """
    with open(path, 'rb') as f:
        data = f.read()
    size = len(data)
    if size < 4 or data[0:3] != b'KB2' or not (0x61 <= data[3] <= 0x7A):
        raise ValueError('not Bink 2 (missing KB2 + lowercase revision)')
    if size < BINK_FIXED_HEADER_SIZE:
        raise ValueError(f'truncated Bink 2 header: {size} bytes, need '
                         f'{BINK_FIXED_HEADER_SIZE}')
    revision = chr(data[3])
    declared_size = _u32(data, 4) + 8
    info = {
        'revision': revision,
        'declared_size': declared_size,
        'actual_size': size,
        'frame_count': _u32(data, 8),
        'largest_frame': _u32(data, 12),
        'width': _u32(data, 20),
        'height': _u32(data, 24),
        'fps_num': _u32(data, 28),
        'fps_den': _u32(data, 32),
        'video_flags': _u32(data, 36),
        'track_count': _u32(data, 40),
        'extra_word': revision in BINK_EXTRA_WORD_REVISIONS,
        'ffmpeg_revision': revision in BINK_FFMPEG_REVISIONS,
        'tracks': None, 'table_offset': None, 'table_size': None,
        'table_entries': None, 'frames_offset': None, 'frames_size': None,
        'limitations': [],
    }
    if declared_size == size:
        info['extent'] = 'consistent'
    elif declared_size > size:
        info['extent'] = 'truncated'
    else:
        info['extent'] = 'trailing-bytes'
    if info['track_count'] > BINK_MAX_AUDIO_TRACKS:
        raise ValueError(f"malformed Bink 2: {info['track_count']} audio tracks "
                         f'(max {BINK_MAX_AUDIO_TRACKS})')
    # vgmstream reads further header words after video flags 0x4 (+12
    # bytes, 6 u16) or 0x10000 (+24 bytes, 12 u16) that FFmpeg does not;
    # the FFmpeg walk cannot place the tables then.
    if not info['ffmpeg_revision']:
        info['limitations'].append(
            f"revision '{revision}' is outside FFmpeg's probe set "
            f'(a,d,f,g,h,i,j,k): track tables not located')
    elif info['video_flags'] & 0x4 or info['video_flags'] & 0x10000:
        info['limitations'].append(
            f"video flags 0x{info['video_flags']:08x} set 0x4 or 0x10000: "
            'vgmstream reads further header words FFmpeg does not, '
            'track tables not located')
    if info['limitations']:
        return info

    cur = BINK_FIXED_HEADER_SIZE + (4 if info['extra_word'] else 0)
    need = cur + 12 * info['track_count']
    if need > size:
        raise ValueError(f'truncated Bink 2 audio track tables: need '
                         f'{need} bytes, have {size}')
    tracks = []
    max_sizes = [_u32(data, cur + 4 * i) for i in range(info['track_count'])]
    cur += 4 * info['track_count']
    rates_flags = [(_u16(data, cur + 4 * i), _u16(data, cur + 4 * i + 2))
                   for i in range(info['track_count'])]
    cur += 4 * info['track_count']
    ids = [_u32(data, cur + 4 * i) for i in range(info['track_count'])]
    cur += 4 * info['track_count']
    for i in range(info['track_count']):
        rate, flags = rates_flags[i]
        tracks.append({
            'max_decoded_size': max_sizes[i],
            'sample_rate': rate,
            'flags': flags,
            'stereo': bool(flags & 0x2000),
            'codec': 'DCT' if flags & 0x1000 else 'RDFT',
            'id': ids[i],
        })
    info['tracks'] = tracks

    # Frame-offset table: frame_count + 1 u32 entries, the last equal to
    # the file size (multimedia.cx wiki; vgmstream checks the trailing
    # word). A table that ends past EOF is not listed.
    info['table_offset'] = cur
    info['table_size'] = (info['frame_count'] + 1) * 4
    if cur + info['table_size'] > size:
        info['limitations'].append(
            f"frame-offset table at {cur} + {info['table_size']} bytes ends "
            f'past EOF ({size} bytes): table not listed')
        info['table_offset'] = None
        info['table_size'] = None
        return info
    entries = [_u32(data, cur + 4 * i)
               for i in range(info['frame_count'] + 1)]
    info['table_entries'] = entries
    info['first_frame_offset'] = entries[0] & ~1 if entries else None
    info['last_entry_is_file_size'] = (
        entries[-1] == declared_size if entries else False)
    frames_off = cur + info['table_size']
    if frames_off < size:
        info['frames_offset'] = frames_off
        info['frames_size'] = size - frames_off
    if info['first_frame_offset'] is not None and \
            info['first_frame_offset'] != frames_off:
        info['limitations'].append(
            f"first frame offset {info['first_frame_offset']} != table end "
            f'{frames_off}')
    return info


def parse_vulkan(path):
    """Return a Vulkan pipeline-cache header dict or raise ValueError.

    VkPipelineCacheHeaderVersionOne, all little-endian, tight packing,
    32 bytes total: headerSize u32 at 0, headerVersion u32 at 4,
    vendorID u32 at 8, deviceID u32 at 12, pipelineCacheUUID 16 bytes
    at 16. Detection is headerSize 32 + headerVersion 1.
    """
    with open(path, 'rb') as f:
        data = f.read()
    size = len(data)
    if size < 8:
        raise ValueError('not a Vulkan pipeline cache (fewer than 8 bytes)')
    header_size = _u32(data, 0)
    header_version = _u32(data, 4)
    if header_size != VULKAN_HEADER_SIZE or \
            header_version != VULKAN_HEADER_VERSION_ONE:
        raise ValueError(
            f'not a Vulkan pipeline cache (headerSize {header_size}, '
            f'headerVersion {header_version}; need 32 and 1)')
    if size < VULKAN_HEADER_SIZE:
        raise ValueError(f'truncated Vulkan pipeline cache header: {size} '
                         f'bytes, need {VULKAN_HEADER_SIZE}')
    return {
        'header_size': header_size,
        'header_version': header_version,
        'vendor_id': _u32(data, 8),
        'device_id': _u32(data, 12),
        'uuid': bytes(data[16:32]),
        'opaque_size': size - VULKAN_HEADER_SIZE,
        'actual_size': size,
    }


def main():
    p = argparse.ArgumentParser(
        description='Static evidence sheet for RIFF/WAVE, Ogg, Bink 2 and '
                    'Vulkan pipeline-cache media headers.')
    p.add_argument('media', help='path to the media file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.media):
        p.error(f'not a file: {args.media}')
    with open(args.media, 'rb') as f:
        magic = f.read(12)
    try:
        if magic[0:4] == b'RIFF' and magic[8:12] == b'WAVE':
            kind = 'RIFF/WAVE'
            chunks, params = parse_riff(args.media)
            pages = bink = vulkan = None
        elif magic[0:4] == b'OggS':
            kind = 'Ogg'
            pages = parse_ogg(args.media)
            chunks, params, bink, vulkan = None, None, None, None
        elif magic[0:3] == b'KB2' and len(magic) >= 4 and 0x61 <= magic[3] <= 0x7A:
            kind = 'Bink 2'
            bink = parse_bink2(args.media)
            chunks, params, pages, vulkan = None, None, None, None
        elif len(magic) >= 8 and struct.unpack_from('<I', magic, 0)[0] == VULKAN_HEADER_SIZE \
                and struct.unpack_from('<I', magic, 4)[0] == VULKAN_HEADER_VERSION_ONE:
            kind = 'Vulkan pipeline cache'
            vulkan = parse_vulkan(args.media)
            chunks, params, pages, bink = None, None, None, None
        else:
            p.error(f'unknown media container (magic {magic[:4]!r})')
    except ValueError as e:
        p.error(str(e))

    L = []
    L.append(f'# Media mine — {os.path.basename(args.media)}')
    L.append('')
    L.append('> Behaviour research only. Container headers only —')
    L.append('> no audio decoded, no samples printed, no frame or cache')
    L.append('> payload bytes read.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Size | {os.path.getsize(args.media):,} bytes |')
    L.append(f"| SHA-256 | `{sha256(args.media)}` |")
    L.append(f'| Container | {kind} |')
    if kind == 'RIFF/WAVE':
        L.append(f"| Channels | {params['channels']} |")
        L.append(f"| Sample width | {params['sampwidth']} bytes |")
        L.append(f"| Sample rate | {params['framerate']} Hz |")
        L.append(f"| Frames | {params['frames']:,} |")
        L.append(f"| Duration | {params['duration_s']:.3f} s |")
        L.append(f'| Chunks | {len(chunks)} |')
        L.append('')
        L.append('## RIFF chunk inventory [LAYOUT]')
        L.append('')
        L.append('| Chunk | Size |')
        L.append('|---|---|')
        for name, size in chunks:
            L.append(f'| `{name}` | {size:,} |')
        L.append('')
    elif kind == 'Ogg':
        L.append(f'| Pages | {len(pages)} |')
        L.append(f"| Bitstream serials | {len({pg['serial'] for pg in pages})} |")
        L.append(f"| CRC valid | {sum(1 for pg in pages if pg['crc_ok'])}/{len(pages)} pages |")
        L.append('')
        L.append('## Ogg pages [LAYOUT]')
        L.append('')
        L.append('| Page | Serial | Sequence | Granule | Segments | Payload | CRC |')
        L.append('|---|---|---|---|---|---|---|')
        for i, pg in enumerate(pages[:30]):
            L.append(f"| {i} | `0x{pg['serial']:08x}` | {pg['sequence']} | {pg['granule']} | "
                     f"{pg['segments']} | {pg['payload']:,} | {'ok' if pg['crc_ok'] else 'BAD'} |")
        L.append('')
        by_serial = Counter(pg['serial'] for pg in pages)
        if len(by_serial) > 1:
            L.append('## Pages by serial')
            L.append('')
            for s, n in sorted(by_serial.items()):
                L.append(f'- `0x{s:08x}`: {n}')
            L.append('')
    elif kind == 'Bink 2':
        L.append(f"| Revision | `{bink['revision']}` (0x{ord(bink['revision']):02x}) |")
        L.append(f"| FFmpeg reads revision | {'yes' if bink['ffmpeg_revision'] else 'no'} |")
        L.append(f"| Extra header word (rev i/j/k) | {'yes' if bink['extra_word'] else 'no'} |")
        L.append(f"| Declared file size | {bink['declared_size']:,} bytes |")
        L.append(f"| Actual file size | {bink['actual_size']:,} bytes |")
        L.append(f"| Extent | {bink['extent']} |")
        L.append(f"| Frame count | {bink['frame_count']:,} |")
        L.append(f"| Largest frame size | {bink['largest_frame']:,} bytes |")
        L.append(f"| Width | {bink['width']} |")
        L.append(f"| Height | {bink['height']} |")
        if bink['fps_den']:
            L.append(f"| Frame rate | {bink['fps_num']}/{bink['fps_den']} = "
                     f"{bink['fps_num'] / bink['fps_den']:.3f} fps |")
        else:
            L.append(f"| Frame rate | {bink['fps_num']}/0 (undefined) |")
        L.append(f"| Video flags | `0x{bink['video_flags']:08x}` |")
        L.append(f"| Audio tracks | {bink['track_count']} |")
        L.append('')
        if bink['tracks'] is not None:
            L.append('## Audio tracks [LAYOUT]')
            L.append('')
            L.append('| Track | Max decoded size | Sample rate | Flags | Stereo | Codec | ID |')
            L.append('|---|---|---|---|---|---|---|')
            for i, t in enumerate(bink['tracks']):
                L.append(f"| {i} | {t['max_decoded_size']:,} | {t['sample_rate']} Hz | "
                         f"`0x{t['flags']:04x}` | {'yes' if t['stereo'] else 'no'} | "
                         f"{t['codec']} | {t['id']} |")
            L.append('')
        L.append('## Regions [LAYOUT]')
        L.append('')
        if bink['table_offset'] is not None:
            L.append(f"| `frame-offsets.bin` | offset {bink['table_offset']}, "
                     f"{bink['table_size']:,} bytes, "
                     f"{bink['frame_count'] + 1} entries |")
            L.append(f"| First frame offset | {bink['first_frame_offset']} |")
            L.append(f"| Last table entry is declared file size | "
                     f"{'yes' if bink['last_entry_is_file_size'] else 'no'} |")
        else:
            L.append('| `frame-offsets.bin` | not located |')
        if bink['frames_offset'] is not None:
            L.append(f"| `frames.bin` (opaque) | offset {bink['frames_offset']}, "
                     f"{bink['frames_size']:,} bytes |")
        else:
            L.append('| `frames.bin` | absent (no bytes after the table) |')
        L.append('')
        if bink['limitations']:
            L.append('## Limitations')
            L.append('')
            for lim in bink['limitations']:
                L.append(f'- {lim}')
            L.append('')
    else:  # Vulkan pipeline cache
        L.append(f"| headerSize | {vulkan['header_size']} |")
        L.append(f"| headerVersion | {vulkan['header_version']} |")
        L.append(f"| vendorID | `0x{vulkan['vendor_id']:08x}` ({vulkan['vendor_id']}) |")
        L.append(f"| deviceID | `0x{vulkan['device_id']:08x}` ({vulkan['device_id']}) |")
        L.append(f"| pipelineCacheUUID | `{vulkan['uuid'].hex()}` ({len(vulkan['uuid'])} bytes) |")
        L.append('')
        L.append('## Regions [LAYOUT]')
        L.append('')
        L.append(f"| `header.bin` | offset 0, {VULKAN_HEADER_SIZE} bytes |")
        if vulkan['opaque_size']:
            L.append(f"| `opaque.bin` (opaque) | offset {VULKAN_HEADER_SIZE}, "
                     f"{vulkan['opaque_size']:,} bytes |")
        else:
            L.append('| `opaque.bin` | absent (header only) |')
        L.append('')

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
