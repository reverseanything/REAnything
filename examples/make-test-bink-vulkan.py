#!/usr/bin/env python3
"""make-test-bink-vulkan.py — hand-build valid Bink 2 + Vulkan pipeline-cache
fixtures for scripts/media-mine.py.

Layouts (public sources, no encoder output involved):

- Bink 2, from FFmpeg libavformat/bink.c read_header, vgmstream
  src/meta/bik.c and the multimedia.cx Bink Container wiki — all
  little-endian: 'KB2' + revision byte at 0, file size (stored + 8)
  at 4, frame count at 8, largest frame at 12, frame count again at
  16, width at 20, height at 24, fps num/den at 28/32, video flags
  at 36, audio track count at 40; revision i/j/k carries one more
  header word at 44; then per track max decoded size (u32), sample
  rate + flags (u16 + u16), track ID (u32); the frame-offset table
  holds frame_count + 1 u32 entries, the last equal to the file size,
  bit 0 of an entry marking a keyframe. Frame payloads here are
  opaque filler bytes, never real codec data.
- Vulkan pipeline cache, from the Vulkan spec's
  VkPipelineCacheHeaderVersionOne — all little-endian, tight packing,
  32 bytes: headerSize u32 = 32 at 0, headerVersion u32 = 1 at 4,
  vendorID u32 at 8, deviceID u32 at 12, pipelineCacheUUID 16 bytes
  at 16; the rest is opaque vendor-private cache data.

Cross-check: after building each fixture sequentially, every Bink 2
field is re-read at its absolute offset (independent of the builder's
append order), and a second header is written with pack_into at
absolute offsets and asserted byte-identical to the fixture's header
region — the same style of check REA's own verification uses.

Usage:
    python3 examples/make-test-bink-vulkan.py [--out-dir DIR]

Fixtures are small and regenerable; they are written to the out dir
(default: a temp dir) and are NOT stored in the repo.
"""
import argparse
import os
import struct
import sys
import tempfile

# --- Bink 2 fixture values -------------------------------------------------
BINK_REVISION = 'i'
BINK_FRAMES = 3
BINK_WIDTH = 640
BINK_HEIGHT = 360
BINK_FPS_NUM = 30000
BINK_FPS_DEN = 1001
BINK_VIDEO_FLAGS = 0
BINK_TRACK_RATE = 48000
BINK_TRACK_FLAGS = 0x3000  # stereo (0x2000) + DCT (0x1000)
BINK_TRACK_ID = 1
BINK_MAX_DECODED = 4096
BINK_FRAME_SIZES = (100, 80, 60)  # opaque filler per frame
BINK_KEYFRAMES = (True, False, False)

# --- Vulkan fixture values -------------------------------------------------
VULKAN_VENDOR_ID = 0x10DE
VULKAN_DEVICE_ID = 0x2684
VULKAN_UUID = bytes(range(16))
VULKAN_OPAQUE_SIZE = 64


def build_bink2():
    """Sequential build: header words, track tables, offset table, frames."""
    frame_count = BINK_FRAMES
    # Header is 44 bytes + 4 (rev i extra word) + 12 per track; the table
    # holds frame_count + 1 entries, then the frame payloads follow.
    table_off = 44 + 4 + 12
    table_size = (frame_count + 1) * 4
    first_frame = table_off + table_size
    offsets = []
    pos = first_frame
    for size in BINK_FRAME_SIZES:
        offsets.append(pos)
        pos += size
    file_size = pos
    largest = max(BINK_FRAME_SIZES)

    out = bytearray()
    out += b'KB2' + BINK_REVISION.encode('ascii')
    out += struct.pack('<I', file_size - 8)
    out += struct.pack('<I', frame_count)
    out += struct.pack('<I', largest)
    out += struct.pack('<I', frame_count)  # offset 16: frame count again
    out += struct.pack('<I', BINK_WIDTH)
    out += struct.pack('<I', BINK_HEIGHT)
    out += struct.pack('<I', BINK_FPS_NUM)
    out += struct.pack('<I', BINK_FPS_DEN)
    out += struct.pack('<I', BINK_VIDEO_FLAGS)
    out += struct.pack('<I', 1)  # 1 audio track
    out += struct.pack('<I', 0)  # rev i extra word
    out += struct.pack('<I', BINK_MAX_DECODED)
    out += struct.pack('<HH', BINK_TRACK_RATE, BINK_TRACK_FLAGS)
    out += struct.pack('<I', BINK_TRACK_ID)
    assert len(out) == table_off, f'header length {len(out)} != {table_off}'
    for i, off in enumerate(offsets):
        out += struct.pack('<I', off | (1 if BINK_KEYFRAMES[i] else 0))
    out += struct.pack('<I', file_size)  # final table entry = file size
    assert len(out) == first_frame
    for i, size in enumerate(BINK_FRAME_SIZES):
        out += bytes([(0x40 + i) & 0xFF]) * size  # opaque filler
    assert len(out) == file_size
    return bytes(out), {
        'file_size': file_size, 'table_off': table_off,
        'first_frame': first_frame, 'offsets': offsets,
    }


def build_vulkan():
    out = bytearray()
    out += struct.pack('<I', 32)  # headerSize
    out += struct.pack('<I', 1)   # headerVersion ONE
    out += struct.pack('<I', VULKAN_VENDOR_ID)
    out += struct.pack('<I', VULKAN_DEVICE_ID)
    out += VULKAN_UUID
    assert len(out) == 32
    out += bytes([(0x5A + i) % 256 for i in range(VULKAN_OPAQUE_SIZE)])
    return bytes(out)


def cross_check_bink2(data, expect):
    """Re-read every field at its absolute offset, independently of the
    sequential builder; then rebuild the header with pack_into at
    absolute offsets and require byte equality."""
    u32 = lambda off: struct.unpack_from('<I', data, off)[0]
    u16 = lambda off: struct.unpack_from('<H', data, off)[0]
    checks = {
        'signature': data[0:3] == b'KB2',
        'revision': data[3:4] == BINK_REVISION.encode('ascii'),
        'file_size': u32(4) + 8 == expect['file_size'],
        'frame_count': u32(8) == BINK_FRAMES,
        'largest_frame': u32(12) == max(BINK_FRAME_SIZES),
        'width': u32(20) == BINK_WIDTH,
        'height': u32(24) == BINK_HEIGHT,
        'fps_num': u32(28) == BINK_FPS_NUM,
        'fps_den': u32(32) == BINK_FPS_DEN,
        'video_flags': u32(36) == BINK_VIDEO_FLAGS,
        'track_count': u32(40) == 1,
        'extra_word': u32(44) == 0,
        'max_decoded': u32(48) == BINK_MAX_DECODED,
        'sample_rate': u16(52) == BINK_TRACK_RATE,
        'track_flags': u16(54) == BINK_TRACK_FLAGS,
        'track_id': u32(56) == BINK_TRACK_ID,
    }
    table_off = expect['table_off']
    for i, off in enumerate(expect['offsets']):
        want = off | (1 if BINK_KEYFRAMES[i] else 0)
        checks[f'table_entry_{i}'] = u32(table_off + 4 * i) == want
    checks['table_final_entry'] = u32(table_off + 4 * BINK_FRAMES) == expect['file_size']
    bad = [k for k, v in checks.items() if not v]
    if bad:
        raise AssertionError(f'absolute-offset cross-check failed: {bad}')

    # Independent rebuild: write the same header at absolute offsets.
    hdr = bytearray(expect['table_off'])
    struct.pack_into('<4s', hdr, 0, b'KB2' + BINK_REVISION.encode('ascii'))
    struct.pack_into('<I', hdr, 4, expect['file_size'] - 8)
    struct.pack_into('<I', hdr, 8, BINK_FRAMES)
    struct.pack_into('<I', hdr, 12, max(BINK_FRAME_SIZES))
    struct.pack_into('<I', hdr, 16, BINK_FRAMES)
    struct.pack_into('<I', hdr, 20, BINK_WIDTH)
    struct.pack_into('<I', hdr, 24, BINK_HEIGHT)
    struct.pack_into('<I', hdr, 28, BINK_FPS_NUM)
    struct.pack_into('<I', hdr, 32, BINK_FPS_DEN)
    struct.pack_into('<I', hdr, 36, BINK_VIDEO_FLAGS)
    struct.pack_into('<I', hdr, 40, 1)
    struct.pack_into('<I', hdr, 44, 0)
    struct.pack_into('<I', hdr, 48, BINK_MAX_DECODED)
    struct.pack_into('<HH', hdr, 52, BINK_TRACK_RATE, BINK_TRACK_FLAGS)
    struct.pack_into('<I', hdr, 56, BINK_TRACK_ID)
    if bytes(hdr) != data[:expect['table_off']]:
        raise AssertionError('absolute-offset rebuild differs from fixture header')
    return len(checks)


def cross_check_vulkan(data):
    u32 = lambda off: struct.unpack_from('<I', data, off)[0]
    checks = {
        'header_size': u32(0) == 32,
        'header_version': u32(4) == 1,
        'vendor_id': u32(8) == VULKAN_VENDOR_ID,
        'device_id': u32(12) == VULKAN_DEVICE_ID,
        'uuid': bytes(data[16:32]) == VULKAN_UUID,
        'total_size': len(data) == 32 + VULKAN_OPAQUE_SIZE,
    }
    bad = [k for k, v in checks.items() if not v]
    if bad:
        raise AssertionError(f'Vulkan cross-check failed: {bad}')
    return len(checks)


def main():
    p = argparse.ArgumentParser(
        description='Build valid Bink 2 + Vulkan pipeline-cache fixtures.')
    p.add_argument('--out-dir', default=None,
                   help='where to write the fixtures (default: temp dir)')
    args = p.parse_args()
    out_dir = args.out_dir or tempfile.mkdtemp(prefix='bink-vulkan-')
    os.makedirs(out_dir, exist_ok=True)

    bink, expect = build_bink2()
    n_bink = cross_check_bink2(bink, expect)
    bink_path = os.path.join(out_dir, 'test.bk2')
    with open(bink_path, 'wb') as f:
        f.write(bink)

    vulkan = build_vulkan()
    n_vulkan = cross_check_vulkan(vulkan)
    vulkan_path = os.path.join(out_dir, 'test.vkcache')
    with open(vulkan_path, 'wb') as f:
        f.write(vulkan)

    print(f'Bink 2 fixture: {bink_path} ({len(bink)} bytes)')
    print(f'  revision {BINK_REVISION!r}, {BINK_FRAMES} frames, '
          f'{BINK_WIDTH}x{BINK_HEIGHT}, {BINK_FPS_NUM}/{BINK_FPS_DEN} fps, '
          f'1 track {BINK_TRACK_RATE} Hz flags 0x{BINK_TRACK_FLAGS:04x} '
          f'id {BINK_TRACK_ID}')
    print(f'  frame-offset table at {expect["table_off"]}, '
          f'{BINK_FRAMES + 1} entries, first frame at {expect["first_frame"]}')
    print(f'  absolute-offset cross-checks passed: {n_bink}')
    print(f'Vulkan fixture: {vulkan_path} ({len(vulkan)} bytes)')
    print(f'  headerSize 32, headerVersion 1, vendorID 0x{VULKAN_VENDOR_ID:08x}, '
          f'deviceID 0x{VULKAN_DEVICE_ID:08x}, UUID {VULKAN_UUID.hex()} '
          f'({len(VULKAN_UUID)} bytes), opaque {VULKAN_OPAQUE_SIZE} bytes')
    print(f'  absolute-offset cross-checks passed: {n_vulkan}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
