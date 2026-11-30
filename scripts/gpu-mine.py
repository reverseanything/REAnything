#!/usr/bin/env python3
"""gpu-mine — GPU code-object inventory (CUDA fatbin / PTX / ELF sections).

Reads GPU targets and kernel declarations with no CUDA/ROCm tools:
  * a standalone PTX text file (.version / .target / .entry kernels),
  * a standalone CUDA fatbinary container (magic 0xba55ed50),
  * an ELF carrying .nv_fatbin / .hip_fatbin sections (embedded fatbins).

Behaviour research only. Inventory of an artifact you own or are
authorized to examine. Counts and names only; no execution, no SASS
disassembly, no host-launch correlation.

Formats (REA docs/gpu-code-objects.md, REA src/gpu/CudaFatbinary.ts):
  CUDA fatbinary, little-endian. Container header, 16 bytes:
    u32 magic 0xba55ed50 @0, u16 version 1 @4, u16 header size >= 16 @6,
    u64 payload length @8; entries run from base+header size.
  Entry header, 64 bytes: u16 kind @0 (1 = PTX, 2 = CUBIN), u16 version
    @2 (0x101 is decoded), u32 header size @4 (>= 64), u64 padded size
    @8, u32 encoded size @16, u32 SM number @28, u64 flags @40.
    Payload at entry+header size, size = encoded size when compressed,
    else padded size. Flags: 0x8000 alone = zstd, 0x2000 alone = LZ4,
    any 0xb000 bit = compressed (other combos unsupported); target is
    sm_<arch> plus "a" (flag 0x100000) or "f" (flag 0x200000).
  PTX text: `.version` must be the first module token (after comments
    and whitespace); the effective target is the highest-numbered
    module-scope `.target` (`.target compute_xx` is kept as its
    NVIDIA-defined synonym `sm_xx`); `.entry` declares a kernel with a
    parameter list, `.reg` declarations count virtual registers
    (`.reg .b32 %r<5>` = 5), and `.shared` declarations inside the entry
    count static shared bytes.
  ELF: section headers name `.nv_fatbin` / `.hip_fatbin` sections; each
    is parsed as a fatbinary container.

Verified targets: hand-written PTX /tmp/gpu-fixture.ptx (version 8.3,
targets sm_80 + sm_90, kernels vec_add/scale), hand-built fatbin
/tmp/gpu-fixture.fatbin (one PTX entry sm_90 + one CUBIN entry sm_80
with a minimal ELF64 payload), and hand-built ELF64
/tmp/gpu-fixture-elf.so embedding that fatbin in .nv_fatbin — see
/tmp/build_gpu_fixtures.py.

Usage:
    python3 scripts/gpu-mine.py kernel.ptx
    python3 scripts/gpu-mine.py library.fatbin --out sheet.md
    python3 scripts/gpu-mine.py library.so --out sheet.md

Prerequisites: Python 3.8+. Exit 0 = sheet written.
"""
import argparse
import hashlib
import os
import re
import struct
import sys

FATBIN_MAGIC = 0xBA55ED50
PTX_KIND, CUBIN_KIND = 1, 2
ELF_MAGIC = b'\x7fELF'

# PTX scalar sizes in bytes (element size for .shared extents).
PTX_TYPE_BYTES = {
    '.b8': 1, '.b16': 2, '.b32': 4, '.b64': 8, '.b128': 16,
    '.u8': 1, '.u16': 2, '.u32': 4, '.u64': 8,
    '.s8': 1, '.s16': 2, '.s32': 4, '.s64': 8,
    '.f16': 2, '.f32': 4, '.f64': 8, '.pred': 1,
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


class GpuError(Exception):
    pass


def _strip_ptx_comments(text):
    """Remove // line comments and /* */ block comments (PTX has no strings)."""
    text = re.sub(r'/\*.*?\*/', ' ', text, flags=re.S)
    return re.sub(r'//[^\n]*', ' ', text)


def parse_ptx(text):
    """Parse PTX text. Returns dict with version, targets, kernels."""
    clean = _strip_ptx_comments(text)
    tokens = clean.split()
    if not tokens or tokens[0] != '.version':
        raise GpuError('not PTX: .version is not the first module token')
    version = tokens[1] if len(tokens) > 1 else None
    targets = []
    for m in re.finditer(r'\.target\s+(?:sm|compute)_(\d+)', clean):
        targets.append(int(m.group(1)))
    effective = None
    if targets:
        effective = f'sm_{max(targets)}'
    kernels = []
    entry_re = re.compile(
        r'\.(?:visible\s+|weak\s+|extern\s+)*entry\s+([A-Za-z_][\w$]*)\s*'
        r'(?:\((.*?)\))?\s*\{', re.S)
    for m in entry_re.finditer(clean):
        name = m.group(1)
        params = m.group(2)
        param_count = 0
        if params is not None:
            body = params.strip()
            if body:
                # Top-level commas only (parameter lists have no nesting).
                param_count = body.count(',') + 1
        # Entry body: from the opening brace to its matching close brace.
        depth, i = 1, m.end()
        while i < len(clean) and depth:
            if clean[i] == '{':
                depth += 1
            elif clean[i] == '}':
                depth -= 1
            i += 1
        body = clean[m.end():i - 1] if depth == 0 else clean[m.end():]
        regs = 0
        for rm in re.finditer(r'\.reg\s+\.\w+\s+%?\w+(?:<(\d+)>)?', body):
            regs += int(rm.group(1)) if rm.group(1) else 1
        shared, shared_unknown = 0, 0
        for sm in re.finditer(
                r'\.shared\s+(?:\.align\s+\d+\s+)?(\.\w+)\s+[\w$]+(?:\[(\d+)\])?',
                body):
            size = PTX_TYPE_BYTES.get(sm.group(1))
            if size is None or sm.group(2) is None:
                shared_unknown += 1
            else:
                shared += size * int(sm.group(2))
        kernels.append({
            'name': name, 'parameters': param_count, 'registers': regs,
            'shared_bytes': shared, 'shared_unknown': shared_unknown,
        })
    return {
        'version': version,
        'targets': [f'sm_{t}' for t in targets],
        'effective_target': effective,
        'kernels': kernels,
    }


def parse_fatbin(data, base=0):
    """Parse one CUDA fatbinary container at data[base:]. Returns entries."""
    if len(data) - base < 16:
        raise GpuError('fatbinary container header is truncated')
    magic, ver, hdr_size, length = struct.unpack_from('<IHHQ', data, base)
    if magic != FATBIN_MAGIC:
        raise GpuError(f'not a CUDA fatbinary (magic 0x{magic:08x})')
    if ver != 1 or hdr_size < 16:
        raise GpuError(f'unsupported CUDA fatbinary header (version {ver}, header size {hdr_size})')
    start, end = base + hdr_size, base + hdr_size + length
    if end > len(data):
        raise GpuError('CUDA fatbinary extent is truncated')
    entries = []
    pos = start
    while pos < end:
        if end - pos < 64:
            raise GpuError('CUDA entry header is truncated')
        kind, eversion, width, padded, encoded = struct.unpack_from('<HHI Q I', data, pos)
        arch = struct.unpack_from('<I', data, pos + 28)[0]
        flags = struct.unpack_from('<Q', data, pos + 40)[0]
        if width < 64 or width > end - pos or padded > end - pos - width or encoded > padded:
            raise GpuError('CUDA entry extent is invalid')
        compressed = bool(flags & 0xB000)
        if flags & 0x8000 and not flags & 0x2000:
            compression = 'zstd'
        elif flags & 0x2000 and not flags & 0x8000:
            compression = 'lz4'
        elif compressed:
            compression = 'unsupported'
        else:
            compression = 'none'
        suffix = 'a' if flags & 0x100000 else ('f' if flags & 0x200000 else '')
        payload_off = pos + width
        payload_size = encoded if compressed else padded
        payload = data[payload_off:payload_off + payload_size]
        entry = {
            'kind': 'ptx' if kind == PTX_KIND else ('cubin' if kind == CUBIN_KIND else 'unknown'),
            'kind_code': kind,
            'version': eversion,
            'header_offset': pos,
            'payload_offset': payload_off,
            'payload_size': payload_size,
            'target': f'sm_{arch}{suffix}' if eversion == 0x101 else None,
            'flags': f'0x{flags:x}',
            'compression': compression,
            'decoded_size': struct.unpack_from('<Q', data, pos + 56)[0] if compressed else padded,
            'kernels': [],
            'ptx': None,
            'cubin_elf': False,
        }
        if eversion != 0x101:
            entry['limitation'] = f'CUDA entry version 0x{eversion:x} is not decoded'
        elif compression != 'none':
            entry['limitation'] = f'compressed entry ({compression}) not decoded'
        elif entry['kind'] == 'ptx':
            try:
                entry['ptx'] = parse_ptx(payload.decode('utf-8'))
                entry['kernels'] = entry['ptx']['kernels']
            except (UnicodeDecodeError, GpuError) as e:
                entry['limitation'] = f'PTX payload not parsed: {e}'
        elif entry['kind'] == 'cubin':
            entry['cubin_elf'] = payload[:4] == ELF_MAGIC
        entries.append(entry)
        pos += width + padded
    return {'header_size': hdr_size, 'payload_length': length,
            'end': end, 'entries': entries}


def parse_elf_sections(data):
    """Minimal ELF section directory: returns [(name, offset, size)]."""
    if data[:4] != ELF_MAGIC:
        raise GpuError('not an ELF file')
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        raise GpuError('unsupported ELF class/data encoding')
    little = ei_data == 1
    en = '<' if little else '>'
    if ei_class == 2:
        e_shoff, = struct.unpack_from(en + 'Q', data, 0x28)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(en + 'HHH', data, 0x3A)
        fmt, size = en + 'IIQQQQIIQQ', 64
    else:
        e_shoff, = struct.unpack_from(en + 'I', data, 0x20)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(en + 'HHH', data, 0x2E)
        fmt, size = en + 'IIIIIIIIII', 40
    if e_shoff == 0 or e_shnum == 0 or e_shentsize < size:
        raise GpuError('ELF has no section header table')
    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if off + size > len(data):
            raise GpuError('ELF section header table is truncated')
        vals = struct.unpack_from(fmt, data, off)
        sections.append({'name_off': vals[0], 'type': vals[1],
                         'offset': vals[4], 'size': vals[5]})
    if e_shstrndx >= len(sections):
        raise GpuError('ELF section-name string table index is out of range')
    strtab = sections[e_shstrndx]
    blob = data[strtab['offset']:strtab['offset'] + strtab['size']]
    named = []
    for s in sections:
        start = s['name_off']
        end = blob.find(b'\x00', start)
        name = blob[start:end].decode('utf-8', 'replace') if end >= 0 else ''
        named.append((name, s['offset'], s['size']))
    return named


def main():
    p = argparse.ArgumentParser(description='GPU code-object inventory: PTX, CUDA fatbin, ELF .nv_fatbin sections.')
    p.add_argument('path', help='path to the .ptx / .fatbin / ELF file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.path):
        p.error(f'not a file: {args.path}')
    with open(args.path, 'rb') as f:
        data = f.read()

    objects = []          # each: {container, target, kind, kernels, ...}
    limitations = []
    elf_sections = []
    if data[:4] == ELF_MAGIC:
        try:
            elf_sections = parse_elf_sections(data)
        except GpuError as e:
            p.error(str(e))
        gpu_secs = [(n, o, s) for n, o, s in elf_sections
                    if n in ('.nv_fatbin', '.hip_fatbin')]
        if not gpu_secs:
            limitations.append('no .nv_fatbin / .hip_fatbin section present in this ELF')
        for name, off, size in gpu_secs:
            try:
                fb = parse_fatbin(data[off:off + size])
            except GpuError as e:
                limitations.append(f'{name}: fatbin not parsed: {e}')
                continue
            for e in fb['entries']:
                e['container'] = f'ELF section {name} @ file offset {off}'
                objects.append(e)
    elif len(data) >= 4 and struct.unpack_from('<I', data, 0)[0] == FATBIN_MAGIC:
        try:
            fb = parse_fatbin(data)
        except GpuError as e:
            p.error(str(e))
        for e in fb['entries']:
            e['container'] = 'standalone fatbinary'
            objects.append(e)
    else:
        try:
            ptx = parse_ptx(data.decode('utf-8'))
        except (UnicodeDecodeError, GpuError) as e:
            p.error(f'unrecognized input (not PTX, fatbinary, or ELF with GPU sections): {e}')
        objects.append({'container': 'standalone PTX', 'kind': 'ptx',
                        'target': ptx['effective_target'], 'kernels': ptx['kernels'],
                        'ptx': ptx, 'payload_size': len(data),
                        'compression': 'none', 'flags': None,
                        'decoded_size': len(data), 'version': None,
                        'header_offset': None, 'payload_offset': 0})

    total_kernels = sum(len(o['kernels']) for o in objects)
    targets = sorted({o['target'] for o in objects if o.get('target')})
    L = [f'# GPU mine — {os.path.basename(args.path)}', '']
    L.append('> Behaviour research only. Inventory of an artifact you own')
    L.append('> or are authorized to examine. No execution, no SASS')
    L.append('> disassembly, no host-launch correlation.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f"| GPU objects | {len(objects)} |")
    L.append(f"| Targets | {', '.join(targets) if targets else '—'} |")
    L.append(f"| Kernels | {total_kernels} |")
    L.append(f"| ELF sections | {len(elf_sections)} |" if elf_sections else '| ELF sections | — (not an ELF) |')
    L.append(f"| Size | {len(data):,} bytes |")
    L.append(f"| SHA-256 | `{sha256(args.path)}` |")
    L.append('')
    L.append('## Objects ([LAYOUT])')
    L.append('')
    L.append('| # | Container | Kind | Target | Payload bytes | Compression | Kernels |')
    L.append('|---|---|---|---|---|---|---|')
    for i, o in enumerate(objects):
        L.append(f"| {i} | {o['container']} | {o['kind']} | {o.get('target') or '—'} | "
                 f"{o['payload_size']} | {o.get('compression') or '—'} | {len(o['kernels'])} |")
    L.append('')
    L.append('## Kernels')
    L.append('')
    L.append('| Object | Kernel | Parameters | Registers | Shared bytes |')
    L.append('|---|---|---|---|---|')
    for i, o in enumerate(objects):
        for k in o['kernels']:
            extra = f" (+{k['shared_unknown']} unmeasured)" if k['shared_unknown'] else ''
            L.append(f"| {i} | `{k['name']}` | {k['parameters']} | {k['registers']} | "
                     f"{k['shared_bytes']}{extra} |")
    if not total_kernels:
        L.append('| — | (none) | — | — | — |')
    L.append('')
    for o in objects:
        if o.get('ptx'):
            L.append(f"Object {objects.index(o)} PTX: version {o['ptx']['version']}, "
                     f"declared targets {', '.join(o['ptx']['targets']) or '—'}, "
                     f"effective target {o['ptx']['effective_target'] or '—'}.")
    if any(o.get('limitation') for o in objects):
        L.append('')
        L.append('## Object limitations')
        L.append('')
        for i, o in enumerate(objects):
            if o.get('limitation'):
                L.append(f'- Object {i}: {o["limitation"]}')
    if limitations:
        L.append('')
        L.append('## Limitations')
        L.append('')
        for lim in limitations:
            L.append(f'- {lim}')
        L.append('- CUBIN kernel symbols (nv.info records) are not decoded;')
        L.append('  a CUBIN entry is inventoried by kind, target and size only.')
        L.append('- PTX shared bytes cover supported static declarations inside')
        L.append('  the entry only, not module shared memory or dynamic allocation.')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(objects)} objects, {total_kernels} kernels)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
