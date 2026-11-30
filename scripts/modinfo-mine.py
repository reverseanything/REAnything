#!/usr/bin/env python3
"""modinfo-mine.py — Linux kernel module (.ko) metadata evidence sheet.

Parses an ELF relocatable object (.ko) in pure Python — no Linux
host and no `modinfo` tool required — and reports the metadata REA's
`inspect_kernel_module` reports: the `.modinfo` key/value strings in
file order (duplicate keys such as `alias` and `parm` kept), the
`__versions` symbol CRC records, `__ksymtab*` section presence, the
`.gnu.linkonce.this_module` section, the observed file-backed sizes
of `.init.text` and `.exit.text`, and an appended signature trailer
when present. Counts and standard-key values only; alias, parameter
and firmware values are counted, never printed.

Verified on e1000e.ko (Intel PRO/1000 driver, 766,665 bytes,
SHA-256 7c6ff360ec42dceef647ae2d28b8b2f913f4d680d011fb2a93253185820ac9fa)
from linux-modules-7.0.0-44-generic 7.0.0-44.44~24.04.1 (Ubuntu 24.04
noble-updates), decompressed from e1000e.ko.zst with zstd -d
(kept as a re-verification fixture at
~/workspace/app-venture/tools/re-method-fixtures/e1000e.ko):
133 .modinfo entries (113 alias, 12 parm), 206 __versions entries,
PKCS#7 signature trailer present; cross-checked against the system
`modinfo` output (key counts match exactly). A second target,
xfs.ko from the same package, gave 10 .modinfo entries (1 alias,
0 parm) and 514 __versions entries.

Behaviour research only. Counts and module metadata only —
never code, never contents, never credentials.

Usage:
    python3 scripts/modinfo-mine.py module.ko
    python3 scripts/modinfo-mine.py module.ko --out sheet.md

Whole-file gzip / xz / zstd containers (.ko.gz, .ko.xz, .ko.zst)
are not decoded here: decompress externally first (e.g. zstd -d),
then run this miner on the plain .ko.

Prerequisites: none (pure Python; no readelf, no modinfo).
Exit 0 = sheet written.
"""
import argparse
import hashlib
import os
import struct
import sys
from collections import Counter

SIG_MAGIC = b'~Module signature appended~\n'
GZIP_MAGIC = b'\x1f\x8b'
XZ_MAGIC = b'\xfd7zXZ\x00'
ZSTD_MAGIC = b'\x28\xb5\x2f\xfd'
SHT_NOBITS = 8
SHF_COMPRESSED = 0x800
SHN_XINDEX = 0xFFFF
ET_REL = 1

# Common e_machine values (ELF header); anything else prints as a number.
MACHINE_NAMES = {3: 'EM_386 (i386)', 8: 'EM_MIPS', 20: 'EM_PPC',
                 21: 'EM_PPC64', 40: 'EM_ARM', 43: 'EM_SPARC32',
                 50: 'EM_IA_64', 62: 'EM_X86_64', 183: 'EM_AARCH64',
                 243: 'EM_RISCV'}


def machine_name(code):
    return MACHINE_NAMES.get(code, str(code))

# Standard keys whose values are short module metadata and are
# shown in the sheet. Every other key (alias, parm, parmtype,
# firmware, ...) is reported by count only.
DISPLAY_KEYS = ('name', 'license', 'author', 'description',
                'vermagic', 'depends', 'srcversion', 'intree',
                'retpoline')


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


class ElfError(Exception):
    pass


class Section:
    __slots__ = ('index', 'name', 'type', 'flags', 'offset', 'size')

    def __init__(self, index, name, typ, flags, offset, size):
        self.index = index
        self.name = name
        self.type = typ
        self.flags = flags
        self.offset = offset
        self.size = size


def parse_elf(data):
    """Return (header dict, [Section]) or raise ElfError."""
    if len(data) < 16 or data[:4] != b'\x7fELF':
        raise ElfError('not an ELF file')
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2):
        raise ElfError(f'unknown ELF class {ei_class}')
    if ei_data not in (1, 2):
        raise ElfError(f'unknown ELF data encoding {ei_data}')
    is64 = ei_class == 2
    endian = '<' if ei_data == 1 else '>'
    if is64:
        if len(data) < 64:
            raise ElfError('truncated ELF64 header')
        e_type, = struct.unpack_from(endian + 'H', data, 16)
        e_machine, = struct.unpack_from(endian + 'H', data, 18)
        e_shoff, = struct.unpack_from(endian + 'Q', data, 40)
        e_shentsize, = struct.unpack_from(endian + 'H', data, 58)
        e_shnum, = struct.unpack_from(endian + 'H', data, 60)
        e_shstrndx, = struct.unpack_from(endian + 'H', data, 62)
        sh_fmt, sh_size = endian + 'IIQQQQIIQQ', 64
    else:
        if len(data) < 52:
            raise ElfError('truncated ELF32 header')
        e_type, = struct.unpack_from(endian + 'H', data, 16)
        e_machine, = struct.unpack_from(endian + 'H', data, 18)
        e_shoff, = struct.unpack_from(endian + 'I', data, 32)
        e_shentsize, = struct.unpack_from(endian + 'H', data, 46)
        e_shnum, = struct.unpack_from(endian + 'H', data, 48)
        e_shstrndx, = struct.unpack_from(endian + 'H', data, 50)
        sh_fmt, sh_size = endian + 'IIIIIIIIII', 40
    header = {'class': 'ELF64' if is64 else 'ELF32',
              'is64': is64, 'endian': endian,
              'type': e_type, 'machine': e_machine}
    sections = []
    names_complete = True
    if e_shoff == 0:
        return header, sections, names_complete
    if e_shentsize < sh_size:
        raise ElfError('section header entry size smaller than expected')
    # Extended numbering: real count / shstrndx live in section 0.
    first = None
    if e_shnum == 0 or e_shstrndx == SHN_XINDEX:
        if e_shoff + sh_size > len(data):
            raise ElfError('section header table leaves the file')
        first = struct.unpack_from(sh_fmt, data, e_shoff)
    if e_shnum == 0:
        e_shnum = first[5]  # sh_size of section 0
    if e_shstrndx == SHN_XINDEX:
        e_shstrndx = first[6]  # sh_link of section 0
    if e_shoff + e_shnum * e_shentsize > len(data):
        raise ElfError('section header table leaves the file')
    raw = []
    for i in range(e_shnum):
        vals = struct.unpack_from(sh_fmt, data, e_shoff + i * e_shentsize)
        raw.append(vals)
    shstr = b''
    if 0 <= e_shstrndx < len(raw):
        _, _, _, _, off, size = raw[e_shstrndx][:6]
        if size == 0 or off + size > len(data):
            names_complete = False
        else:
            shstr = data[off:off + size]
    else:
        names_complete = False

    def sh_name(name_off):
        if name_off >= len(shstr):
            return None
        end = shstr.find(b'\x00', name_off)
        if end == -1:
            return None
        return shstr[name_off:end].decode('latin-1')

    for i, vals in enumerate(raw):
        name_off, typ, flags, _addr, off, size = vals[:6]
        name = sh_name(name_off)
        if name is None:
            names_complete = False
            name = ''
        sections.append(Section(i, name, typ, flags, off, size))
    return header, sections, names_complete


def file_backed(section, data_len):
    """True when the section's bytes live in the file."""
    if section.type == SHT_NOBITS:
        return False
    return section.offset + section.size <= data_len


def parse_modinfo(section, data, limitations):
    """Split .modinfo into ordered (key, value, offset) entries."""
    if section.flags & SHF_COMPRESSED:
        limitations.append(
            'modinfo_section_compressed: payload stored compressed, '
            'not inflated')
        return []
    if not file_backed(section, len(data)):
        limitations.append(
            'modinfo_section_not_file_backed: SHT_NOBITS or range '
            'leaves the file')
        return []
    blob = data[section.offset:section.offset + section.size]
    entries = []
    pos = 0
    while pos < len(blob):
        nul = blob.find(b'\x00', pos)
        if nul == -1:
            tail = blob[pos:]
            if tail.strip(b'\x00'):
                limitations.append(
                    'unterminated_modinfo_entry: trailing span has no '
                    'NUL terminator; earlier entries kept')
            break
        raw = blob[pos:nul]
        if raw:
            if b'=' not in raw:
                limitations.append(
                    f'modinfo_missing_separator: entry at file offset '
                    f'{section.offset + pos} has no `=`')
            else:
                key_b, value_b = raw.split(b'=', 1)
                key = key_b.decode('latin-1')
                value = value_b.decode('latin-1')
                if key == '':
                    limitations.append(
                        f'modinfo_empty_key: entry at file offset '
                        f'{section.offset + pos}')
                else:
                    entries.append((key, value, section.offset + pos))
        pos = nul + 1
    return entries


def parse_versions(section, data, is64, endian, limitations):
    """Parse __versions records. Returns (count, distinct names)."""
    if section.flags & SHF_COMPRESSED:
        limitations.append(
            'versions_section_compressed: payload stored compressed, '
            'not inflated')
        return 0, 0
    if not file_backed(section, len(data)):
        limitations.append(
            'versions_section_not_file_backed: SHT_NOBITS or range '
            'leaves the file')
        return 0, 0
    if section.size % 64 != 0:
        limitations.append(
            'versions_size_not_multiple: section size is not a '
            'multiple of 64 bytes; no entries decoded')
        return 0, 0
    blob = data[section.offset:section.offset + section.size]
    names = set()
    count = 0
    if is64:
        crc_fmt, crc_width, name_len = endian + 'Q', 16, 56
    else:
        crc_fmt, crc_width, name_len = endian + 'I', 8, 60
    for i in range(section.size // 64):
        rec = blob[i * 64:(i + 1) * 64]
        crc, = struct.unpack_from(crc_fmt, rec, 0)
        name_b = rec[64 - name_len:]
        nul = name_b.find(b'\x00')
        if nul == -1:
            limitations.append(
                f'version_name_unterminated: record {i} has no NUL '
                f'in its name field')
            name = name_b.decode('latin-1')
        else:
            name = name_b[:nul].decode('latin-1')
        names.add(name)
        count += 1
    return count, len(names)


def parse_signature(data, limitations):
    """Inspect the appended module signature trailer.

    Returns a dict: present, id_type, sig_len, pkcs7 (range + sha256
    when the parameters describe a plain PKCS#7 blob), or a note.
    """
    if len(data) < 28 or data[-28:] != SIG_MAGIC:
        return {'present': False}
    if len(data) < 40:
        limitations.append(
            'signature_trailer_truncated: magic present with fewer '
            'than 12 preceding bytes')
        return {'present': True, 'id_type': None, 'sig_len': None}
    algo, hash_algo, id_type, signer_len, key_id_len = data[-40:-35]
    pad = data[-35:-32]
    sig_len, = struct.unpack('>I', data[-32:-28])
    info = {'present': True, 'id_type': id_type, 'sig_len': sig_len}
    if id_type != 2:
        limitations.append(
            'signature_id_type_not_pkcs7: id_type is not PKCS#7 (2); '
            'trailer unsupported, not a validated signature')
        return info
    if algo or hash_algo or signer_len or key_id_len or pad != b'\x00\x00\x00':
        limitations.append(
            'signature_parameters_nonzero: nonzero algo/hash/signer/'
            'key-id/pad fields for PKCS#7')
        return info
    pkcs7_end = len(data) - 40
    pkcs7_start = pkcs7_end - sig_len
    if sig_len == 0 or pkcs7_start < 0:
        limitations.append(
            'signature_length_inconsistent: sig_len leaves no module '
            'bytes or names an empty PKCS#7 range')
        return info
    info['pkcs7_range'] = (pkcs7_start, pkcs7_end)
    info['pkcs7_sha256'] = sha256_bytes(data[pkcs7_start:pkcs7_end])
    return info


def section_size_note(section, data, limitations, label):
    """Observed file-backed size of a text section, or a status."""
    if section is None:
        return 'absent'
    if section.flags & SHF_COMPRESSED:
        limitations.append(
            f'{label}_compressed: stored size {section.size} bytes; '
            f'decoded size unknown')
        return f'{section.size} bytes (stored, compressed)'
    if not file_backed(section, len(data)):
        limitations.append(
            f'{label}_not_file_backed: SHT_NOBITS or range leaves '
            f'the file')
        return 'not file-backed'
    return f'{section.size} bytes'


def main():
    p = argparse.ArgumentParser(
        description='Static evidence sheet for a Linux kernel module (.ko): '
                    '.modinfo keys, __versions CRCs, __ksymtab sections, '
                    'signature trailer. Counts and standard-key values only.')
    p.add_argument('module', help='path to the .ko file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.module):
        p.error(f'not a file: {args.module}')
    with open(args.module, 'rb') as f:
        data = f.read()
    if data[:2] == GZIP_MAGIC:
        p.error('gzip container: decompress externally (gzip -dc) first, '
                'then run on the plain .ko')
    if data[:6] == XZ_MAGIC:
        p.error('xz container: decompress externally (xz -dc) first, '
                'then run on the plain .ko')
    if data[:4] == ZSTD_MAGIC:
        p.error('zstd container: decompress externally (zstd -dc) first, '
                'then run on the plain .ko')
    try:
        header, sections, names_complete = parse_elf(data)
    except ElfError as e:
        p.error(f'not a usable ELF file: {e}')

    limitations = []
    by_name = {}
    for s in sections:
        by_name.setdefault(s.name, []).append(s)
    if not names_complete:
        limitations.append(
            'incomplete_section_names: a missing named section is '
            'unknown rather than absent')

    applicable = header['type'] == ET_REL
    modinfo_entries = []
    versions_count = versions_distinct = 0
    ksymtab = []
    ksymtab_bad = 0
    linkonce = 'absent'
    sig = {'present': False}

    if applicable:
        for name in ('.modinfo', '__versions', '.gnu.linkonce.this_module',
                     '.init.text', '.exit.text'):
            if len(by_name.get(name, [])) > 1:
                limitations.append(
                    f'duplicate_{name}_section: {len(by_name[name])} '
                    f'sections found; first examined, rest omitted')
        modinfo_sec = by_name.get('.modinfo', [None])[0]
        if modinfo_sec is None:
            if names_complete:
                limitations.append('modinfo_absent: no .modinfo section')
        else:
            modinfo_entries = parse_modinfo(modinfo_sec, data, limitations)
        versions_sec = by_name.get('__versions', [None])[0]
        if versions_sec is None:
            if names_complete:
                limitations.append(
                    'versions_absent: no __versions section; extended '
                    'version sections (__version_ext_names / '
                    '__version_ext_crcs) are not decoded here')
        else:
            versions_count, versions_distinct = parse_versions(
                versions_sec, data, header['is64'], header['endian'],
                limitations)
        for s in sections:
            if s.name.startswith('__ksymtab'):
                if file_backed(s, len(data)) and not (s.flags & SHF_COMPRESSED):
                    ksymtab.append(s)
                else:
                    ksymtab_bad += 1
        if ksymtab_bad:
            limitations.append(
                f'ksymtab_not_file_backed: {ksymtab_bad} __ksymtab* '
                f'section(s) counted without names (SHT_NOBITS, '
                f'compressed, or range leaves the file)')
        linkonce_sec = by_name.get('.gnu.linkonce.this_module', [None])[0]
        if linkonce_sec is None:
            linkonce = 'unknown' if not names_complete else 'absent'
        elif linkonce_sec.flags & SHF_COMPRESSED:
            linkonce = 'unsupported (stored compressed, not inflated)'
        else:
            linkonce = 'present'
        sig = parse_signature(data, limitations)

    counts = Counter(k for k, _v, _o in modinfo_entries)
    shown = {}
    for k, v, _o in modinfo_entries:
        if k in DISPLAY_KEYS and k not in shown:
            shown[k] = v

    L = []
    L.append(f'# Kernel module mine — {os.path.basename(args.module)}')
    L.append('')
    L.append('> Behaviour research only. Counts and module metadata')
    L.append('> only — never code, never contents.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Size | {len(data):,} bytes |')
    L.append(f"| SHA-256 | `{sha256_file(args.module)}` |")
    L.append(f"| ELF class | {header['class']} |")
    L.append(f"| ELF type | {header['type']} "
             f"({'ET_REL — applicable' if applicable else 'not ET_REL — not applicable'}) |")
    L.append(f"| Machine | {machine_name(header['machine'])} |")
    L.append(f"| Sections | {len(sections)} |")
    L.append('')

    if not applicable:
        L.append('Not an `ET_REL` relocatable object: header facts only;')
        L.append('`.modinfo`, `__versions`, and the signature trailer')
        L.append('were not examined.')
        L.append('')
    else:
        L.append('## .modinfo')
        L.append('')
        L.append(f'- Entries: {len(modinfo_entries)} (file order, '
                 f'duplicate keys kept)')
        L.append(f'- Distinct keys: {len(counts)}')
        L.append('')
        if counts:
            L.append('| Key | Count |')
            L.append('|---|---|')
            for key in sorted(counts):
                L.append(f'| `{key}` | {counts[key]} |')
            L.append('')
        if shown:
            L.append('Standard keys:')
            L.append('')
            for key in DISPLAY_KEYS:
                if key in shown:
                    L.append(f'- `{key}`: `{shown[key]}`')
            L.append('')
        L.append('Entry keys in file order (values not shown except '
                 'standard keys above):')
        L.append('')
        L.append(', '.join(f'`{k}`' for k, _v, _o in modinfo_entries))
        L.append('')

        L.append('## __versions')
        L.append('')
        L.append(f'- Record layout: 64 bytes; '
                 f"{'64-bit' if header['is64'] else '32-bit'} CRC + "
                 f"{56 if header['is64'] else 60}-byte name")
        L.append(f'- Entries: {versions_count}')
        L.append(f'- Distinct symbol names: {versions_distinct}')
        L.append('')

        L.append('## __ksymtab* sections')
        L.append('')
        L.append(f'- Sections: {len(ksymtab)}')
        for s in ksymtab:
            L.append(f'- `{s.name}`: file offset {s.offset}, '
                     f'{s.size} bytes (records not decoded)')
        L.append('')

        L.append('## Module layout')
        L.append('')
        L.append(f'- `.gnu.linkonce.this_module`: {linkonce}')
        init_sec = by_name.get('.init.text', [None])[0]
        exit_sec = by_name.get('.exit.text', [None])[0]
        L.append(f"- `.init.text`: {section_size_note(init_sec, data, limitations, 'init_text')}")
        L.append(f"- `.exit.text`: {section_size_note(exit_sec, data, limitations, 'exit_text')}")
        L.append('')

        L.append('## Signature trailer')
        L.append('')
        if not sig['present']:
            L.append('- Absent: no `~Module signature appended~` magic '
                    'at end of file.')
        else:
            L.append(f"- Present; id_type: {sig['id_type']} "
                     f"({'PKCS#7' if sig['id_type'] == 2 else 'not PKCS#7'})")
            L.append(f"- sig_len: {sig['sig_len']} bytes")
            if 'pkcs7_range' in sig:
                a, b = sig['pkcs7_range']
                L.append(f'- PKCS#7 range: file bytes {a}..{b} '
                         f'({b - a} bytes)')
                L.append(f"- PKCS#7 SHA-256: `{sig['pkcs7_sha256']}`")
            L.append('- Certificate, signer, and digest coverage '
                    'not observed.')
        L.append('')

    if limitations:
        L.append('## Limitations')
        L.append('')
        for lim in limitations:
            L.append(f'- {lim}')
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
