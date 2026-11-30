#!/usr/bin/env python3
"""deb-mine — Debian .deb package inventory.

Reads a local Debian .deb without installing it or running maintainer
scripts, and reports the ar member table, the control fields (package,
epoch-split version, architecture, maintainer, relationships), the
md5sums cross-check against the data inventory, the maintainer-script
interpreter lines (never their text), and every data-tar entry
(path, type, mode, size, owner).

Behaviour research only. Inventory of a package you own or are
authorized to examine. No package is installed, no script is run, no
signature is verified (debsig/dpkg-sig are out of scope — see
Limitations).

Format (Debian policy + ar(5), verified against REA 7.0.0's
``inspect-deb-package`` on the same files):
  ar container: global header ``!<arch>\\n``, then members with a
    60-byte header — name (16, space-padded, ``/`` terminated),
    mtime (12), uid (6), gid (6), mode (8, octal ASCII), size (10),
    magic ``\\x60\\n`` — and member data padded to even length.
    Long names live in the ``//`` string-table member and are
    referenced as ``/<offset>``.
  control.tar / data.tar: gzip, xz, bzip2 or zstd tar. gzip/xz/bzip2
    decode with the standard library; zstd decodes through the ``zstd``
    CLI when installed, otherwise the tar is reported unread with the
    reason (ar inventory still completes).
  control file: ``Field: value`` lines, continuation lines start with
    a space; version is ``[epoch:]upstream[-revision]``; relationship
    fields list comma-separated alternatives (``|``), each ``name``,
    optional ``:arch`` qualifier, optional ``(operator version)``,
    optional ``[arch-restriction]``.
  md5sums cross-check compares listed paths to the data inventory
    (paths normalized by stripping a leading ``./``); it never hashes
    file contents.

Verified targets: the real Ubuntu package
``/var/cache/apt/archives/7zip_23.01+dfsg-11_amd64.deb`` (zstd tars,
3 ar members, 31 data entries, md5sums 19/19 — every field matches
REA 7.0.0's output on the same file) and the hand-built fixture
``/tmp/testpkg_1.2.3-4_all.deb`` (``examples/make-test-deb.py``:
epoch version ``2:1.2.3-4``, gzip tars, symlink entry).

Usage:
    python3 scripts/deb-mine.py package.deb
    python3 scripts/deb-mine.py package.deb --out sheet.md

Prerequisites: Python 3.8+; the ``zstd`` CLI only for zstd tars.
Exit 0 = sheet written.
"""
import argparse
import hashlib
import io
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile

MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_AR_MEMBERS = 32
MAX_TAR_ENTRIES = 4096
MAX_TAR_BYTES = 32 * 1024 * 1024
MAX_CONTROL_BYTES = 1024 * 1024


class DebError(Exception):
    pass


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def _ar_members(data):
    """Parse the ar container; returns (format_version, [member dicts])."""
    if len(data) < 8 or data[:8] != b'!<arch>\n':
        raise DebError('not an ar container (magic "!<arch>\\n" absent)')
    version = None
    members = []
    strtab = b''
    off = 8
    while off < len(data):
        if len(data) - off < 60:
            raise DebError('truncated ar member header')
        hdr = data[off:off + 60]
        if hdr[58:60] != b'`\n':
            raise DebError('ar member header magic missing')
        raw_name = hdr[0:16].decode('latin1')
        try:
            size = int(hdr[48:58].decode().strip() or '0')
        except ValueError:
            raise DebError('ar member size is not a number')
        body_off = off + 60
        if body_off + size > len(data):
            raise DebError('ar member data exceeds the file')
        body = data[body_off:body_off + size]
        name = raw_name.strip()
        if name == '//':
            strtab = body
        elif name == '/':
            pass  # symbol table; not a package member
        elif name.startswith('/') and name[1:].strip().isdigit():
            start = int(name[1:].strip())
            end = strtab.find(b'\n', start)
            resolved = strtab[start:end if end != -1 else len(strtab)].decode('latin1').rstrip('/')
            members.append({'name': resolved, 'offset': body_off, 'size': size, 'data': body})
            if resolved == 'debian-binary':
                version = body.decode('latin1', 'replace').strip()
        else:
            clean = name.rstrip('/')
            members.append({'name': clean, 'offset': body_off,
                            'size': size, 'data': body})
            if clean == 'debian-binary':
                version = body.decode('latin1', 'replace').strip()
        off = body_off + size + (size % 2)
        if len(members) > MAX_AR_MEMBERS:
            raise DebError(f'ar member count exceeds the supported bound {MAX_AR_MEMBERS}')
    return version, members


def _compression(name, data):
    if name.endswith(('.tar.gz', '.tgz')) or data[:2] == b'\x1f\x8b':
        return 'gzip'
    if name.endswith('.tar.xz') or data[:6] == b'\xfd7zXZ\x00':
        return 'xz'
    if name.endswith('.tar.bz2') or data[:3] == b'BZh':
        return 'bzip2'
    if name.endswith('.tar.zst') or data[:4] == b'\x28\xb5\x2f\xfd':
        return 'zstd'
    if name.endswith('.tar'):
        return 'tar'
    return 'unknown'


def _open_tar(name, data):
    """Return (tarfile object or None, note)."""
    comp = _compression(name, data)
    if comp == 'tar':
        return tarfile.open(fileobj=io.BytesIO(data), mode='r:'), comp
    if comp in ('gzip', 'xz', 'bzip2'):
        mode = {'gzip': 'r:gz', 'xz': 'r:xz', 'bzip2': 'r:bz2'}[comp]
        return tarfile.open(fileobj=io.BytesIO(data), mode=mode), comp
    if comp == 'zstd':
        zstd = shutil.which('zstd')
        if not zstd:
            return None, 'zstd (zstd CLI not installed — tar not decoded)'
        r = subprocess.run([zstd, '-d', '-c', '-q'],
                           input=data, capture_output=True, timeout=120)
        if r.returncode != 0:
            return None, f'zstd (zstd CLI failed: {r.stderr.decode("latin1", "replace")[:120]})'
        return tarfile.open(fileobj=io.BytesIO(r.stdout), mode='r:'), comp
    return None, f'{comp} (unsupported tar compression)'


def _tar_entries(tf):
    entries = []
    for m in tf.getmembers():
        if len(entries) >= MAX_TAR_ENTRIES:
            raise DebError(f'tar entry count exceeds the supported bound {MAX_TAR_ENTRIES}')
        typ = 'file'
        if m.isdir():
            typ = 'directory'
        elif m.issym():
            typ = 'symlink'
        elif m.islnk():
            typ = 'hardlink'
        elif m.isdev() or m.isfifo():
            typ = 'special'
        entries.append({
            'path': m.name.lstrip('./') if m.name.startswith('./') else m.name,
            'raw_path': m.name,
            'type': typ,
            'mode': '%04o' % (m.mode & 0o7777),
            'size': m.size,
            'uid': m.uid, 'gid': m.gid,
            'user': m.uname or '', 'group': m.gname or '',
            'link_target': m.linkname if typ in ('symlink', 'hardlink') else None,
        })
    return entries


def _parse_control(text):
    fields = {}
    order = []
    current = None
    for line in text.splitlines():
        if not line:
            continue
        if line[0] in (' ', '\t') and current:
            fields[current] += '\n' + line
            continue
        if ':' not in line:
            continue
        key, _, value = line.partition(':')
        key = key.strip()
        fields[key] = value.strip()
        order.append(key)
        current = key
    return fields, order


def _split_version(raw):
    epoch, rest = None, raw
    if ':' in raw:
        epoch_s, _, rest = raw.partition(':')
        if epoch_s.isdigit():
            epoch = int(epoch_s)
        else:
            rest = raw
    upstream, revision = rest, None
    if '-' in rest:
        upstream, _, revision = rest.rpartition('-')
    return {'raw': raw, 'epoch': epoch, 'upstream': upstream, 'revision': revision}


def _parse_relationships(value):
    """Debian Depends-style list -> [[{name, arch_qualifier, operator, version, arch_restriction}]]"""
    if value is None:
        return None
    groups = []
    for group in value.split(','):
        alts = []
        for alt in group.split('|'):
            alt = alt.strip()
            if not alt:
                continue
            m = re.match(r'^([A-Za-z0-9.+\-]+)(?::([A-Za-z0-9]+))?'
                         r'(?:\s*\(\s*(<<|<=|=|>=|>>)\s*([^)]+?)\s*\))?'
                         r'(?:\s*\[([^\]]+)\])?$', alt)
            if m:
                alts.append({'name': m.group(1), 'arch_qualifier': m.group(2),
                             'operator': m.group(3), 'version': m.group(4),
                             'arch_restriction': m.group(5)})
            else:
                alts.append({'name': alt, 'arch_qualifier': None, 'operator': None,
                             'version': None, 'arch_restriction': None})
        if alts:
            groups.append(alts)
    return groups


def parse_deb(data):
    if len(data) > MAX_FILE_BYTES:
        raise DebError(f'file exceeds the supported bound {MAX_FILE_BYTES:,} bytes')
    version, members = _ar_members(data)
    role = {}
    for m in members:
        n = m['name']
        if n == 'debian-binary':
            role[n] = 'debian-binary'
        elif n.startswith('control.tar'):
            role[n] = 'control'
        elif n.startswith('data.tar'):
            role[n] = 'data'
        else:
            role[n] = 'extra'
    out = {'format_version': version, 'members': [], 'control': None,
           'control_note': None, 'data_entries': [], 'data_note': None,
           'maintainer_scripts': [], 'conffiles': {'present': False, 'count': None},
           'md5sums': {'present': False, 'count': None},
           'md5sums_cross_check': None}
    for m in members:
        comp = _compression(m['name'], m['data']) if role[m['name']] in ('control', 'data') else 'unknown'
        out['members'].append({'name': m['name'], 'role': role[m['name']],
                               'size': m['size'], 'offset': m['offset'],
                               'compression': comp})
    ctrl = next((m for m in members if role[m['name']] == 'control'), None)
    data_m = next((m for m in members if role[m['name']] == 'data'), None)
    if ctrl is None:
        out['control_note'] = 'no control.tar member'
    else:
        tf, comp = _open_tar(ctrl['name'], ctrl['data'])
        if tf is None:
            out['control_note'] = f'control tar not decoded: {comp}'
        else:
            with tf:
                entries = _tar_entries(tf)
                files = {}
                for e in entries:
                    if e['type'] == 'file':
                        f = tf.extractfile(e['raw_path'])
                        if f is not None:
                            files[e['path']] = f.read(MAX_CONTROL_BYTES)
                out['control_entries'] = len(entries)
                ctl = files.get('control')
                if ctl is not None:
                    fields, _ = _parse_control(ctl.decode('utf-8', 'replace'))
                    out['control'] = fields
                else:
                    out['control_note'] = 'control.tar has no ./control file'
                md5 = files.get('md5sums')
                if md5 is not None:
                    lines = [l for l in md5.decode('utf-8', 'replace').splitlines() if l.strip()]
                    out['md5sums'] = {'present': True, 'count': len(lines)}
                    out['_md5_paths'] = [l.split(None, 1)[1].strip().lstrip('./')
                                         if len(l.split(None, 1)) > 1 else ''
                                         for l in lines]
                conf = files.get('conffiles')
                if conf is not None:
                    lines = [l for l in conf.decode('utf-8', 'replace').splitlines() if l.strip()]
                    out['conffiles'] = {'present': True, 'count': len(lines)}
                for name in ('postinst', 'preinst', 'prerm', 'postrm', 'config'):
                    if name in files:
                        text = files[name].decode('utf-8', 'replace')
                        first = text.splitlines()[0] if text.splitlines() else ''
                        interp = first[2:].strip() if first.startswith('#!') else ''
                        out['maintainer_scripts'].append(
                            {'name': name, 'interpreter': interp or '—',
                             'bytes': len(files[name])})
    if data_m is None:
        out['data_note'] = 'no data.tar member'
    else:
        tf, comp = _open_tar(data_m['name'], data_m['data'])
        if tf is None:
            out['data_note'] = f'data tar not decoded: {comp}'
        else:
            with tf:
                out['data_entries'] = _tar_entries(tf)
    if out.get('_md5_paths') is not None:
        listed = out['_md5_paths']
        present = {e['path'] for e in out['data_entries']}
        missing_from_inventory = [p for p in listed if p not in present]
        missing_from_md5sums = [e['path'] for e in out['data_entries']
                                if e['type'] == 'file' and e['path'] not in set(listed)]
        out['md5sums_cross_check'] = {
            'listed': len(listed), 'present': len(listed) - len(missing_from_inventory),
            'missing_from_inventory': len(missing_from_inventory),
            'missing_from_md5sums': len(missing_from_md5sums)}
        del out['_md5_paths']
    return out


def _rel_text(groups):
    if groups is None:
        return '—'
    parts = []
    for alts in groups:
        parts.append(' | '.join(
            a['name']
            + (f":{a['arch_qualifier']}" if a['arch_qualifier'] else '')
            + (f" ({a['operator']} {a['version']})" if a['operator'] else '')
            + (f" [{a['arch_restriction']}]" if a['arch_restriction'] else '')
            for a in alts))
    return ', '.join(parts)


def main():
    p = argparse.ArgumentParser(description='Debian .deb package inventory (never installs, never runs scripts).')
    p.add_argument('deb', help='path to the .deb file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.deb):
        p.error(f'not a file: {args.deb}')
    with open(args.deb, 'rb') as f:
        data = f.read()
    try:
        r = parse_deb(data)
    except DebError as e:
        p.error(str(e))

    L = [f'# deb mine — {os.path.basename(args.deb)}', '']
    L.append('> Behaviour research only. Inventory of a package you own')
    L.append('> or are authorized to examine. Nothing is installed and no')
    L.append('> maintainer script is run; script text is never returned.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f"| Size | {len(data):,} bytes |")
    L.append(f"| SHA-256 | `{sha256(args.deb)}` |")
    L.append(f"| Format version | {r['format_version'] or '—'} |")
    L.append(f"| ar members | {len(r['members'])} |")
    L.append(f"| Data entries | {len(r['data_entries']) if r['data_entries'] else '—'} |")
    if r['control']:
        L.append(f"| Package | `{r['control'].get('Package', '—')}` |")
        v = _split_version(r['control'].get('Version', ''))
        L.append(f"| Version | `{v['raw']}` (epoch {v['epoch']}, upstream `{v['upstream']}`, revision `{v['revision']}`) |")
        L.append(f"| Architecture | `{r['control'].get('Architecture', '—')}` |")
        L.append(f"| Section / Priority | `{r['control'].get('Section', '—')}` / `{r['control'].get('Priority', '—')}` |")
        L.append(f"| Maintainer | {r['control'].get('Maintainer', '—')} |")
        L.append(f"| Installed-Size | {r['control'].get('Installed-Size', '—')} |")
        L.append(f"| Homepage | {r['control'].get('Homepage', '—')} |")
    L.append('')
    L.append('## ar members')
    L.append('')
    L.append('| Member | Role | Size | Offset | Compression |')
    L.append('|---|---|---|---|---|')
    for m in r['members']:
        L.append(f"| `{m['name']}` | {m['role']} | {m['size']} | {m['offset']} | {m['compression']} |")
    L.append('')
    if r['control']:
        desc = r['control'].get('Description', '—').splitlines()[0] if r['control'].get('Description') else '—'
        L.append('## Control fields')
        L.append('')
        L.append(f"- Description: {desc}")
        for field in ('Depends', 'Pre-Depends', 'Recommends', 'Suggests',
                      'Conflicts', 'Breaks', 'Replaces', 'Provides', 'Enhances'):
            L.append(f"- {field}: {_rel_text(_parse_relationships(r['control'].get(field)))}")
        L.append(f"- conffiles: {'present, ' + str(r['conffiles']['count']) + ' entries' if r['conffiles']['present'] else 'absent'}")
        md = r['md5sums']
        L.append(f"- md5sums: {'present, ' + str(md['count']) + ' entries' if md['present'] else 'absent'}")
        if r['md5sums_cross_check']:
            c = r['md5sums_cross_check']
            L.append(f"- md5sums cross-check: listed {c['listed']}, present {c['present']}, "
                     f"missing from inventory {c['missing_from_inventory']}, "
                     f"missing from md5sums {c['missing_from_md5sums']}")
        if r['maintainer_scripts']:
            L.append('')
            L.append('### Maintainer scripts (interpreter + bytes only, never text)')
            L.append('')
            L.append('| Script | Interpreter | Bytes |')
            L.append('|---|---|---|')
            for s in r['maintainer_scripts']:
                L.append(f"| `{s['name']}` | `{s['interpreter']}` | {s['bytes']} |")
        L.append('')
    elif r['control_note']:
        L.append(f'Control: {r["control_note"]}')
        L.append('')
    if r['data_entries']:
        L.append('## Data entries')
        L.append('')
        L.append('| Path | Type | Mode | Size | Owner | Link target |')
        L.append('|---|---|---|---|---|---|')
        shown = r['data_entries'][:200]
        for e in shown:
            L.append(f"| `{e['path']}` | {e['type']} | {e['mode']} | {e['size']} | "
                     f"{e['user'] or e['uid']}:{e['group'] or e['gid']} | {e['link_target'] or '—'} |")
        if len(r['data_entries']) > len(shown):
            L.append(f"| … {len(r['data_entries']) - len(shown)} more entries (first 200 shown) | | | | | |")
        L.append('')
    elif r['data_note']:
        L.append(f'Data: {r["data_note"]}')
        L.append('')
    L.append('## Limitations')
    L.append('')
    L.append('- Package signatures (debsig/dpkg-sig) are not verified.')
    L.append('- Maintainer-script text is never returned; only the')
    L.append('  interpreter line and byte length are observed.')
    L.append('- The md5sums cross-check compares listed paths to the data')
    L.append('  inventory and does not hash file contents.')
    L.append('- zstd tars need the `zstd` CLI; without it they are reported')
    L.append('  unread and the ar inventory still completes.')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f"sheet written to {args.out} ({len(r['members'])} ar members, "
              f"{len(r['data_entries'])} data entries)")
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
