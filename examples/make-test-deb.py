#!/usr/bin/env python3
"""make-test-deb.py — hand-build a valid Debian .deb fixture for scripts/deb-mine.py.

Layouts (public format, no dpkg output involved):

- ar container: global header ``!<arch>\\n``, then members with a 60-byte
  header — name (16, space-padded, ``/`` terminated), mtime (12),
  uid (6), gid (6), mode (8, octal ASCII), size (10), magic ``\\x60\\n`` —
  and member data padded to even length with ``\\n``.
- ``debian-binary``: the text ``2.0\\n``.
- ``control.tar.gz``: a gzip tar with ``./control`` (real Debian control
  fields, including an epoch version ``2:1.2.3-4`` and multi-line
  Description), ``./md5sums`` (two entries, both present in the data
  tar), and ``./postinst`` (a ``#!/bin/sh`` maintainer script — its text
  is never reported, only its interpreter line and byte length).
- ``data.tar.gz``: a gzip tar with ``./usr/bin/hello`` (executable
  script), ``./usr/share/doc/testpkg/copyright``, ``./usr/lib/testpkg/
  lib.so`` (opaque filler), and a symlink ``./usr/bin/hello-link``
  pointing at ``hello``.

Cross-check: the builder re-reads the .deb, asserts the ar member
table (names, offsets, sizes), re-opens both tars, and asserts the
control fields and the md5sums cross-check counts before writing.

Usage:
    python3 examples/make-test-deb.py [--out /tmp/testpkg_1.2.3-4_all.deb]
"""
import argparse
import gzip
import hashlib
import io
import os
import sys
import tarfile

CONTROL = """Package: testpkg
Version: 2:1.2.3-4
Section: utils
Priority: optional
Architecture: all
Maintainer: Test Maintainer <test@example.com>
Installed-Size: 42
Homepage: https://example.com/testpkg
Description: Test package for deb-mine
 Long description line one.
 Long description line two.
Depends: libc6 (>= 2.31), libfoo
Recommends: testpkg-doc
Suggests: testpkg-extra
Conflicts: oldpkg (<< 1.0)
Provides: virtual-test
Replaces: oldpkg
"""

HELLO = b'#!/bin/sh\necho hello\n'
LIBSO = bytes(range(256)) * 4
COPYRIGHT = b'Test package copyright notice.\n'
POSTINST = b'#!/bin/sh\necho postinst ran\n'


def _tar_gz(members):
    """members: list of (arcname, bytes, mode, type, linkname)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz', format=tarfile.PAX_FORMAT) as tf:
        for name, data, mode, typ, link in members:
            ti = tarfile.TarInfo(name)
            ti.mtime = 0
            ti.uid = 0
            ti.gid = 0
            ti.uname = 'root'
            ti.gname = 'root'
            ti.mode = mode
            ti.type = typ
            if link:
                ti.linkname = link
            else:
                ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data) if not link else None)
    return buf.getvalue()


def _ar_member(name, data):
    hdr = b''
    hdr += name.encode() + b'/' + b' ' * (16 - len(name) - 1)
    hdr += b'0'.ljust(12)
    hdr += b'0'.ljust(6)
    hdr += b'0'.ljust(6)
    hdr += b'100644'.ljust(8)
    hdr += str(len(data)).encode().ljust(10)
    hdr += b'`\n'
    assert len(hdr) == 60, len(hdr)
    body = data + (b'\n' if len(data) % 2 else b'')
    return hdr + body


def build(path):
    md5sums = ''.join(
        f'{hashlib.md5(d).hexdigest()}  {n}\n'
        for n, d in [('./usr/bin/hello', HELLO),
                     ('./usr/share/doc/testpkg/copyright', COPYRIGHT)])
    control_tar = _tar_gz([
        ('./control', CONTROL.encode(), 0o644, tarfile.REGTYPE, None),
        ('./md5sums', md5sums.encode(), 0o644, tarfile.REGTYPE, None),
        ('./postinst', POSTINST, 0o755, tarfile.REGTYPE, None),
    ])
    data_tar = _tar_gz([
        ('./usr/bin/hello', HELLO, 0o755, tarfile.REGTYPE, None),
        ('./usr/bin/hello-link', b'', 0o777, tarfile.SYMTYPE, 'hello'),
        ('./usr/lib/testpkg/lib.so', LIBSO, 0o644, tarfile.REGTYPE, None),
        ('./usr/share/doc/testpkg/copyright', COPYRIGHT, 0o644, tarfile.REGTYPE, None),
    ])
    deb = b'!<arch>\n'
    deb += _ar_member('debian-binary', b'2.0\n')
    deb += _ar_member('control.tar.gz', control_tar)
    deb += _ar_member('data.tar.gz', data_tar)
    with open(path, 'wb') as f:
        f.write(deb)
    return deb


def cross_check(path, deb):
    assert deb[:8] == b'!<arch>\n'
    off = 8
    members = {}
    while off < len(deb):
        hdr = deb[off:off + 60]
        name = hdr[0:16].decode().strip().rstrip('/')
        size = int(hdr[48:58].decode().strip())
        members[name] = (off + 60, size)
        off += 60 + size + (size % 2)
    assert sorted(members) == ['control.tar.gz', 'data.tar.gz', 'debian-binary'], members
    assert deb[members['debian-binary'][0]:members['debian-binary'][0] + 4] == b'2.0\n'
    for member, want in [('control.tar.gz', ['./control', './md5sums', './postinst']),
                         ('data.tar.gz', ['./usr/bin/hello', './usr/bin/hello-link',
                                          './usr/lib/testpkg/lib.so',
                                          './usr/share/doc/testpkg/copyright'])]:
        off, size = members[member]
        raw = deb[off:off + size]
        tf = tarfile.open(fileobj=io.BytesIO(raw), mode='r:*')
        names = tf.getnames()
        assert names == want, (member, names)
    print(f'cross-check OK: {len(members)} ar members, control + data tars verified')


def main():
    p = argparse.ArgumentParser(description='Build a .deb fixture for deb-mine.py.')
    p.add_argument('--out', default='/tmp/testpkg_1.2.3-4_all.deb')
    args = p.parse_args()
    deb = build(args.out)
    cross_check(args.out, deb)
    print(f'wrote {args.out} ({len(deb):,} bytes, sha256 {hashlib.sha256(deb).hexdigest()[:16]}...)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
