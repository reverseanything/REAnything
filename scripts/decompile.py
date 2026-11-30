#!/usr/bin/env python3
"""Generic JADX batch decompiler for Android reverse engineering.

Give it APKs (or .apkm/.xapk bundles — the base APK is extracted first)
and it decompiles each one with JADX, smallest first, resumable via
`.done` markers. Output is Java sources under <out>/<slug>/src/.

Behaviour research only: decompiled sources are for understanding how a
feature works. Never copy proprietary code, strings, icons, images, or
branding from a decompiled app into your own project.

Usage:
    python3 scripts/decompile.py app1.apk app2.apkm --out decompiled
    python3 scripts/decompile.py --targets targets.txt --out decompiled
    python3 scripts/decompile.py app.apk --dry-run   # show the plan only

targets.txt format (one per line, `#` = comment):
    slug  /path/to/app.apk
    slug  /path/to/bundle.apkm

Prerequisites: JDK 17+ and JADX (on PATH, or pass --jadx).
"""
import argparse
import os
import shutil
import subprocess
import sys
import time
import zipfile


def log(msg, log_file=None):
    line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}"
    print(line, flush=True)
    if log_file:
        with open(log_file, 'a') as f:
            f.write(line + '\n')


def base_apk_from_bundle(bundle, workdir):
    """Extract the base APK from a bundle (.apkm/.xapk/.apks)."""
    with zipfile.ZipFile(bundle) as z:
        apks = [(i.filename, i.file_size) for i in z.infolist()
                if i.filename.endswith('.apk') and not i.is_dir()]
    if not apks:
        raise RuntimeError(f'no APK inside {bundle}')
    base = None
    for name, _size in apks:
        if os.path.basename(name) == 'base.apk':
            base = name
            break
    if base is None:
        base = max(apks, key=lambda t: t[1])[0]
    with zipfile.ZipFile(bundle) as z:
        z.extract(base, workdir)
    src = os.path.join(workdir, base)
    dst = os.path.join(workdir, 'base.apk')
    if src != dst:
        shutil.move(src, dst)
    return dst


def count_java(src_dir):
    n = 0
    for _root, _dirs, files in os.walk(src_dir):
        n += sum(1 for fn in files if fn.endswith('.java'))
    return n


def decompile_one(jadx, path, slug, out_root, env, jobs, xmx, log_file):
    d = os.path.join(out_root, slug)
    done = os.path.join(d, '.done')
    if os.path.exists(done):
        log(f'{slug}: SKIP (already decompiled)', log_file)
        return True
    os.makedirs(d, exist_ok=True)
    try:
        if path.lower().endswith(('.apkm', '.xapk', '.apks')):
            base = base_apk_from_bundle(path, d)
        else:
            base = path
        log(f'{slug}: decompiling {base} ...', log_file)
        src = os.path.join(d, 'src')
        shutil.rmtree(src, ignore_errors=True)
        cmd = [jadx, '-j', str(jobs), '--no-res', '-d', src, base]
        with open(os.path.join(d, 'jadx.log'), 'w') as lf:
            r = subprocess.run(cmd, env={**env, 'JADX_OPTS': f'-Xmx{xmx}'},
                               stdout=lf, stderr=subprocess.STDOUT, text=True)
        # jadx exit 3 = "finished with errors": output is still produced for
        # the classes that decompiled. A run counts as usable when it produced
        # real sources, even with per-class errors (obfuscated apps always
        # have some).
        java_count = count_java(src)
        log(f'{slug}: jadx exit={r.returncode}, java files={java_count}', log_file)
        if r.returncode in (0, 1, 3) and (r.returncode == 0 or java_count >= 100):
            with open(done, 'w') as f:
                f.write('partial' if r.returncode == 3 else 'ok\n')
            log(f'{slug}: DONE ({"partial" if r.returncode == 3 else "clean"}, '
                f'{java_count} java files)', log_file)
            return True
        log(f'{slug}: FAILED (see jadx.log), continuing to next app', log_file)
        return False
    except Exception as e:
        log(f'{slug}: ERROR {e!r}, continuing', log_file)
        return False


def parse_targets(args):
    targets = []
    for path in args.inputs:
        slug = os.path.splitext(os.path.basename(path))[0]
        targets.append((slug, path))
    if args.targets:
        with open(args.targets) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                parts = line.split()
                if len(parts) != 2:
                    raise ValueError(f'bad line in {args.targets}: {line!r} '
                                     '(expected: slug  /path/to/app.apk)')
                targets.append((parts[0], parts[1]))
    # Smallest first: the quick wins land early and the long jobs run last.
    targets.sort(key=lambda t: os.path.getsize(t[1]) if os.path.exists(t[1]) else 0)
    return targets


def main():
    p = argparse.ArgumentParser(
        description='Batch-decompile Android APKs/bundles with JADX (behaviour research only).')
    p.add_argument('inputs', nargs='*', help='APK or bundle files to decompile')
    p.add_argument('--targets', help='file with "slug  /path/to/app" lines')
    p.add_argument('--out', default='decompiled', help='output directory (default: decompiled)')
    p.add_argument('--jadx', default=None,
                   help='path to jadx binary (default: jadx on PATH, else ./tools/jadx/bin/jadx)')
    p.add_argument('--java-home', default=None,
                   help='JDK home (default: $JAVA_HOME, else java on PATH)')
    p.add_argument('--jobs', type=int, default=2, help='jadx threads (default: 2)')
    p.add_argument('--xmx', default='3g', help='JADX heap, e.g. 3g (default: 3g)')
    p.add_argument('--dry-run', action='store_true', help='print the plan and exit')
    args = p.parse_args()

    targets = parse_targets(args)
    if not targets:
        p.error('no inputs: pass APK files or --targets')

    jadx = args.jadx or shutil.which('jadx') or os.path.join('tools', 'jadx', 'bin', 'jadx')
    jadx_ok = os.path.isfile(jadx) and os.access(jadx, os.X_OK)
    if not jadx_ok and not args.dry_run:
        p.error(f'jadx not found at {jadx!r} — install JADX or pass --jadx')

    env = dict(os.environ)
    if args.java_home:
        env['JAVA_HOME'] = args.java_home
        env['PATH'] = os.path.join(args.java_home, 'bin') + ':' + env.get('PATH', '')

    out_root = os.path.abspath(args.out)
    os.makedirs(out_root, exist_ok=True)
    log_file = os.path.join(out_root, 'DECOMPILE_LOG.txt')

    if args.dry_run:
        print(f'jadx: {jadx}' + ('' if jadx_ok else '  (not found — install JADX or pass --jadx)'))
        print(f'out:  {out_root}')
        for slug, path in targets:
            size = os.path.getsize(path) if os.path.exists(path) else -1
            print(f'  {slug}: {path} ({size} bytes)')
        return 0

    ok = True
    for slug, path in targets:
        if not decompile_one(jadx, path, slug, out_root, env, args.jobs, args.xmx, log_file):
            ok = False
    log('ALL APPS PROCESSED', log_file)
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
