#!/usr/bin/env python3
"""quick-mine — one command, one report. Day-to-day triage for any file.

Drop any file on it. It detects the type, runs the right miners, and writes
a dated Markdown report. No flags needed for the common case.

    python3 scripts/quick-mine.py target.apk
    python3 scripts/quick-mine.py target.ipa --keywords login,session
    python3 scripts/quick-mine.py /bin/ls --out-dir reports/
    python3 scripts/quick-mine.py target.apk --deep        # also run JADX decompile (slow)

What it runs:
  - any file      -> scripts/static-mine.py (counts only)
  - .apk          -> scripts/verify-apk-integrity.py (signature + cert)
  - .ipa          -> scripts/ipa-mine.py (plist + bundle inventory)
  - .exe/.dll     -> scripts/pe-mine.py (PE headers + sections + DLLs)
  - Mach-O        -> scripts/macho-mine.py (header + load commands + dylibs)
  - .js/.mjs      -> scripts/js-mine.py (bundle stats + minification signal)
  - .pyc          -> scripts/pyc-mine.py (code-object tree)
  - .deb          -> scripts/deb-mine.py (ar + control + data inventory)
  - .zip/.tar     -> scripts/archive-mine.py (member inventory)
  - .vsix         -> scripts/vsix-mine.py (VS Code package inventory)
  - OCI layout dir -> scripts/oci-mine.py (image-layout inventory)
  - NVS partition -> scripts/esp-nvs-mine.py (ESP-IDF NVS decode)
  - .wasm         -> scripts/wasm-mine.py (sections + imports/exports)
  - .pck          -> scripts/godot-mine.py (version + resources)
  - firmware image -> scripts/fw-mine.py (magic detection + triage)
  - ELF           -> scripts/native-mine.py (symbols + hardening)
  - ELF (Go)      -> + scripts/go-mine.py (buildinfo: version, modules)
  - ELF (Rust)    -> + scripts/rust-mine.py (.comment rustc version)
  - .beam         -> scripts/beam-mine.py (Erlang atoms/exports/imports)
  - .db/.sqlite   -> scripts/sqlite-mine.py (tables, columns, row counts)
  - CycloneDX .json -> scripts/sbom-mine.py (components, licenses, edges)
  - Maven .xml    -> scripts/maven-mine.py (coordinates, versions, deps)
  - uImage        -> scripts/uimage-mine.py (U-Boot header facts)
  - ELF           -> + scripts/elf-notes-mine.py (notes, debug-link, unwind)
  - ELF (.ko)     -> + scripts/modinfo-mine.py (.modinfo, only when present)
  - PE            -> + scripts/pe-overlay-mine.py (overlay size + fingerprint)
  - bFLT          -> scripts/bflt-mine.py (flat binary header)
  - .nes          -> scripts/ines-mine.py (iNES / NES 2.0 header)
  - .uf2          -> scripts/uf2-mine.py (UF2 container inventory)
  - .wav/.ogg/.bk2/.bik -> scripts/media-mine.py (RIFF/WAV + Ogg + Bink 2 + Vulkan pipeline cache)
  - .ips          -> scripts/ips-mine.py (Apple crash log)
  - .hap          -> scripts/hap-mine.py (HarmonyOS bundle inventory)
  - SLSA .json    -> scripts/provenance-mine.py (build attestation)
  - config-*      -> scripts/kernel-config-mine.py (CONFIG_ counts)
  - .zip (trace)  -> + scripts/playwright-mine.py (Playwright trace)
  - .vi/.ctl/.llb -> scripts/labview-mine.py (LabVIEW RSRC container;
                     also scans a host file, e.g. a LabVIEW-built PE)
  - .ptx/.fatbin  -> scripts/gpu-mine.py (PTX kernels + CUDA fatbin)
  - .wxapkg       -> scripts/wxapkg-mine.py (WeChat mini-program package)
  - .vcd          -> scripts/signal-mine.py (sigrok UART decode)
  - NTFS image    -> scripts/ntfs-mine.py ($MFT inventory)
  - .json (RL manifest) -> scripts/rl-env-mine.py (environment manifest)
  - ELF           -> + scripts/sea-mine.py / deno-mine.py / bun-mine.py
                     (standalone runtimes, only when the blob is present)
  - ELF           -> + scripts/gpu-mine.py (only when GPU objects found)
  - ELF --deep    -> + scripts/rizin-mine.py (function inventory, slow)
  - YARA          -> scripts/yara-mine.py directly (needs --rules)
  - global-metadata.dat -> scripts/il2cpp-mine.py (metadata counts)
  - .asar         -> scripts/electron-mine.py (asar inventory)
  - libapp.so     -> scripts/dart-mine.py (Flutter/Dart markers)
  - .dll/.exe (.NET) -> + scripts/dotnet-mine.py + scripts/cil-mine.py
  - .dll/.exe --deep -> + scripts/csharp-mine.py (real C# decompile)
  - .gdc/.gdsc    -> scripts/godot-decomp.py (GDScript recovery)
  - .pck --deep   -> + scripts/godot-recover.py (full project recovery)
  - .aab          -> scripts/aab-mine.py (bundle inventory)
  - .har          -> scripts/har-mine.py (recorded traffic)
  - .pcap         -> scripts/pcap-mine.py (packet inventory)
  - .safetensors/.gguf -> scripts/model-mine.py (AI model inventory)
  - .unity3d/.ab  -> scripts/unity-mine.py (Unity bundle inventory)
  - .apk --deep   -> scripts/decompile.py (full JADX batch, resumable)

Behaviour research only. Static analysis of files you own or are
authorized to examine. No DRM bypass, no modded builds, no backends.
"""
import argparse
import datetime
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip()


def _looks_like_nvs(path):
    """ESP-IDF NVS partition: whole 4096-byte pages, first page in an
    active/full/freeing state with format version v1/v2 and a valid
    seeded-CRC32 header (see esp-nvs-mine.py). The header CRC makes a
    false positive on a random binary effectively impossible."""
    import binascii
    import struct
    size = os.path.getsize(path)
    if size == 0 or size % 4096 != 0:
        return False
    with open(path, 'rb') as f:
        page = f.read(4096)
    state = struct.unpack_from('<I', page, 0)[0]
    if state not in (0xFFFFFFFE, 0xFFFFFFFC, 0xFFFFFFF8, 0xFFFFFFF0):
        return False
    if page[8] not in (0xFF, 0xFE):
        return False
    if any(b != 0xFF for b in page[9:28]):
        return False
    declared = struct.unpack_from('<I', page, 28)[0]
    return declared == (binascii.crc32(page[4:28], 0xFFFFFFFF) & 0xFFFFFFFF)


def sniff(path):
    with open(path, 'rb') as f:
        magic = f.read(16)
    if magic[:2] == b'PK':
        return 'zip'
    if magic[:2] == b'MZ':
        return 'pe'
    if magic[:4] == b'\x00asm':
        return 'wasm'
    if magic[:4] == b'GDPC':
        return 'godot'
    if (magic[:4] in (b'hsqs', b'sqsh', b'HDR0', b'\x27\x05\x19\x56')
            or magic[:2] == b'\x85\x19'
            or magic[:8] == b'ANDROID!'):
        return 'fw'
    if magic[:4] in (b'\xfe\xed\xfa\xce', b'\xfe\xed\xfa\xcf', b'\xce\xfa\xed\xfe',
                     b'\xcf\xfa\xed\xfe', b'\xca\xfe\xba\xbe', b'\xca\xfe\xba\xbf'):
        return 'macho'
    if magic[:4] == b'\x7fELF':
        return 'elf'
    if magic[:16] == b'SQLite format 3\x00':
        return 'sqlite'
    if magic[:4] == b'FOR1':
        return 'beam'
    if magic[:4] == b'bFLT':
        return 'bflt'
    if magic[:4] == b'NES\x1a':
        return 'ines'
    if magic[:4] == b'UF2\n':
        return 'uf2'
    if magic[:4] in (b'RIFF', b'OggS'):
        return 'media'
    if magic[:3] == b'KB2':
        return 'media'  # Bink 2 video (KB2 + revision letter)
    if magic[:8] == b'\x20\x00\x00\x00\x01\x00\x00\x00':
        return 'media'  # Vulkan pipeline cache VersionOne header (size 32, version 1)
    if magic[:6] == b'RSRC\r\n':
        return 'labview'
    if _looks_like_nvs(path):
        return 'nvs'
    if magic[3:11] == b'NTFS    ':
        return 'ntfs'
    return 'generic'


def main():
    p = argparse.ArgumentParser(description='One-command triage: detect a file, mine it, write a report.')
    p.add_argument('target', help='file to mine, or an OCI image-layout directory')
    p.add_argument('--keywords', help='comma-separated keywords for static-mine')
    p.add_argument('--out-dir', default='reports', help='report directory (default: reports/)')
    p.add_argument('--deep', action='store_true', help='also run the full decompiler for APKs/.NET/PCK (slow)')
    p.add_argument('--expect-cert', help='expected APK signer cert SHA-256 for the integrity check')
    args = p.parse_args()

    if os.path.isdir(args.target):
        # An OCI image-layout directory is the only directory target.
        target = os.path.abspath(args.target)
        if not os.path.isfile(os.path.join(target, 'oci-layout')):
            p.error(f'not a file or an OCI image-layout directory: {args.target}')
        stamp = datetime.datetime.now().strftime('%Y%m%d-%H%M')
        os.makedirs(args.out_dir, exist_ok=True)
        report = os.path.join(os.path.abspath(args.out_dir),
                              f"{os.path.basename(target)}-oci-{stamp}.md")
        rc, out = run([sys.executable, os.path.join(HERE, 'oci-mine.py'), target])
        text = (f'# quick-mine — {os.path.basename(target)}\n\n'
                'Detected: OCI image-layout directory.\n\n'
                '## OCI mine\n\n```\n'
                f"{out if rc == 0 else f'(oci-mine failed, exit {rc})\n{out}'}\n```\n\n"
                '## Next steps\n\n'
                '- Read the counts above, then open the interesting spots yourself.\n'
                '- File findings in `templates/re-report.md` with evidence tags.\n')
        with open(report, 'w') as f:
            f.write(text)
        print(f'quick-mine: oci-mine -> {report}')
        return 0
    if not os.path.isfile(args.target):
        p.error(f'not a file: {args.target}')
    target = os.path.abspath(args.target)
    ext = os.path.splitext(target)[1].lower()
    kind = sniff(target)
    base = os.path.splitext(os.path.basename(target))[0]
    stamp = datetime.datetime.now().strftime('%Y%m%d-%H%M')
    os.makedirs(args.out_dir, exist_ok=True)
    # Keep the extension in the report name: test.wasm and test.pck are
    # different files and must not overwrite each other's report.
    report = os.path.join(os.path.abspath(args.out_dir), f'{base}{ext}-{stamp}.md')

    sections = [f'# quick-mine — {os.path.basename(target)}', '',
                f'Detected: extension `{ext or "none"}`, magic `{kind}`, '
                f'size {os.path.getsize(target)} bytes.', '']
    ran = []

    # Static mine always runs.
    cmd = [sys.executable, os.path.join(HERE, 'static-mine.py'), target]
    if args.keywords:
        cmd += ['--keywords', args.keywords]
    rc, out = run(cmd)
    sections.append('## Static mine')
    sections.append('')
    sections.append('```')
    sections.append(out if rc == 0 else f'(static-mine failed, exit {rc})\n{out}')
    sections.append('```')
    sections.append('')
    ran.append('static-mine')

    if ext == '.apk':
        cmd = [sys.executable, os.path.join(HERE, 'verify-apk-integrity.py'), target]
        if args.expect_cert:
            cmd += ['--expect-cert', args.expect_cert]
        rc, out = run(cmd)
        sections.append('## APK integrity')
        sections.append('')
        sections.append('```')
        sections.append(out)
        sections.append('```')
        sections.append('')
        ran.append('verify-apk-integrity')
        if args.deep:
            rc, out = run([sys.executable, os.path.join(HERE, 'decompile.py'),
                           '--targets', target, '--out', 'decompiled'])
            sections.append('## Decompile (deep)')
            sections.append('')
            sections.append('```')
            sections.append(out if out else f'(exit {rc})')
            sections.append('```')
            sections.append('')
            ran.append('decompile.py (deep)')
    elif ext == '.ipa':
        cmd = [sys.executable, os.path.join(HERE, 'ipa-mine.py'), target]
        if args.keywords:
            cmd += ['--keywords', args.keywords]
        rc, out = run(cmd)
        sections.append('## IPA mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(ipa-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('ipa-mine')
    elif ext in ('.exe', '.dll', '.sys') or kind == 'pe':
        cmd = [sys.executable, os.path.join(HERE, 'pe-mine.py'), target]
        if args.keywords:
            cmd += ['--keywords', args.keywords]
        rc, out = run(cmd)
        sections.append('## PE mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(pe-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('pe-mine')
        # A .NET assembly is also a PE file: if it has a CLI header,
        # add the metadata inventory as a second section.
        rc2, out2 = run([sys.executable, os.path.join(HERE, 'dotnet-mine.py'), target])
        if rc2 == 0 and 'Metadata tables' in out2:
            sections.append('## .NET mine')
            sections.append('')
            sections.append('```')
            sections.append(out2)
            sections.append('```')
            sections.append('')
            ran.append('dotnet-mine')
            # And if it has methods, add the CIL opcode inventory too.
            rc3, out3 = run([sys.executable, os.path.join(HERE, 'cil-mine.py'), target])
            if rc3 == 0:
                sections.append('## CIL mine')
                sections.append('')
                sections.append('```')
                sections.append(out3)
                sections.append('```')
                sections.append('')
                ran.append('cil-mine')
            # --deep: real C# decompilation with ILSpy.
            if args.deep:
                rc4, out4 = run([sys.executable, os.path.join(HERE, 'csharp-mine.py'), target])
                if rc4 == 0:
                    sections.append('## C# decompile')
                    sections.append('')
                    sections.append('```')
                    sections.append(out4)
                    sections.append('```')
                    sections.append('')
                    ran.append('csharp-mine')
        # A PE overlay is the bytes after the last section.
        rc5, out5 = run([sys.executable, os.path.join(HERE, 'pe-overlay-mine.py'), target])
        if rc5 == 0:
            sections.append('## PE overlay mine')
            sections.append('')
            sections.append('```')
            sections.append(out5)
            sections.append('```')
            sections.append('')
            ran.append('pe-overlay-mine')
        # A LabVIEW-built PE carries its RSRC container inside
        # RT_RCDATA; include the inventory only when one is found.
        rc6, out6 = run([sys.executable, os.path.join(HERE, 'labview-mine.py'), target])
        if rc6 == 0:
            sections.append('## LabVIEW mine (RSRC embedded in this PE)')
            sections.append('')
            sections.append('```')
            sections.append(out6)
            sections.append('```')
            sections.append('')
            ran.append('labview-mine')
    elif ext in ('.js', '.mjs', '.cjs'):
        cmd = [sys.executable, os.path.join(HERE, 'js-mine.py'), target]
        if args.keywords:
            cmd += ['--keywords', args.keywords]
        rc, out = run(cmd)
        sections.append('## JS mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(js-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('js-mine')
    elif ext == '.pyc':
        rc, out = run([sys.executable, os.path.join(HERE, 'pyc-mine.py'), target])
        sections.append('## PYC mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(pyc-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('pyc-mine')
    elif ext == '.deb':
        rc, out = run([sys.executable, os.path.join(HERE, 'deb-mine.py'), target])
        sections.append('## Debian mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(deb-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('deb-mine')
    elif ext == '.vsix':
        rc, out = run([sys.executable, os.path.join(HERE, 'vsix-mine.py'), target])
        sections.append('## VSIX mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(vsix-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('vsix-mine')
    elif ext in ('.zip', '.tar', '.tgz', '.a') or target.endswith('.tar.gz'):
        rc, out = run([sys.executable, os.path.join(HERE, 'archive-mine.py'), target])
        sections.append('## Archive mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(archive-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('archive-mine')
        # A Playwright trace is also a ZIP: add its events + requests.
        rc2, out2 = run([sys.executable, os.path.join(HERE, 'playwright-mine.py'), target])
        if rc2 == 0:
            sections.append('## Playwright mine')
            sections.append('')
            sections.append('```')
            sections.append(out2)
            sections.append('```')
            sections.append('')
            ran.append('playwright-mine')
    elif kind == 'macho':
        cmd = [sys.executable, os.path.join(HERE, 'macho-mine.py'), target]
        if args.keywords:
            cmd += ['--keywords', args.keywords]
        rc, out = run(cmd)
        sections.append('## Mach-O mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(macho-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('macho-mine')
    elif ext == '.wasm' or kind == 'wasm':
        rc, out = run([sys.executable, os.path.join(HERE, 'wasm-mine.py'), target])
        sections.append('## WASM mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(wasm-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('wasm-mine')
        # Decompile too when wabt is available.
        rc2, out2 = run([sys.executable, os.path.join(HERE, 'wasm-decomp.py'), target])
        if rc2 == 0:
            sections.append('## WASM decompile')
            sections.append('')
            sections.append('```')
            sections.append(out2)
            sections.append('```')
            sections.append('')
            ran.append('wasm-decomp')
    elif ext == '.pck' or kind == 'godot':
        rc, out = run([sys.executable, os.path.join(HERE, 'godot-mine.py'), target])
        sections.append('## Godot mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(godot-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('godot-mine')
        # --deep: full project recovery with GDRE (temp dir, report only).
        if args.deep:
            rc2, out2 = run([sys.executable, os.path.join(HERE, 'godot-recover.py'), target])
            if rc2 == 0:
                sections.append('## Godot recover')
                sections.append('')
                sections.append('```')
                sections.append(out2)
                sections.append('```')
                sections.append('')
                ran.append('godot-recover')
    elif ext == '.aab':
        rc, out = run([sys.executable, os.path.join(HERE, 'aab-mine.py'), target])
        sections.append('## AAB mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(aab-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('aab-mine')
    elif ext == '.har':
        rc, out = run([sys.executable, os.path.join(HERE, 'har-mine.py'), target])
        sections.append('## HAR mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(har-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('har-mine')
    elif ext == '.pcap':
        rc, out = run([sys.executable, os.path.join(HERE, 'pcap-mine.py'), target])
        sections.append('## PCAP mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(pcap-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('pcap-mine')
    elif ext in ('.safetensors', '.gguf'):
        rc, out = run([sys.executable, os.path.join(HERE, 'model-mine.py'), target])
        sections.append('## Model mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(model-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('model-mine')
    elif ext in ('.unity3d', '.ab', '.bundle'):
        rc, out = run([sys.executable, os.path.join(HERE, 'unity-mine.py'), target])
        sections.append('## Unity mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(unity-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('unity-mine')
    elif ext in ('.gdc', '.gdsc'):
        rc, out = run([sys.executable, os.path.join(HERE, 'godot-decomp.py'), target])
        sections.append('## Godot decompile')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(godot-decomp failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('godot-decomp')
    elif kind == 'fw':
        cmd = [sys.executable, os.path.join(HERE, 'fw-mine.py'), target]
        if args.keywords:
            cmd += ['--keywords', args.keywords]
        rc, out = run(cmd)
        sections.append('## Firmware mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(fw-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('fw-mine')
        # Carve too when binwalk is available.
        rc2, out2 = run([sys.executable, os.path.join(HERE, 'fw-carve.py'), target])
        if rc2 == 0:
            sections.append('## Firmware carve')
            sections.append('')
            sections.append('```')
            sections.append(out2)
            sections.append('```')
            sections.append('')
            ran.append('fw-carve')
        # A uImage header is also firmware: add its header facts.
        rc3, out3 = run([sys.executable, os.path.join(HERE, 'uimage-mine.py'), target])
        if rc3 == 0:
            sections.append('## uImage mine')
            sections.append('')
            sections.append('```')
            sections.append(out3)
            sections.append('```')
            sections.append('')
            ran.append('uimage-mine')
    elif os.path.basename(target) == 'global-metadata.dat':
        rc, out = run([sys.executable, os.path.join(HERE, 'il2cpp-mine.py'), target])
        sections.append('## IL2CPP mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(il2cpp-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('il2cpp-mine')
    elif ext == '.asar':
        rc, out = run([sys.executable, os.path.join(HERE, 'electron-mine.py'), target])
        sections.append('## Electron mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(electron-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('electron-mine')
    elif os.path.basename(target).lower() in ('libapp.so', 'libflutter.so'):
        rc, out = run([sys.executable, os.path.join(HERE, 'dart-mine.py'), target])
        sections.append('## Dart mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(dart-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('dart-mine')
    elif ext == '.beam' or kind == 'beam':
        rc, out = run([sys.executable, os.path.join(HERE, 'beam-mine.py'), target])
        sections.append('## BEAM mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(beam-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('beam-mine')
    elif kind == 'elf':
        rc, out = run([sys.executable, os.path.join(HERE, 'native-mine.py'), target])
        sections.append('## Native mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(native-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('native-mine')
        # A Go binary is also an ELF file: if it has a buildinfo blob,
        # add the module inventory as a second section.
        rc2, out2 = run([sys.executable, os.path.join(HERE, 'go-mine.py'), target])
        if rc2 == 0:
            sections.append('## Go mine')
            sections.append('')
            sections.append('```')
            sections.append(out2)
            sections.append('```')
            sections.append('')
            ran.append('go-mine')
        # Same for Rust: a rustc version line in .comment.
        rc3, out3 = run([sys.executable, os.path.join(HERE, 'rust-mine.py'), target])
        if rc3 == 0:
            sections.append('## Rust mine')
            sections.append('')
            sections.append('```')
            sections.append(out3)
            sections.append('```')
            sections.append('')
            ran.append('rust-mine')
        # And the ELF notes: build ID, ABI tags, debug-link, unwind.
        rc4, out4 = run([sys.executable, os.path.join(HERE, 'elf-notes-mine.py'), target])
        if rc4 == 0:
            sections.append('## ELF notes mine')
            sections.append('')
            sections.append('```')
            sections.append(out4)
            sections.append('```')
            sections.append('')
            ran.append('elf-notes-mine')
        # Kernel modules are also ELF: .modinfo lives in ET_REL .ko files.
        # Only added when the miner actually found a .modinfo section.
        rc4b, out4b = run([sys.executable, os.path.join(HERE, 'modinfo-mine.py'), target])
        if rc4b == 0 and '## .modinfo' in out4b:
            sections.append('## Kernel module mine')
            sections.append('')
            sections.append('```')
            sections.append(out4b)
            sections.append('```')
            sections.append('')
            ran.append('modinfo-mine')
        # GPU objects live in ELF sections (.nv_fatbin): include only
        # when the miner actually found objects (it exits 0 on absence).
        rc5, out5 = run([sys.executable, os.path.join(HERE, 'gpu-mine.py'), target])
        if rc5 == 0 and '| GPU objects | 0 |' not in out5:
            sections.append('## GPU mine')
            sections.append('')
            sections.append('```')
            sections.append(out5)
            sections.append('```')
            sections.append('')
            ran.append('gpu-mine')
        # A cubin IS an ELF (EM_CUDA): SASS inventory + disassembly.
        # sass-mine exits non-zero when no CUBIN is found, so a plain
        # ELF costs one fast failed run and no section.
        rc5b, out5b = run([sys.executable, os.path.join(HERE, 'sass-mine.py'), target])
        if rc5b == 0:
            sections.append('## SASS mine')
            sections.append('')
            sections.append('```')
            sections.append(out5b)
            sections.append('```')
            sections.append('')
            ran.append('sass-mine')
        # Standalone runtimes embed their payload in ELF notes/sections:
        # Node SEA (.note.node.sea), Deno (.note.sui), Bun (.bun).
        # Each miner exits non-zero when its blob is absent, so a plain
        # ELF costs three fast failed runs and no section.
        for miner, title in (('sea-mine.py', 'SEA mine'),
                             ('deno-mine.py', 'Deno mine'),
                             ('bun-mine.py', 'Bun mine')):
            rcx, outx = run([sys.executable, os.path.join(HERE, miner), target])
            if rcx == 0:
                sections.append(f'## {title}')
                sections.append('')
                sections.append('```')
                sections.append(outx)
                sections.append('```')
                sections.append('')
                ran.append(miner[:-3])
        # --deep: Rizin function inventory (slow, ~12 s on /bin/ls).
        if args.deep:
            rcd, outd = run([sys.executable, os.path.join(HERE, 'rizin-mine.py'), target])
            if rcd == 0:
                sections.append('## Rizin mine')
                sections.append('')
                sections.append('```')
                sections.append(outd)
                sections.append('```')
                sections.append('')
                ran.append('rizin-mine')
    elif ext in ('.db', '.sqlite', '.sqlite3') or kind == 'sqlite':
        rc, out = run([sys.executable, os.path.join(HERE, 'sqlite-mine.py'), target])
        sections.append('## SQLite mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(sqlite-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('sqlite-mine')
    elif ext == '.json' and b'CycloneDX' in open(target, 'rb').read(4096):
        rc, out = run([sys.executable, os.path.join(HERE, 'sbom-mine.py'), target])
        sections.append('## SBOM mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(sbom-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('sbom-mine')
    elif ext in ('.xml', '.pom'):
        # Maven metadata.xml / pom.xml — include only when it parses.
        rc, out = run([sys.executable, os.path.join(HERE, 'maven-mine.py'), target])
        if rc == 0:
            sections.append('## Maven mine')
            sections.append('')
            sections.append('```')
            sections.append(out)
            sections.append('```')
            sections.append('')
            ran.append('maven-mine')
    elif ext == '.json' and b'slsa.dev/provenance' in open(target, 'rb').read(8192):
        rc, out = run([sys.executable, os.path.join(HERE, 'provenance-mine.py'), target])
        sections.append('## Provenance mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(provenance-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('provenance-mine')
    elif ext == '.json' and b'template_rules' in open(target, 'rb').read(8192):
        rc, out = run([sys.executable, os.path.join(HERE, 'rl-env-mine.py'), target])
        sections.append('## RL environment manifest')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(rl-env-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('rl-env-mine')
    elif ext == '.hap':
        rc, out = run([sys.executable, os.path.join(HERE, 'hap-mine.py'), target])
        sections.append('## HarmonyOS mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(hap-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('hap-mine')
    elif ext == '.ips':
        rc, out = run([sys.executable, os.path.join(HERE, 'ips-mine.py'), target])
        sections.append('## IPS mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(ips-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('ips-mine')
    elif ext in ('.wav', '.ogg', '.bk2', '.bik') or kind == 'media':
        rc, out = run([sys.executable, os.path.join(HERE, 'media-mine.py'), target])
        sections.append('## Media mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(media-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('media-mine')
    elif ext == '.nes' or kind == 'ines':
        rc, out = run([sys.executable, os.path.join(HERE, 'ines-mine.py'), target])
        sections.append('## iNES mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(ines-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('ines-mine')
    elif kind == 'bflt':
        rc, out = run([sys.executable, os.path.join(HERE, 'bflt-mine.py'), target])
        sections.append('## bFLT mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(bflt-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('bflt-mine')
    elif ext == '.uf2' or kind == 'uf2':
        rc, out = run([sys.executable, os.path.join(HERE, 'uf2-mine.py'), target])
        sections.append('## UF2 mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(uf2-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('uf2-mine')
    elif os.path.basename(target).startswith('config-') or os.path.basename(target) in ('.config', 'config'):
        rc, out = run([sys.executable, os.path.join(HERE, 'kernel-config-mine.py'), target])
        sections.append('## Kernel config mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(kernel-config-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('kernel-config-mine')
    elif ext in ('.vi', '.ctl', '.llb') or kind == 'labview':
        rc, out = run([sys.executable, os.path.join(HERE, 'labview-mine.py'), target])
        sections.append('## LabVIEW mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(labview-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('labview-mine')
    elif kind == 'nvs':
        rc, out = run([sys.executable, os.path.join(HERE, 'esp-nvs-mine.py'), target])
        sections.append('## ESP-NVS mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(esp-nvs-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('esp-nvs-mine')
    elif ext in ('.ptx', '.fatbin'):
        rc, out = run([sys.executable, os.path.join(HERE, 'gpu-mine.py'), target])
        sections.append('## GPU mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(gpu-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('gpu-mine')
        # A fatbin also carries SASS: inventory + disassembly.
        rc2, out2 = run([sys.executable, os.path.join(HERE, 'sass-mine.py'), target])
        if rc2 == 0:
            sections.append('## SASS mine')
            sections.append('')
            sections.append('```')
            sections.append(out2)
            sections.append('```')
            sections.append('')
            ran.append('sass-mine')
    elif ext == '.wxapkg':
        rc, out = run([sys.executable, os.path.join(HERE, 'wxapkg-mine.py'), target])
        sections.append('## wxapkg mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(wxapkg-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('wxapkg-mine')
    elif ext == '.vcd':
        rc, out = run([sys.executable, os.path.join(HERE, 'signal-mine.py'), target])
        sections.append('## Signal mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(signal-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('signal-mine')
    elif kind == 'ntfs':
        rc, out = run([sys.executable, os.path.join(HERE, 'ntfs-mine.py'), target])
        sections.append('## NTFS mine')
        sections.append('')
        sections.append('```')
        sections.append(out if rc == 0 else f'(ntfs-mine failed, exit {rc})\n{out}')
        sections.append('```')
        sections.append('')
        ran.append('ntfs-mine')

    sections.append('## Next steps')
    sections.append('')
    sections.append('- Read the counts above, then open the interesting spots yourself.')
    sections.append('- File findings in `templates/re-report.md` with evidence tags.')
    if ext == '.apk' and not args.deep:
        sections.append('- Re-run with `--deep` for a full JADX decompile.')
    sections.append('- Anything gated behind a licence/DRM check: reimplement, do not bypass')
    sections.append('  (see `docs/safe-edge.md`).')
    text = '\n'.join(sections) + '\n'
    with open(report, 'w') as f:
        f.write(text)
    print(f'quick-mine: {", ".join(ran)} -> {report}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
