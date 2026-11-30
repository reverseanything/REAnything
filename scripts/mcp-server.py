#!/usr/bin/env python3
"""mcp-server — this repo's miners as an MCP server (stdio JSON-RPC).

REA's pitch is "one MCP for reverse engineering". This is the matching
piece on our side: any MCP client (Claude Desktop, Cursor, Codex, and
others) can call our miners as tools — quick-mine triage, static-mine,
IPA/PE/Mach-O/JS/PYC/WASM/archive miners, diffs, APK integrity, and the
parity self-check — without leaving the agent.

Local-only, like REA: it runs the sibling scripts on paths the client
supplies. Same trust model as any local MCP server — do not point it at
an untrusted client, and never hand it a path you would not mine
yourself.

Usage:
    python3 scripts/mcp-server.py
    # register in your MCP client config (stdio):
    #   command: python3
    #   args: ["scripts/mcp-server.py"]   (absolute path)

Protocol: JSON-RPC 2.0 over stdio, one message per line. Implements
initialize, ping, tools/list, tools/call. No external dependencies.

Exit 0 on clean EOF.
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

TOOLS = [
    ('quick_mine', 'Triage any file: detect, mine, write a dated report.',
     {'target': 'file to mine', 'keywords': 'comma-separated keywords (optional)',
      'expect_cert': 'expected APK signer cert SHA-256 (optional)',
      'deep': 'run full JADX decompile for APKs: true/false (optional)'}),
    ('static_mine', 'Generic static miner for any binary: counts only.',
     {'target': 'file to mine', 'keywords': 'comma-separated keywords (optional)'}),
    ('decompile', 'Batch JADX decompiler for Android APKs/bundles.',
     {'target': 'APK/bundle file', 'out': 'output directory (optional)'}),
    ('ipa_mine', 'iOS IPA miner: plist, bundle inventory, Mach-O check.',
     {'target': '.ipa file', 'keywords': 'comma-separated keywords (optional)'}),
    ('pe_mine', 'Windows PE miner: machine, sections, import DLLs.',
     {'target': '.exe/.dll file', 'keywords': 'comma-separated keywords (optional)'}),
    ('macho_mine', 'macOS Mach-O miner: CPU, load commands, dylibs.',
     {'target': 'Mach-O binary', 'keywords': 'comma-separated keywords (optional)'}),
    ('js_mine', 'JavaScript bundle miner: lines, minification, import/export counts.',
     {'target': '.js/.mjs file', 'keywords': 'comma-separated keywords (optional)'}),
    ('pyc_mine', 'Python bytecode miner: code-object tree, definitions.',
     {'target': '.pyc file'}),
    ('wasm_mine', 'WebAssembly miner: sections, imports, exports, functions.',
     {'target': '.wasm file'}),
    ('archive_mine', 'Container inventory: zip, tar, deb, ar.',
     {'target': 'container file'}),
    ('godot_mine', 'Godot PCK miner: version, resource inventory by extension.',
     {'target': '.pck file'}),
    ('fw_mine', 'Firmware image triage: magic detection, entropy, strings.',
     {'target': 'firmware image', 'keywords': 'comma-separated keywords (optional)'}),
    ('dotnet_mine', '.NET assembly miner: metadata streams and table row counts.',
     {'target': '.dll/.exe assembly'}),
    ('native_mine', 'Deep ELF inventory: header, sections, symbols, libraries, hardening flags.',
     {'target': 'ELF binary'}),
    ('disasm_mine', 'Instruction analysis with Capstone: histogram, calls, branches, syscalls.',
     {'target': 'ELF binary'}),
    ('ghidra_mine', 'Deep native analysis with Ghidra headless: functions + decompile.',
     {'target': 'binary file'}),
    ('frida_mine', 'Runtime inventory with Frida 17: loaded modules, exports (enumerate only).',
     {'command': 'command to spawn and attach to, e.g. /bin/sleep 30'}),
    ('il2cpp_mine', 'IL2CPP metadata inventory: version, methods, types, assemblies.',
     {'target': 'global-metadata.dat'}),
    ('electron_mine', 'Electron asar inventory: files, sizes, extension counts.',
     {'target': '.asar file'}),
    ('dart_mine', 'Flutter/Dart triage: markers, Dart VM version.',
     {'target': 'libapp.so / libflutter.so'}),
    ('cil_mine', '.NET CIL opcode inventory: method bodies decoded, histogram.',
     {'target': '.dll/.exe assembly'}),
    ('wasm_decomp', 'WebAssembly decompilation with wabt: functions, lines.',
     {'target': '.wasm file'}),
    ('fw_carve', 'Firmware carving with binwalk: signatures, carved files.',
     {'target': 'firmware image'}),
    ('evm_mine', 'EVM bytecode decompilation with Heimdall: functions, lines.',
     {'target': 'file holding hex EVM bytecode'}),
    ('csharp_mine', 'Real C# decompilation with ILSpy: types, methods, lines.',
     {'target': '.dll/.exe assembly'}),
    ('godot_decomp', 'GDScript decompilation with GDRE Tools: functions, lines.',
     {'target': '.gdc/.gdsc file'}),
    ('godot_recover', 'Full Godot project recovery with GDRE Tools: files, scripts.',
     {'target': '.pck file'}),
    ('ida_mine', 'Function inventory from an IDA Pro .asm export (bring-your-own IDA).',
     {'target': 'IDA .asm export'}),
    ('aab_mine', 'Android App Bundle inventory: package, version, modules, dex, ABIs.',
     {'target': '.aab file'}),
    ('har_mine', 'HTTP Archive inventory: hosts, methods, statuses, slowest request.',
     {'target': '.har file'}),
    ('pcap_mine', 'Packet capture inventory: protocols, endpoints (no tshark needed).',
     {'target': '.pcap file'}),
    ('model_mine', 'AI model artifact inventory: tensors, dtypes, parameters.',
     {'target': '.safetensors/.gguf file'}),
    ('unity_mine', 'Unity AssetBundle inventory with UnityPy: objects by type.',
     {'target': '.unity3d/.ab file'}),
    ('go_mine', 'Go binary buildinfo: Go version, main module, dependencies, build settings.',
     {'target': 'Go binary'}),
    ('rust_mine', 'Rust binary inventory: rustc version from .comment, .rustc crate hash.',
     {'target': 'Rust binary (ELF)'}),
    ('beam_mine', 'Erlang BEAM inventory: chunks, atoms, exports, imports.',
     {'target': '.beam file'}),
    ('sqlite_mine', 'SQLite database inventory: tables, columns, row counts (never contents).',
     {'target': '.db/.sqlite file'}),
    ('sbom_mine', 'CycloneDX SBOM inventory: components by type and ecosystem, licenses.',
     {'target': '.json SBOM file'}),
    ('maven_mine', 'Maven metadata/POM inventory: coordinates, versions, dependencies.',
     {'target': 'maven-metadata.xml / pom.xml'}),
    ('uimage_mine', 'uImage (U-Boot) header facts: OS, arch, type, compression, addresses.',
     {'target': 'firmware image'}),
    ('elf_notes_mine', 'ELF notes, debug-link, unwind: build ID, ABI tags, .eh_frame.',
     {'target': 'ELF binary'}),
    ('pe_overlay_mine', 'PE overlay: bytes after the last section, size + fingerprint.',
     {'target': '.exe/.dll file'}),
    ('yara_mine', 'YARA rule matches: rule names, tags, offsets (rules are caller-supplied).',
     {'target': 'file to scan', 'rules': 'comma-separated YARA rule files'}),
    ('bflt_mine', 'bFLT executable header: revision, entry, segments, relocations.',
     {'target': 'bFLT file'}),
    ('ines_mine', 'iNES / NES 2.0 ROM header: mapper, PRG/CHR sizes, regions.',
     {'target': '.nes file'}),
    ('uf2_mine', 'UF2 container inventory: blocks, families, regions, numbering.',
     {'target': '.uf2 file'}),
    ('playwright_mine', 'Playwright trace inventory: events, actions, network requests.',
     {'target': 'trace .zip file'}),
    ('provenance_mine', 'SLSA build provenance: builder, materials, subjects, level.',
     {'target': 'provenance .json file'}),
    ('ips_mine', 'Apple IPS crash log: crash class, threads, images, registers.',
     {'target': '.ips file'}),
    ('media_mine', 'Media asset headers: RIFF/WAV chunks, Ogg pages, Bink 2 video, Vulkan pipeline cache.',
     {'target': '.wav/.ogg/.bk2 file'}),
    ('hap_mine', 'HarmonyOS .hap bundle inventory: package, version, abilities.',
     {'target': '.hap file'}),
    ('kernel_config_mine', 'Kernel build config: CONFIG_ counts by value and prefix.',
     {'target': 'config file'}),
    ('modinfo_mine', 'Kernel module inventory: .modinfo key/values, __versions, signature trailer.',
     {'target': '.ko file'}),
    ('labview_mine', 'LabVIEW RSRC container: header, version, BDH/FPH heaps, sections.',
     {'target': '.vi/.ctl/.llb file, or a host file embedding an RSRC container (e.g. a LabVIEW-built PE)'}),
    ('deb_mine', 'Debian .deb package inventory: ar members, control fields, relationships, md5sums cross-check, data entries (never installs, never runs scripts).',
     {'target': '.deb file'}),
    ('esp_nvs_mine', 'ESP-IDF NVS partition decoder: pages, namespaces, live entries (read-only).',
     {'target': 'NVS partition .bin file'}),
    ('oci_mine', 'OCI image-layout directory reader: indexes, images, configs, layers with digest checks (no decompression, no registry).',
     {'target': 'OCI image-layout directory'}),
    ('vsix_mine', 'VS Code .vsix package reader: identity from both manifests, activation events, contributes, contents (never installs, never runs code).',
     {'target': '.vsix file'}),
    ('gpu_mine', 'GPU code objects: PTX kernels, CUDA fatbin entries, ELF .nv_fatbin sections.',
     {'target': '.ptx/.fatbin/ELF file'}),
    ('sass_mine', 'SASS disassembly for CUDA cubins/fatbins: section inventory, kernels, per-function instruction counts + mnemonic histogram (nvdisasm/cuobjdump BYO decode; REA has no SASS).',
     {'target': '.cubin/.fatbin/ELF file'}),
    ('wxapkg_mine', 'WeChat mini-program package inventory: members, offsets, sizes, encryption.',
     {'target': '.wxapkg file'}),
    ('signal_mine', 'Signal recording decode: sigrok UART decode of a VCD file (synthesizes one if omitted).',
     {'target': 'VCD file to decode (optional — omit to synthesize a UART test recording)'}),
    ('rizin_mine', 'Rizin function inventory: functions, sizes, cross-check vs Ghidra count.',
     {'target': 'binary file'}),
    ('jeb_mine', 'JEB client probe: drives a caller-started JEB MCP server (BYO licence), lists advertised tools.',
     {}),
    ('hopper_mine', 'Hopper export inventory: procedures, instructions, symbols (BYO Hopper).',
     {'target': 'Hopper disassembly text export (optional — omit for the BYO availability check)'}),
    ('ntfs_mine', 'NTFS volume inventory: $MFT records, filenames, sizes (never contents).',
     {'target': 'NTFS volume image'}),
    ('sea_mine', 'Node SEA standalone inventory: embedded blob, assets, fuse flags.',
     {'target': 'Node SEA executable or sea-prep.blob'}),
    ('deno_mine', 'Deno compile standalone inventory: SUI note, entrypoint, VFS files.',
     {'target': 'deno compile output binary'}),
    ('bun_mine', 'Bun --compile standalone inventory: .bun section, module table, entry.',
     {'target': 'bun --compile output binary'}),
    ('rl_env_mine', 'RL environment manifest validator: tools, records, template rules.',
     {'target': 'environment manifest .json file'}),
    ('diff_bin', 'Diff two versions of any binary: size, entropy, string-pool delta.',
     {'old': 'older file', 'new': 'newer file'}),
    ('diff_apk', 'Diff two APK versions: files, sizes, signer.',
     {'old': 'older .apk', 'new': 'newer .apk'}),
    ('verify_apk_integrity', 'APK tamper detection: signature, signer cert.',
     {'target': '.apk file', 'expect_cert': 'expected cert SHA-256 (optional)'}),
    ('check_parity', 'Self-audit: does the coverage map mention every REA command?',
     {}),
]

SCRIPT = {
    'quick_mine': 'quick-mine.py', 'static_mine': 'static-mine.py',
    'decompile': 'decompile.py', 'ipa_mine': 'ipa-mine.py',
    'pe_mine': 'pe-mine.py', 'macho_mine': 'macho-mine.py',
    'js_mine': 'js-mine.py', 'pyc_mine': 'pyc-mine.py',
    'wasm_mine': 'wasm-mine.py', 'archive_mine': 'archive-mine.py',
    'godot_mine': 'godot-mine.py', 'fw_mine': 'fw-mine.py',
    'dotnet_mine': 'dotnet-mine.py', 'diff_bin': 'diff-bin.py',
    'native_mine': 'native-mine.py', 'disasm_mine': 'disasm-mine.py',
    'ghidra_mine': 'ghidra-mine.py', 'frida_mine': 'frida-mine.py',
    'il2cpp_mine': 'il2cpp-mine.py', 'electron_mine': 'electron-mine.py',
    'dart_mine': 'dart-mine.py', 'cil_mine': 'cil-mine.py',
    'wasm_decomp': 'wasm-decomp.py', 'fw_carve': 'fw-carve.py',
    'evm_mine': 'evm-mine.py', 'csharp_mine': 'csharp-mine.py',
    'godot_decomp': 'godot-decomp.py', 'godot_recover': 'godot-recover.py',
    'ida_mine': 'ida-mine.py', 'aab_mine': 'aab-mine.py',
    'har_mine': 'har-mine.py', 'pcap_mine': 'pcap-mine.py',
    'model_mine': 'model-mine.py', 'unity_mine': 'unity-mine.py',
    'go_mine': 'go-mine.py', 'rust_mine': 'rust-mine.py',
    'beam_mine': 'beam-mine.py', 'sqlite_mine': 'sqlite-mine.py',
    'sbom_mine': 'sbom-mine.py', 'maven_mine': 'maven-mine.py',
    'uimage_mine': 'uimage-mine.py', 'elf_notes_mine': 'elf-notes-mine.py',
    'pe_overlay_mine': 'pe-overlay-mine.py',
    'yara_mine': 'yara-mine.py', 'bflt_mine': 'bflt-mine.py',
    'ines_mine': 'ines-mine.py', 'uf2_mine': 'uf2-mine.py',
    'playwright_mine': 'playwright-mine.py', 'provenance_mine': 'provenance-mine.py',
    'ips_mine': 'ips-mine.py', 'media_mine': 'media-mine.py',
    'hap_mine': 'hap-mine.py', 'kernel_config_mine': 'kernel-config-mine.py',
    'modinfo_mine': 'modinfo-mine.py',
    'labview_mine': 'labview-mine.py', 'gpu_mine': 'gpu-mine.py',
    'deb_mine': 'deb-mine.py', 'esp_nvs_mine': 'esp-nvs-mine.py',
    'oci_mine': 'oci-mine.py', 'vsix_mine': 'vsix-mine.py',
    'sass_mine': 'sass-mine.py',
    'wxapkg_mine': 'wxapkg-mine.py', 'signal_mine': 'signal-mine.py',
    'rizin_mine': 'rizin-mine.py', 'jeb_mine': 'jeb-mine.py',
    'hopper_mine': 'hopper-mine.py', 'ntfs_mine': 'ntfs-mine.py',
    'sea_mine': 'sea-mine.py', 'deno_mine': 'deno-mine.py',
    'bun_mine': 'bun-mine.py', 'rl_env_mine': 'rl-env-mine.py',
    'diff_apk': 'diff-apk.py', 'verify_apk_integrity': 'verify-apk-integrity.py',
    'check_parity': 'check-parity.py',
}


def tool_def(name, desc, props):
    return {
        'name': name,
        'description': desc,
        'inputSchema': {
            'type': 'object',
            'properties': {k: {'type': 'string', 'description': v}
                           for k, v in props.items()},
            'required': [k for k in props if 'optional' not in props[k]],
        },
    }


def run_tool(name, args):
    script = os.path.join(HERE, SCRIPT[name])
    cmd = [sys.executable, script]
    if name == 'check_parity':
        pass
    elif name in ('diff_bin', 'diff_apk'):
        cmd += [args['old'], args['new']]
    elif name == 'frida_mine':
        cmd += ['--spawn'] + args['command'].split()
    elif name == 'decompile':
        cmd += [args['target']]
        if args.get('out'):
            cmd += ['--out', args['out']]
    elif name == 'quick_mine':
        cmd += [args['target']]
        if args.get('keywords'):
            cmd += ['--keywords', args['keywords']]
        if args.get('expect_cert'):
            cmd += ['--expect-cert', args['expect_cert']]
        if str(args.get('deep', '')).lower() == 'true':
            cmd += ['--deep']
    elif name == 'verify_apk_integrity':
        cmd += [args['target']]
        if args.get('expect_cert'):
            cmd += ['--expect-cert', args['expect_cert']]
    elif name == 'yara_mine':
        cmd += [args['target'], '--rules']
        cmd += [r.strip() for r in args['rules'].split(',') if r.strip()]
    elif name == 'jeb_mine':
        pass  # probes the caller-started JEB MCP server; no file argument
    elif name in ('signal_mine', 'hopper_mine'):
        if args.get('target'):
            cmd += [args['target']]
    else:
        cmd += [args['target']]
        if args.get('keywords'):
            cmd += ['--keywords', args['keywords']]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    return (r.stdout + r.stderr).strip() or f'(no output, exit {r.returncode})'


def handle(msg):
    method = msg.get('method', '')
    mid = msg.get('id')
    if method == 'initialize':
        return {'jsonrpc': '2.0', 'id': mid, 'result': {
            'protocolVersion': '2024-11-05',
            'capabilities': {'tools': {}},
            'serverInfo': {'name': 'REAnything', 'version': '0.16.0'}}}
    if method == 'ping':
        return {'jsonrpc': '2.0', 'id': mid, 'result': {}}
    if method == 'tools/list':
        return {'jsonrpc': '2.0', 'id': mid, 'result': {
            'tools': [tool_def(n, d, p) for n, d, p in TOOLS]}}
    if method == 'tools/call':
        params = msg.get('params', {})
        name = params.get('name')
        args = params.get('arguments', {})
        if name not in SCRIPT:
            return {'jsonrpc': '2.0', 'id': mid, 'error': {
                'code': -32602, 'message': f'unknown tool: {name}'}}
        try:
            text = run_tool(name, args)
            return {'jsonrpc': '2.0', 'id': mid, 'result': {
                'content': [{'type': 'text', 'text': text}]}}
        except Exception as e:
            return {'jsonrpc': '2.0', 'id': mid, 'error': {
                'code': -32603, 'message': str(e)}}
    if method.startswith('notifications/'):
        return None
    return {'jsonrpc': '2.0', 'id': mid, 'error': {
        'code': -32601, 'message': f'method not found: {method}'}}


def main():
    if '--help' in sys.argv or '-h' in sys.argv:
        print(__doc__.strip())
        return 0
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        reply = handle(msg)
        if reply is not None:
            print(json.dumps(reply), flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
