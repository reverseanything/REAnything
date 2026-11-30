# REA coverage map (parity)

**Purpose:** prove this repo covers *everything* REA does — so nobody needs
to ask "why use this instead of REA?" The answer: you use both. REA is the
engine for the areas it covers; this method is the workflow, the evidence
discipline, and the fill for REA's gaps. Every REA capability below has a
row here: what it does, which REA command(s) run it, and where this repo
covers it.

Stamped **REA 6.10.1, checked 2026-11-29** from `rea --help` (220 entries),
`rea capabilities`, `docs/reference/supported-targets.md`, and the REA
`docs/` tree (189 files). Command counts exclude global flags.

## How to read a row

- **REA area** — the capability, grouped by what it analyses.
- **REA commands** — the commands that do it (use `rea <cmd> --help`).
- **Our cover** — where this repo documents the workflow: `method.md`
  section, `platforms.md` row, template, script, or `rea-gaps.md` fill.
- **Status** — `via REA` (REA does it, we document how to file it),
  `via script` (our own tool does it), `gap filled` (REA can't, we can).

## Map

| REA area | REA commands | Our cover | Status |
|---|---|---|---|
| Android static | `inspect-android-class/method/package`, `inspect-android-jni-bindings`, `search-android-classes`, `trace-android-references`, `decode-android-resources`, `inspect-apk-signature`, `inspect-apktool-client`, `project-android-application-graph`, `identify-flutter-build`, `inspect-dart-aot` | `method.md` §3 steps 1–6, `platforms.md` Android row, `scripts/decompile.py` | via REA + script |
| Android devices | `inspect-adb-*`, `list-adb-*`, `install-adb-package`, `uninstall-adb-package`, `start-adb-app`, `stop-adb-app`, `start-adb-activity`, `read-adb-logcat`, `read-adb-setting`, `resolve-adb-packages`, `collect-adb-bugreport`, `capture-adb-screen`, `pull-adb-file`, `push-adb-file`, `pull-adb-package` | `method.md` §3 step 7 (runtime tier) | via REA |
| Native binaries | `decompile`, `decompile-all`, `inspect-native-*`, `xrefs`, `function`, `procedure-references`, `address-to-file-offset`, `match-native-functions`, `annotate-native-function`, `inspect-binary-layout/hardening`, `inspect-byte-entropy`, `inspect-recorded-crash`, `inspect-windows-shortcut`, `inspect-with-objdump`, `list-objdump-architectures`, `inspect-elf-*`, `inspect-dwarf-units`, `inspect-pe-*`, `inspect-macho`, `demangle-swift`, `list-architectures`, `search-bytes`, `read-bytes`, `trace-native-values`, `trace-native-ui-action`, `resolve-native-call-targets` | `method.md` §3, `platforms.md` Windows/Linux/macOS rows | via REA |
| Debuggers | `debug-with-gdb`, `debug-with-rizin`, `cutter-command`, `execute-rizin-command`, `list-cutter-sessions`, `decompile-jeb-item`, `open-jeb-project`, `inspect-jeb-client`, `list-jeb-units` | `method.md` §3 step 7 | via REA |
| Frida instrumentation | `instrument-with-frida`, `list-frida-devices/processes` | `method.md` §3 step 7; lawful targets only | via REA |
| JS / Electron | `analyze-javascript-application`, `inspect-electron-*`, `list-electron-targets`, `list-javascript-runtime-targets`, `observe-javascript-runtime`, `reconcile-javascript-runtime`, `recover-javascript-sources`, `trace-javascript-semantics`, `compare-javascript-export-shapes`, `inspect-v8-code-cache` | `platforms.md` Electron/JS row | via REA |
| Web | `analyze-web-bundle`, `capture-browser-scenario`, `capture-web-screenshot`, `inspect-web-page/network-capture/event-listeners`, `inspect-playwright-trace`, `list-browser-targets`, `observe-web-*`, `trace-web-*`, `validate-browser-scenario`, `discover-webmcp-tools`, `export-web-scripts` | `platforms.md` Web row | via REA |
| .NET | `inspect-managed-artifact/members/native-boundaries`, `compare-managed-members`, `verify-managed-native-boundaries`, `import-managed-reconstruction`, `project-managed-application-graph` | `platforms.md` .NET row; C# via ILSpy/dnSpy | via REA + gap filled |
| Apple | `project-apple-application-graph`, `inspect-macho/plist/signature/asset-catalog/keyed-archive`, `decode-interface-builder`, `inspect-apple-ips`, `trace-dylib-resolution` | `platforms.md` iOS/macOS rows; IPA gap in `rea-gaps.md` §1 | via REA + gap filled |
| HarmonyOS | `project-harmony-application-graph`, `inspect-artifact` (.hap/.hsp/.app) | `platforms.md` specialist table | via REA |
| Firmware / embedded | `extract-firmware`, `extract-uefi-firmware`, `inspect-firmware-regions`, `inspect-uefi-firmware/nvram`, `inspect-devicetree`, `inspect-kernel-module/build-config` | `platforms.md` firmware rows | via REA |
| Games / ROMs | `inspect-il2cpp-metadata`, `inspect-artifact` (Godot PCK, Switch/NDS/N64/MD) | `platforms.md` Unity/Godot/ROMs rows; IL2CPP bodies gap in `rea-gaps.md` §4 | via REA + gap filled |
| Data: packets / DB / signals | `inspect-packet-capture/fields`, `inspect-pcap-capture/client`, `inspect-sqlite-database`, `decode-signal-recording`, `inspect-signal-decoders` | `platforms.md` network + data rows | via REA |
| Packages & artifacts | `inspect-artifact`, `extract-artifact`, `inspect-nuget-nupkg`, `inspect-maven-gradle-metadata`, `inspect-python-pyc`, `inspect-wasm-artifact`, `inspect-model-artifact`, `inspect-go-binary`, `inspect-rust-binary`, `inspect-erlang-beam`, `inspect-evm-interface`, `inspect-gpu-code-objects`, `inspect-ntfs-journal` | `platforms.md` specialist table | via REA |
| Compare | `compare`, `compare-artifacts`, `compare-application-versions`, `compare-managed-members`, `compare-process-captures`, `compare-source-to-bundle`, `compare-static-and-observed-endpoints`, `compare-wasm-interfaces`, `compare-web-captures`, `compare-web-screenshots`, `compare-javascript-export-shapes` | `method.md` §4 (gap list) + `templates/gap-map.md` | via REA |
| Evidence & reconstruction | `evidence-export/import`, `inspect-evidence-bundle`, `build-reconstruction-obligation-ledger`, `evaluate-reconstruction-coverage`, `inspect-analysis-view`, `audit-release-exposure`, `import-reference-source`, `inspect-api-contract` | `method.md` §2 (tags) + §5 (reports) + templates | via REA |
| Safe edge (near DRM / mods / backends) | `inspect-apk-signature`, `inspect-binary-hardening` | `docs/safe-edge.md`, `scripts/verify-apk-integrity.py` (tamper detection, expected-cert comparison) | via REA + script |
| Universal miners | `inspect-pe-*`, `inspect-macho`, `analyze-javascript-application`, `inspect-python-pyc`, `inspect-artifact`, `compare-artifacts` | `scripts/pe-mine.py`, `scripts/macho-mine.py`, `scripts/js-mine.py`, `scripts/pyc-mine.py`, `scripts/archive-mine.py`, `scripts/diff-bin.py`; `scripts/quick-mine.py` routes every type | via REA + scripts |
| Deep native analysis | `inspect-binary-*`, `disassemble-*`, `decompile-*`, `inspect-elf-*` | `scripts/native-mine.py`, `scripts/disasm-mine.py`, `scripts/ghidra-mine.py`; `docs/deep-analysis.md` | via REA (Ghidra) + scripts |
| Runtime (Frida) | `instrument-with-frida`, `list-frida-devices`, `list-frida-processes` | `scripts/frida-mine.py` (Frida 17, enumerate only) | via REA + script |
| IL2CPP | `inspect-il2cpp-*` | `scripts/il2cpp-mine.py` + native analysis of libil2cpp.so | via REA + scripts |
| Electron | `analyze-javascript-application`, `inspect-artifact` | `scripts/electron-mine.py`, `scripts/js-mine.py` | via REA + scripts |
| Dart / Flutter | `inspect-dart-aot` | `scripts/dart-mine.py` | via REA + script |
| .NET CIL | `inspect-dotnet-*` | `scripts/dotnet-mine.py`, `scripts/cil-mine.py` | via REA + scripts |
| .NET decompile | — (REA stops at CIL) | `scripts/csharp-mine.py` (ilspycmd, real C#) | **ahead of REA** |
| EVM | `inspect-evm-*` (selectors only) | `scripts/evm-mine.py` (Heimdall, full Solidity) | **ahead of REA** |
| WASM decompile | `inspect-wasm-*` (structure only) | `scripts/wasm-decomp.py` (wabt) | **ahead of REA** |
| Firmware carving | `inspect-firmware-*` (structure only) | `scripts/fw-carve.py` (binwalk) | **ahead of REA** |
| Godot scripts | `inspect-godot-*` (PCK only) | `scripts/godot-decomp.py` (GDRE, real recovery) | **ahead of REA** |
| Godot projects | `inspect-godot-*` (PCK only) | `scripts/godot-recover.py` (GDRE, full recovery) | **ahead of REA** |
| Unity assets | `inspect-unity-*` (inventory) | `scripts/unity-mine.py` (UnityPy, objects by type; native UnityFS read: LZMA/LZ4/LZ4HC decode + member reads, identical hash across 7 variants) | **ahead of REA** |
| AAB bundles | APK tools only | `scripts/aab-mine.py` (protobuf manifest reader) | **ahead of REA** |
| Network evidence | `inspect-packet-*` (recorded only) | `scripts/har-mine.py` + `scripts/pcap-mine.py` (pure Python) | **ahead of REA** |
| QUIC / HTTP/3 | `inspect-packet-*` (protocol-stack counting only; HTTP/3 URI semantics unexamined) | `scripts/pcap-mine.py` (QUIC long-header inventory: Initial/Handshake, DCIDs — verified on a scapy pcap; HTTP/3 URIs unexamined by both, they live in the encrypted payload) | covered (QUIC headers ahead; HTTP/3 URIs neither) |
| AI model artifacts | `inspect-model-*` (inventory) | `scripts/model-mine.py` (safetensors + GGUF) | **ahead of REA** |
| Go binaries | `inspect-go-binary` (modules, versions) | `scripts/go-mine.py` (buildinfo, pure Python, no Go needed) | covered |
| Rust binaries | `inspect-rust-binary` (crates, versions) | `scripts/rust-mine.py` (.comment rustc version, readelf) | covered |
| Erlang BEAM | `inspect-erlang-beam` (atoms, exports, imports) | `scripts/beam-mine.py` (chunk parser, pure Python) | covered |
| SQLite databases | `inspect-sqlite-database` (tables, columns, rows) | `scripts/sqlite-mine.py` (stdlib only, never contents) | covered |
| SBOM (CycloneDX) | native guide `cyclonedx-view` | `scripts/sbom-mine.py` (components, licenses, edges) | covered |
| Maven / Gradle metadata | `inspect-maven-gradle-metadata` | `scripts/maven-mine.py` (metadata.xml + pom.xml) | covered |
| uImage / firmware headers | `inspect-firmware-*` (structure) | `scripts/uimage-mine.py` (64-byte header) | covered |
| ELF notes / unwind | `inspect-elf-unwind-ranges/debug-link/notes` | `scripts/elf-notes-mine.py` (build ID, .eh_frame) | covered |
| PE overlay | native guide `pe-overlay` | `scripts/pe-overlay-mine.py` (size + fingerprint) | covered |
| YARA matches | `inspect-yara-matches` (caller-supplied rules) | `scripts/yara-mine.py` (yara 4.5.0, rules caller-supplied) | covered |
| bFLT / iNES / UF2 | REA format docs (bflt, ines, uf2) | `scripts/bflt-mine.py` + `scripts/ines-mine.py` + `scripts/uf2-mine.py` | covered |
| Playwright traces | REA playwright-traces doc | `scripts/playwright-mine.py` (events, actions, network) | covered |
| Build provenance (SLSA) | REA desktop-build docs | `scripts/provenance-mine.py` (builder, materials, subjects) | covered |
| Apple IPS crashes | `inspect-apple-ips` | `scripts/ips-mine.py` (crash class, threads, images) | covered |
| Media asset headers | REA media-asset-headers doc | `scripts/media-mine.py` (RIFF/WAV + Ogg + Bink 2 + Vulkan pipeline cache, verified on hand-built fixtures) | covered |
| HarmonyOS .hap | `project-harmony-application-graph`, `inspect-artifact` | `scripts/hap-mine.py` (package, version, abilities) | covered |
| Kernel build config | `inspect-kernel-build-config/module` | `scripts/kernel-config-mine.py` (CONFIG_ counts) | covered |
| Kernel module .modinfo | `inspect-kernel-build-config/module` | `scripts/modinfo-mine.py` (145 entries on real e1000e.ko, cross-checked vs system modinfo) | covered |
| LabVIEW RSRC | REA labview-analysis guide (no LabVIEW needed) | `scripts/labview-mine.py` (RSRC header, vers 21.0, BDH/FPH heaps) | covered |
| GPU code objects | `inspect-gpu-code-objects` (no CUDA tools) | `scripts/gpu-mine.py` (PTX + fatbin + ELF sections) | covered |
| SASS disassembly | `inspect-gpu-code-objects` — explicitly outside coverage ("SASS disassembly... remain outside coverage", gpu-code-objects.md:7; confirmed in `rea capabilities` + REA source) | neither has it — no command, no workflow, no code path in REA 6.10.1 produces SASS; our `gpu-mine.py` already covers what REA covers (CUBIN/PTX inventory) | **neither** |
| Mach-O function starts | `inspect-macho-function-starts` (ULEB128 starts + data-in-code) | `scripts/macho-mine.py` (starts + entries + owner mapping, verified on a hand-built ARM64 fixture; paging/coverage counters not implemented) | covered |
| WeChat mini-program | REA wxapkg doc (container reader) | `scripts/wxapkg-mine.py` (V1 header, both index conventions, encrypted detection) | covered |
| NTFS volumes | `inspect-ntfs-journal`, REA ntfs-metadata guide | `scripts/ntfs-mine.py` (real mkntfs image: 67 records, 3 files exact) | covered |
| Node SEA / Deno / Bun | REA docs (node-sea, bun-standalone, deno-standalone) | `scripts/sea-mine.py` + `scripts/deno-mine.py` + `scripts/bun-mine.py` (real built standalones) | covered |
| Signal recordings | `decode-signal-recording` (caller-supplied sigrok-cli) | `scripts/signal-mine.py` (sigrok-cli 0.7.2, UART decode verified) | covered |
| Rizin / Cutter engines | `inspect-jeb-client`, `cutter-command`, Ghidra/IDA/Kuna provider docs | `scripts/rizin-mine.py` (free Rizin 0.9.1 from upstream, 318 functions on /bin/ls); Cutter is the same engine's GUI | covered |
| Hopper / IDA | `inspect-binary-*` (engines) | `scripts/hopper-mine.py` (own Hopper export) + `scripts/ida-mine.py` (own IDA export); Hopper runs on macOS 12+ **and** x86_64 Linux (REA installation.md) — our earlier "macOS-only" note was wrong | covered as BYO drivers |
| JEB client | `inspect-jeb-client` (caller-started JEB MCP) | `scripts/jeb-mine.py` (drives caller-started JEB MCP, same as REA) | covered as BYO driver |
| Meta / tooling | `analyze`, `capabilities`, `completions`, `doctor`, `guidance`, `guided-workflows`, `instructions`, `inspect`, `mcp`, `providers`, `search`, `setup`, `trace`, `trace-application-feature`, `uninstall`, `update` | README prerequisites + this map; run `rea doctor` when setup fails | via REA |
| RL environments | `environment-build/compare/export/serve`, `describe-desktop-application-task`, `export-desktop-application` | `docs/rl-environments.md` (same workflow) + `scripts/rl-env-mine.py` (manifest validator) | covered |
| Desktop capture | `capture-desktop-application`, `capture-native-ui-scenario`, `capture-electron-scenario`, `capture-process`, `observe-native-calls/ui`, `inspect-desktop-application*` | `method.md` §3 step 7 | via REA |
| Generic static mining | — (no single REA command) | `scripts/static-mine.py` — any binary, counts-only evidence sheet | via script |
| Android batch decompile | `decompile-all` (needs headless JADX server) | `scripts/decompile.py` — same job, plain CLI, no server | via script |
| Method itself | — | `docs/method.md` (waves, tags, ranking), templates | this repo |
| Gaps | — | `docs/rea-gaps.md` (8 open gaps, verified) | gap filled |

## What "parity" means here

Parity does **not** mean reimplementing REA. It means: for everything REA
can do, this repo tells you exactly how to do it, which command runs it,
and how to file the result as evidence. Where REA can't do something, this
repo either does it itself (`scripts/`) or documents the bring-your-own
tool and the honest limit. Nothing is left as "someone else's problem".

## Keeping this map honest

Re-run the audit when REA ships a new minor version:

```bash
rea --help | grep -E '^  [a-z-]+' | awk '{print $1}' | sort > /tmp/rea-commands.txt
wc -l /tmp/rea-commands.txt   # 220 on 6.10.1 (incl. flags)
```

Any command with no row above is a hole — add the row before claiming
parity again. If a `rea-gaps.md` row closes upstream, move it here as
`via REA` and delete it there.
