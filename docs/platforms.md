# Platforms

One method, every platform. The waves, evidence tags, and gap ranking never
change — only the **extract → mine** row changes per platform. Pick your
platform, follow its row, and file findings the same way.

REA coverage is stamped **REA 7.0.0, checked 2026-11-30** from
`rea capabilities` + `docs/reference/supported-targets.md`. REA moves fast;
re-check its docs when a row says "missing".

## Matrix

| Platform | Target format | Extract | REA coverage | Our-method tools |
|---|---|---|---|---|
| Android | APK / .apkm / .aab | unzip / bundle extract | **Covered** — manifest, classes, decompiled methods, signatures, devices (needs headless JADX + JDK) | `scripts/decompile.py`, `aapt2`, `scripts/static-mine.py` |
| Android (Flutter) | APK with `libflutter.so` | as Android | **Partial** — Dart snapshot hash, ABI digests, engine provenance only; no Dart code | strings + snapshot inventory; Dart code recovery is a known limit, say so |
| Android (Unity/IL2CPP) | APK with `libil2cpp.so` + `global-metadata.dat` | as Android | **Partial** — IL2CPP metadata v24/27/29/31/39: type + method names, no bodies | metadata inventory + native analysis of `libil2cpp.so` |
| HarmonyOS | .hap / .hsp / .app | unzip (ZIP) | **Partial** — package identification + component inventory only (first increment) | `scripts/hap-mine.py` (package, version, abilities) + `rea inspect-artifact` + project graph; no code recovery yet |
| iOS | IPA | unzip (Payload/*.app) | **Missing** — no IPA target; only Image4 static parsing, Mach-O headers, plist, IPS crashes | `class-dump` / dyld tools (bring-your-own, macOS), `scripts/static-mine.py`, Swift demangling; **no jailbreak, no DRM bypass** |
| macOS | .app / .dmg / .pkg | mount / extract | **Partial** — bundle anatomy, plists, Mach-O, native UI capture; asset catalogs + native utils need macOS | Hopper/Ghidra native analysis, `scripts/static-mine.py` |
| Windows | .exe / .msi / DLL | — | **Covered** — PE imports/certs, native pseudocode (Hopper/Ghidra/IDA/Kuna), .NET metadata+CIL | native engine + `scripts/static-mine.py`; .NET needs ILSpy/dnSpy for C# (REA gives CIL only) |
| Linux | ELF / .deb | — | **Covered** — ELF layout, deps, hardening, DWARF, kernel modules, Go/Rust metadata | `readelf`/`objdump`, Ghidra, `scripts/static-mine.py`, `scripts/go-mine.py`, `scripts/rust-mine.py` |
| Web | site / bundle | browser capture | **Covered** — page structure, scripts, network observations, screenshots | REA browser capture + HAR analysis |
| Electron / JS | ASAR / app dir | asar extract | **Covered** — modules, imports, source maps, IPC, native add-ons, release-exposure audit | `rea analyze-javascript-application`, `scripts/static-mine.py` |
| .NET | .dll / .exe (PE/CLI) | — | **Partial** — metadata, members, CIL, native boundaries; **never decompiles C#** | ILSpy / dnSpy (bring-your-own) for C#; REA for inventory |
| Unity (standalone) | player + data | extract data dir | **Partial** — IL2CPP metadata only (see Android row) | metadata inventory + asset listing |
| Godot | .pck | — | **Covered** — PCK v2/3/4 inventory + extraction | REA PCK inspection |
| Games (ROMs) | NDS / N64 / MD / Switch | — | **Covered** — headers, tables, hashes; nothing decrypted/executed | REA ROM inspection |
| Firmware / IoT | image / UEFI | binwalk/unblob | **Partial** — regions, extraction, native handoffs; external Binwalk/Unblob on Linux | REA firmware guide + Ghidra |
| Network API | HAR / SAZ / pcap | capture | **Covered** — requests, payloads, endpoints, TLS SNI, QUIC long headers | REA captures + `tshark`; ours: `scripts/har-mine.py` + `scripts/pcap-mine.py` (pure Python, no tshark); HTTP/3 URI semantics unexamined by both |
| AI models | GGUF / safetensors | — | **Covered** — metadata, tensors, totals | REA model inspection |
| Smart contracts | EVM bytecode | — | **Partial** — dispatch selectors, args, mutability only | REA EVM guide; full Solidity reconstruction out of scope |
| Python apps | PyInstaller / Deno | extract archive | **Covered** — CArchive members, entry scripts, bytecode inventory | REA packaged-app guides |

## Specialist targets

Everything below is also covered — same waves, same tags, narrower tools.
Each row names the REA command or guide that does it.

| Target | What REA returns | Command / guide |
|---|---|---|
| Android boot / OTA / sparse / vbmeta | boot image, OTA payload, sparse, vbmeta facts | REA firmware guides (android-*) |
| ESP flash / NVS | flash image, NVS entries | REA firmware guides (esp-*) |
| FIT / UBI / ISO9660 / MBN | image inventory, regions | REA firmware guides (fit-images, ubi-images, iso9660, qualcomm-mbn) |
| UEFI / NVRAM / devicetree | regions, variables, tree facts | `inspect-uefi-firmware/nvram`, `inspect-devicetree` |
| Kernel build config / modules | config keys, .modinfo, CRCs | `inspect-kernel-build-config/module`; ours: `scripts/kernel-config-mine.py` (CONFIG_ counts) + `scripts/modinfo-mine.py` (145 entries on real e1000e.ko, cross-checked vs system modinfo) |
| bFLT / iNES / UF2 / uImage / UnityFS | headers, members, ranges | REA format docs (bflt, ines, uf2, uimage, unityfs); ours: `scripts/uimage-mine.py` (64-byte U-Boot header), `scripts/bflt-mine.py`, `scripts/ines-mine.py`, `scripts/uf2-mine.py`, `scripts/unity-mine.py` (native UnityFS read: LZMA/LZ4/LZ4HC decode + member reads, identical hash across 7 variants) |
| WeChat mini-program (wxapkg) | package inventory | REA wxapkg doc; ours: `scripts/wxapkg-mine.py` (V1 header, both index conventions, encrypted `V1MMWX` detected, never decrypted) |
| Node SEA / Bun standalone / Deno compile | virtual files, entry, options | REA docs (node-sea, bun-standalone, deno-standalone); ours: `scripts/sea-mine.py` (`.note.node.sea` blob), `scripts/deno-mine.py` (`.note.sui`), `scripts/bun-mine.py` (`.bun` section) — all verified on real built standalones |
| Python .pyc | code objects, names | `inspect-python-pyc` |
| Maven / Gradle metadata | coordinates, deps | `inspect-maven-gradle-metadata`; ours: `scripts/maven-mine.py` (metadata.xml + pom.xml) |
| SBOM (CycloneDX) | component inventory | REA native guide (cyclonedx-view); ours: `scripts/sbom-mine.py` (components, licenses, edges) |
| NTFS journal / metadata | journal + metadata facts | `inspect-ntfs-journal`, REA ntfs-metadata guide; ours: `scripts/ntfs-mine.py` (real mkntfs image: $MFT records, names, sizes) |
| PE overlay / unwind / load config | overlay bytes, unwind ranges, load config | REA native guides (pe-overlay, pe-unwind-ranges, pe-load-config); ours: `scripts/pe-overlay-mine.py` (overlay size + fingerprint); unwind/load-config still REA |
| Mach-O function starts / initializers | function starts, initializers | REA native guides (macho-function-starts, native-initializers); ours: `scripts/macho-mine.py` (ULEB128 starts + LC_DATA_IN_CODE, verified on a hand-built ARM64 fixture; paging/coverage counters not implemented; initializers still REA) |
| ELF unwind / debug link / notes | unwind ranges, debug link, notes | `inspect-elf-unwind-ranges/debug-link/notes`; ours: `scripts/elf-notes-mine.py` (build ID, ABI tags, .eh_frame); unwind ranges still REA |
| Go / Rust binaries | modules, crates, versions, edges | `inspect-go-binary`, `inspect-rust-binary`; ours: `scripts/go-mine.py`, `scripts/rust-mine.py` |
| Erlang BEAM | atoms, exports, imports, lambdas | `inspect-erlang-beam`; ours: `scripts/beam-mine.py` (chunk parser; bytecode is never executed or decompiled) |
| LabVIEW RSRC | container header, version, blocks | REA labview-analysis guide; ours: `scripts/labview-mine.py` (RSRC header, vers, BDH/FPH heaps — no LabVIEW installed; PE-embedded RSRC is a stated limitation) |
| Debian / NuGet / VSIX / OCI | package identity, deps, layers, digests | `inspect-nuget-nupkg`, REA deb/vsix/oci guides |
| WASM | validation, sections, WAT forms | `inspect-wasm-artifact` (needs WABT) |
| YARA matches | matching rules, tags, offsets | REA yara-matches guide (caller-supplied yara 4.x); ours: `scripts/yara-mine.py` (yara 4.5.0, rules caller-supplied) |
| GPU code / assets | CUDA/HIP targets, kernels, DDS/GLB/KTX headers | `inspect-gpu-code-objects`, REA gpu guides; ours: `scripts/gpu-mine.py` (PTX + fatbin + ELF sections, no CUDA toolkit) + `scripts/sass-mine.py` (SASS section inventory in pure Python + decode via nvdisasm/cuobjdump — REA's own doc excludes SASS, so this is ahead of REA) |
| Media asset headers | Ogg/RIFF/Bink/pipeline-cache headers | REA media-asset-headers doc; ours: `scripts/media-mine.py` (RIFF/WAV + Ogg + Bink 2 + Vulkan pipeline cache, verified on hand-built fixtures) |
| Apple IPS crashes | threads, images, registers, crash classes | `inspect-apple-ips`; ours: `scripts/ips-mine.py` (crash class, threads, images) |
| SQLite databases | tables, columns, rows (snapshot) | `inspect-sqlite-database`; ours: `scripts/sqlite-mine.py` (stdlib only, never contents) |
| Logic signals | decoder annotations, ranges | `decode-signal-recording`, `inspect-signal-decoders`; ours: `scripts/signal-mine.py` (caller-supplied sigrok-cli 0.7.2 by absolute path, recordings only) |
| HTTP/3 captures / Playwright traces | endpoints, traces, events | REA http3-capture-lab, playwright-traces docs; ours: `scripts/playwright-mine.py` (events, actions, network); HTTP/3 still REA |
| JEB / Cutter / Rizin / Ghidra engines | engine-backed pseudocode, projects | `inspect-jeb-client`, `cutter-command`, Ghidra/IDA/Kuna provider docs; ours: Ghidra free (`scripts/ghidra-mine.py`), Rizin free (`scripts/rizin-mine.py`, 0.9.1 from upstream — not in Ubuntu/Debian), JEB via `scripts/jeb-mine.py` (caller-started JEB MCP, same as REA); see `docs/byo-engines.md` |
| RL environments | recorded session → practicable env | `environment-build/compare/export/serve`; ours: `docs/rl-environments.md` (same workflow) + `scripts/rl-env-mine.py` (environment manifest validator) |
| Desktop build computer / witness | build provenance, witness facts | REA desktop-build docs; ours: `scripts/provenance-mine.py` (SLSA attestation: builder, materials, subjects) |

## How to add a future platform

1. Add one row to the table above: format, extract, REA coverage, tools.
2. Add its mining steps to `docs/method.md` §3 (same 7 steps, new tools).
3. If it needs a script, add it under `scripts/` — verified on a real
   target before it ships, with `--help` and `--dry-run` where it acts.
4. Never add a platform by copying another platform's findings. Each
   platform earns its own evidence.

## Out of scope (always)

- **DRM / license bypass / unlock patches.** Never.
- **Modded or re-signed builds as reference.** Only the app as shipped.
- **Backends you don't own.** Only the observable API surface (requests
  your own client makes) may be analysed — never someone else's server.
- **Credentials / keys / personal data** found in a target. Never record
  them, never publish them.
