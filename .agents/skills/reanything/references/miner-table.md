# Miner table

Generated from `method.json` (v0.21.0, 76 miners). Every script has `--help`.

| Miner | Inputs | What it does |
|---|---|---|
| `aab-mine` | aab | Android App Bundle inventory: package, version, modules, dex, ABIs. |
| `archive-mine` | zip, tar, deb, ar | Container inventory: zip, tar, deb, ar members and sizes. |
| `beam-mine` | beam | Erlang BEAM inventory: chunks, atoms, exports, imports. |
| `bflt-mine` | bflt | bFLT executable header: revision, entry, segments, relocations. |
| `bun-mine` | bun binary | Bun --compile standalone inventory: .bun section, module table, entry. |
| `check-parity` | rea --help, docs/rea-coverage.md | Self-audit: proves docs/rea-coverage.md mentions every live REA command. |
| `cil-mine` | dll, exe | .NET CIL opcode inventory: method bodies decoded, histogram. |
| `csharp-mine` | dll, exe | Real C# decompilation with ILSpy: types, methods, lines. |
| `dart-mine` | so, app file | Flutter/Dart triage: markers, Dart VM version. |
| `deb-mine` | deb | Debian .deb package inventory: ar members, epoch-split version, relationships, md5sums cross-check, data entries. |
| `decompile` | apk, aab, xapk, apkm | Batch JADX decompiler for Android APKs/bundles. Resumable, smallest-first. |
| `deno-mine` | deno binary | Deno compile standalone inventory: SUI note, entrypoint, VFS files. |
| `diff-apk` | old.apk, new.apk | Diff two APK versions: added/removed/changed files, size deltas, signer comparison. |
| `diff-bin` | old file, new file | Diff two versions of any binary: size, entropy, string-pool delta (counts only). |
| `disasm-mine` | elf | Instruction analysis with Capstone: histogram, calls, branches, syscalls. |
| `dotnet-mine` | dll, exe | .NET assembly miner: metadata streams and table row counts. |
| `electron-mine` | asar | Electron asar inventory: files, sizes, extension counts. |
| `elf-notes-mine` | elf | ELF notes, debug-link, unwind: build ID, ABI tags, .eh_frame. |
| `esp-nvs-mine` | bin | ESP-IDF NVS partition decoder: pages, namespaces, live entries (read-only). |
| `evm-mine` | hex bytecode | EVM bytecode decompilation with Heimdall: functions, lines. |
| `frida-mine` | pid or command | Runtime inventory with Frida 17: loaded modules, exports (enumerate only). |
| `fw-carve` | firmware image | Firmware carving with binwalk: signatures, carved files. |
| `fw-mine` | firmware image | Firmware triage: magic detection, entropy, strings. |
| `ghidra-mine` | binary | Deep native analysis with Ghidra headless: function inventory + decompile. |
| `go-mine` | go binary | Go binary buildinfo: Go version, main module, dependencies, build settings. |
| `godot-decomp` | gdc, gdsc | GDScript decompilation with GDRE Tools: functions, lines. |
| `godot-mine` | pck | Godot PCK miner: pack version, resource inventory by extension. |
| `godot-recover` | pck | Full Godot project recovery with GDRE Tools: files, scripts. |
| `gpu-mine` | ptx, fatbin, elf | GPU code objects: PTX kernels, CUDA fatbin entries, ELF .nv_fatbin sections. |
| `hap-mine` | hap | HarmonyOS .hap bundle inventory: package, version, abilities. |
| `har-mine` | har | HTTP Archive inventory: hosts, methods, statuses, slowest request. |
| `hopper-mine` | hopper export | Hopper export inventory: procedures, instructions, symbols (BYO Hopper). |
| `ida-mine` | asm export | Function inventory from an IDA Pro .asm export (bring-your-own IDA). |
| `il2cpp-mine` | global-metadata.dat | IL2CPP metadata inventory: version, methods, types, assemblies. |
| `ines-mine` | nes | iNES / NES 2.0 ROM header: mapper, PRG/CHR sizes, regions. |
| `ipa-mine` | ipa | iOS IPA miner: Info.plist, bundle inventory, Mach-O check, keyword counts. Fills REA's biggest gap. |
| `ips-mine` | ips | Apple IPS crash log: crash class, threads, images, registers. |
| `jeb-mine` | jeb mcp url | JEB client probe: drives a caller-started JEB MCP server (BYO licence). |
| `js-mine` | js, mjs, cjs | JavaScript bundle miner: lines, minification signal, import/export/require counts. |
| `kernel-config-mine` | kernel config | Kernel build config: CONFIG_ counts by value and prefix. |
| `labview-mine` | vi, ctl, llb, exe | LabVIEW RSRC container: header, version, BDH/FPH heaps, sections; PE-scan fallback finds the container inside a host PE. |
| `macho-mine` | macho binary | macOS Mach-O miner: CPU, file type, load commands, linked dylibs, LC_FUNCTION_STARTS + LC_DATA_IN_CODE. |
| `make-demo-svg` | quick-mine output | Regenerate the README demo terminal from a real quick-mine run. |
| `maven-mine` | xml | Maven metadata/POM inventory: coordinates, versions, dependencies. |
| `mcp-server` | stdio JSON-RPC | All 29 miners as MCP tools over stdio JSON-RPC. |
| `media-mine` | wav, ogg, bk2, vulkan pipeline cache | Media asset headers: RIFF/WAV chunks, Ogg pages, Bink 2 video, Vulkan pipeline cache. |
| `model-mine` | safetensors, gguf | AI model artifact inventory: tensors, dtypes, parameters. |
| `modinfo-mine` | .ko file | Kernel module inventory: .modinfo key/values, __versions, signature trailer. |
| `native-mine` | elf | Deep ELF inventory: header, sections, symbols, libraries, hardening flags. |
| `ntfs-mine` | ntfs image | NTFS volume inventory: $MFT records, filenames, sizes (never contents). |
| `oci-mine` | oci-layout directory | OCI image-layout directory reader: indexes, images, configs, layers with digest checks (no decompression, no registry). |
| `pcap-mine` | pcap | Packet capture inventory: protocols, endpoints, DNS, TLS SNI, QUIC long headers. |
| `pe-mine` | exe, dll, sys | Windows PE miner: machine, sections, import DLL names. |
| `pe-overlay-mine` | exe, dll | PE overlay: bytes after the last section, size + fingerprint. |
| `playwright-mine` | trace zip | Playwright trace inventory: events, actions, network requests. |
| `provenance-mine` | json | SLSA build provenance: builder, materials, subjects, level. |
| `pyc-mine` | pyc | Python bytecode miner: code-object tree, definitions, imports. |
| `quick-mine` | any file | One-command triage: detect a file, run the right miners, write a dated report. |
| `rizin-mine` | elf | Rizin function inventory: functions, sizes, cross-check vs Ghidra count. |
| `rl-env-mine` | json | RL environment manifest validator: tools, records, template rules. |
| `rust-mine` | rust binary (ELF) | Rust binary inventory: rustc version from .comment, .rustc crate hash. |
| `sass-mine` | .cubin/.fatbin/ELF with .nv_fatbin | SASS inventory + disassembly for CUDA cubins/fatbins (nvdisasm/cuobjdump BYO decode; REA has no SASS). |
| `sbom-mine` | json | CycloneDX SBOM inventory: components by type and ecosystem, licenses. |
| `sea-mine` | sea binary | Node SEA standalone inventory: embedded blob, assets, fuse flags. |
| `signal-mine` | vcd | Signal recording decode: sigrok UART decode of a VCD file. |
| `sqlite-mine` | db, sqlite | SQLite database inventory: tables, columns, row counts (never contents). |
| `static-mine` | any binary | Generic static miner for any binary: type, size, hash, string stats, keyword hit counts. |
| `uf2-mine` | uf2 | UF2 container inventory: blocks, families, regions, numbering. |
| `uimage-mine` | firmware image | uImage (U-Boot) header facts: OS, arch, type, compression, addresses. |
| `unity-mine` | unity3d, ab, bundle | Unity AssetBundle inventory with UnityPy: objects by type; native UnityFS container read with block decompression + member reads. |
| `verify-apk-integrity` | apk | APK tamper detection: signature schemes, signer cert SHA-256, expected-cert comparison. |
| `vsix-mine` | vsix | VS Code .vsix package reader: identity from both manifests, activation events, contributes, contents. |
| `wasm-decomp` | wasm | WebAssembly decompilation with wabt: functions, lines. |
| `wasm-mine` | wasm | WebAssembly miner: sections, imports, exports, function counts. |
| `wxapkg-mine` | wxapkg | WeChat mini-program package inventory: members, offsets, sizes, encryption. |
| `yara-mine` | any file, yara rules | YARA rule matches: rule names, tags, offsets (rules are caller-supplied). |

Route through `quick-mine` first — it picks the right miner for the file and runs the opportunistic checks. The MCP server exposes all of these as tools.
