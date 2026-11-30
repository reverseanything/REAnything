# Changelog

## 0.16.0 — 2026-11-30

- REA moved to 7.0.0 since the 6.10.1 stamp: 219 commands (was 206),
  13 new, 5 already covered by existing rows, 8 missing. All 8 are
  now covered and `scripts/check-parity.py` is green on both
  versions (206/206 on 6.10.1, 219/219 on 7.0.0) — the CI parity
  gate passes again. New miners, each verified field-for-field
  against REA 7.0.0's output on the same file: `deb-mine.py`
  (ar + epoch-split version + relationships + md5sums cross-check;
  real 7zip 23.01 .deb: 31 data entries, md5sums 19/19; zstd tars
  via the `zstd` CLI), `esp-nvs-mine.py` (pure Python; seeded
  CRC32 — plain CRC32 is rejected by REA, proven empirically;
  v2 BLOB_IDX reassembly; 6 entries, all CRCs valid),
  `oci-mine.py` (pure Python; no decompression, no registry;
  layout + index + config + layer digests recomputed; 2 images,
  amd64 + arm64), `vsix-mine.py` (pure Python; both manifests,
  identity disagreements listed; the fixture's Id disagreement
  `test.sample` vs `testpub.sample` is caught). `labview-mine.py`
  gains the PE-scan fallback: a LabVIEW-built PE's RSRC is found
  by magic scan (verified at offset 4096 in a test host; the old
  `/tmp` fixture is rebuilt as `examples/make-test-labview.py`).
  `quick-mine.py` routes all five (`.deb` → deb-mine,
  `.vsix` → vsix-mine, NVS by header-CRC sniff, OCI layout
  directories, RSRC embedded in a PE). MCP server grows to
  73 tools; `method.json` records REA 7.0.0, 219/219, 75 scripts.
  `config` and the two Ghidra-provider ops
  (`define-native-data-types`, `list-procedures`) are covered as
  doc rows — the latter two need Ghidra 12.x (our Ghidra 10.4 is
  rejected by REA 7.0.0 with `unsupported_version`), documented
  honestly rather than live-run.

## 0.15.0 — 2026-11-30

- Rename re-method → REAnything (repo, README, docs, scripts, method.json,
  MCP server name). No behaviour change: same 71 scripts, MCP 69 tools,
  parity 206/206. The local directory moves to
  `~/workspace/app-venture/REAnything/`; the GitHub repo publishes as
  `reverseanything/REAnything`.

## 0.14.0 — 2026-11-29

- The user approved closing the last small lagging bits vs REA
  6.10.1. All six are now done: `media-mine.py` gains Bink 2
  (revision `i`, 3 frames, 640×360, 29.970 fps, 1 audio track)
  + Vulkan pipeline cache (vendorID `0x10de`, 16-byte UUID) —
  verified on hand-built valid fixtures with fields
  cross-checked at absolute offsets; `pcap-mine.py` gains QUIC
  long-header inventory (2 Initial + 1 Handshake, 3 DCIDs on a
  scapy-built pcap — HTTP/3 URI semantics unexamined by both,
  they live in the encrypted payload); `modinfo-mine.py` is new
  (145 `.modinfo` entries on real `e1000e.ko` from the Ubuntu
  linux-modules .deb, cross-checked exactly against the system
  `modinfo`); `unity-mine.py` gains a native UnityFS read
  (LZMA/LZ4/LZ4HC block decode + member reads, identical hash
  across 7 variants); `macho-mine.py` gains `LC_FUNCTION_STARTS`
  + `LC_DATA_IN_CODE` (4 starts + 2 entries on a hand-built
  ARM64 fixture). SASS disassembly checked and NOT built: REA
  6.10.1 has no SASS capability anywhere (its own doc excludes
  it), so the row is marked **neither** in `docs/rea-coverage.md`.
  Root-cause fixes in the same round: four wrong Mach-O load
  command constants + `0x1d` wrongly treated as a dylib command,
  and `quick-mine.py` `sniff()` comparing 16-byte magic against
  4-byte Mach-O/WASM entries, which meant the Mach-O route could
  never fire. 71 scripts, MCP 69 tools, parity 206/206.
  1.0.0 criterion 1 (every platform row has a miner or a
  documented BYO workflow) is now fully met — the only "still
  REA" item left is SASS, which neither side has.

## 0.13.0 — 2026-11-29

- The user's challenge ("paid hain tou wo un k pass kaise hain?
  wo dekh k samjh k wo tum b karo na") answered with the fact:
  REA does not own the paid tools either — it reads the format
  without the tool, or drives the user's own licensed copy. This
  round implements the same approach for every remaining lagging
  area: `labview-mine.py` (RSRC header, vers 21.0, BDH/FPH heaps
  — no LabVIEW installed), `gpu-mine.py` (PTX 8.3 sm_80/sm_90 +
  fatbin + ELF sections — no CUDA toolkit), `signal-mine.py`
  (sigrok-cli 0.7.2, UART `RE-MINE` decoded 7/7 MATCH),
  `jeb-mine.py` (caller-started JEB MCP probe, verified against
  a mock server: 4 tools) + `hopper-mine.py` (BYO export
  inventory, 2 procedures / 10 instructions on a synthetic
  export), `rizin-mine.py` (free Rizin 0.9.1 from upstream:
  318 functions on /bin/ls vs Ghidra's 412),
  `wxapkg-mine.py` (both index conventions, encrypted detection),
  `ntfs-mine.py` (real mkntfs image: 67 records, 3 files exact),
  `sea-mine.py` / `deno-mine.py` / `bun-mine.py` (real built
  standalones: Node 26.13.1, Deno 2.9.8, Bun 1.4.5),
  `rl-env-mine.py` + `docs/rl-environments.md` (manifest
  validator: valid passes, invalid fails with all 9 errors).
  `quick-mine.py` routes all of them (SEA/Deno/Bun/GPU
  opportunistically on ELF; Rizin under `--deep`). MCP server
  68 tools. Correction owned: Hopper is NOT macOS-only —
  REA's installer supports macOS 12+ and x86_64 Linux
  (Ubuntu 24.04+); the demo could not be fetched from this VM
  (hopperapp.com blocks direct downloads), so hopper-mine is
  verified on the absent path + a synthetic export only.
  Proof fixtures (453 MB of built standalones) moved out of
  the repo to `~/workspace/app-venture/tools/re-method-fixtures/`
  and `fixtures/` git-ignored.

## 0.12.0 — 2026-11-29

- The lagging areas, closed where buildable: `yara-mine.py` (yara
  4.5.0 from apt; 2/3 test rules match on /bin/ls),
  `bflt-mine.py` / `ines-mine.py` / `uf2-mine.py` (header parsers,
  hand-built valid fixtures), `playwright-mine.py` (trace v10:
  8 events, 3 requests), `provenance-mine.py` (SLSA_LEVEL_3:
  3 materials, 2 subjects), `ips-mine.py` (abort/SIGABRT, 3
  threads, 3 images), `media-mine.py` (real .wav 1.000 s + Ogg
  page CRC-valid), `hap-mine.py` (HarmonyOS .hap:
  com.example.demoapp 1.1.0, 2 abilities),
  `kernel-config-mine.py` (real Ubuntu 7.0.0-44-generic config:
  11,163 options). `quick-mine.py` routes all ten (YARA runs
  directly — it needs caller-supplied rules). MCP server 56
  tools. NOT built (documented BYO/REA-only with reasons):
  Rizin (not in Ubuntu/Debian at all — install from rizin.re),
  JEB (paid), Hopper (macOS-only/paid), LabVIEW (proprietary),
  NTFS journal (no NTFS tooling on VM), signal decoding (needs
  a logic-analyzer capture), GPU code (needs CUDA toolkit),
  wxapkg (no real file obtainable), Node SEA/Bun/Deno (needs
  those runtimes), RL environments (a workflow, not a miner).

## 0.11.0 — 2026-11-29

- The rest of the feasible specialist rows, closed: `sqlite-mine.py`
  (real SQLite db: 2 tables, 3+3 rows), `sbom-mine.py` (valid
  CycloneDX 1.6: 3 components), `maven-mine.py` (real Maven Central
  files: commons-lang3 metadata latest 3.22.0, pom 3.14.0 with 8
  deps — namespace stripping was a live-caught bug), `uimage-mine.py`
  (proper Linux/ARM/Kernel/gzip header), `elf-notes-mine.py` (build
  ID + ABI tag on /bin/ls), `pe-overlay-mine.py` (real ffmpeg.exe:
  12 sections, overlay 0). `quick-mine.py` routes all six
  (SQLite by magic, SBOM by content, Maven opportunistically,
  uImage + ELF notes + PE overlay as extra sections). MCP server
  46 tools. Publish-readiness: SECURITY.md + CODE_OF_CONDUCT.md
  added. What is NOT closed: the rows that need someone else's
  toolchain or files (YARA, JEB/Cutter, LabVIEW, wxapkg, Node SEA /
  Bun / Deno, kernel configs, NTFS, IPS crashes) stay BYO/REA-only
  in `docs/platforms.md`.

## 0.10.0 — 2026-11-29

- The last "REA only" specialist rows, closed: `go-mine.py` (Go
  buildinfo — 32-byte header + varint strings, pure Python, no Go
  needed; verified on a real Go 1.27.4 binary against
  `go version -m`), `rust-mine.py` (rustc version from `.comment`,
  verified on a real ripgrep 14.1.1 musl build:
  1.83.0-nightly), `beam-mine.py` (Erlang BEAM chunk parser,
  verified on a hand-built `.beam`: 6 chunks, 5 atoms, 2 exports,
  1 import). `quick-mine.py` now runs go-mine/rust-mine
  opportunistically on every ELF (like the .NET pattern) and routes
  `.beam` files. MCP server 40 tools. Go toolchain installed
  durably at `~/workspace/app-venture/tools/go/` (1.27.4).
  Roadmap 1.0.0 criteria 1 (every platform row has a miner or BYO
  workflow) and 2 (CI installs the latest REA) are now met; 1.0.0
  still waits on the first community miners + a publish decision.

## 0.9.0 — 2026-11-29

- Critical round: everything REA gives that we still lacked, plus
  the roadmap's last 0.6.0 item. New miners: `godot-recover.py`
  (full project recovery — PCK created and recovered round trip),
  `aab-mine.py` (AAB inventory; the manifest is protobuf, not binary
  AXML — verified on a real vc39 AAB: package, version code 39,
  version name 3.14.0, min SDK 26, target SDK 35), `har-mine.py`, `pcap-mine.py` (pure Python, no tshark),
  `model-mine.py` (safetensors + GGUF), `unity-mine.py` (UnityPy;
  verified on a hand-built UnityFS v7 bundle — see
  examples/make-test-unity-bundle.py).
- `quick-mine.py --deep` now covers non-APK targets too (C# for
  .NET, full recovery for .pck).
- Durability: a VM replacement wiped every system-wide install
  (apt, system pip). The deep-tier Python tools now live in a
  persistent venv (~/workspace/app-venture/tools/venv) and the
  miners fall back to it; wabt's static release lives in tools/
  too. binwalk stays apt-only (its PyPI package is broken and v2
  needs the removed `imp` module on Python 3.12).
- MCP server now 37 tools.

## 0.8.0 — 2026-11-29

- Godot script recovery, the last possible gap: `godot-decomp.py`
  (GDRE Tools 2.7.4 — compiled a real .gd with GDRE itself, then
  decompiled it back byte-identical: `add` + `greet` recovered).
- User options for the rest: `config/engines.yaml` (ghidra, hopper,
  ida, ilspycmd, heimdall, gdre slots), `scripts/ida-mine.py`
  (inventory from your own IDA .asm export), `docs/byo-engines.md`
  (Hopper/IDA bring-your-own; Dart honestly has no tool anywhere —
  string pool + Frida runtime is the furthest anyone gets).
- MCP server now 31 tools. `quick-mine.py` routes .gdc/.gdsc too.

## 0.7.0 — 2026-11-29

- Beyond REA (REA stops here, we go further): `csharp-mine.py`
  (ILSpy: real C# decompiled from a real .NET 8 assembly — Add/Mul
  recovered), `evm-mine.py` (Heimdall 0.9.3: dispatcher contract
  decompiled to `Unresolved_6d4ce63c() -> uint256`, constant 42
  recovered), `wasm-decomp.py` (wabt: `export function main()`),
  `fw-carve.py` (binwalk: gzip signature found + 2 files carved).
- MCP server now 29 tools (was 17).
- `quick-mine.py` adds wasm-decomp and fw-carve sections when the
  tools are present.

## 0.6.0 — 2026-11-29

- Deep native analysis, the working answer to Hopper/IDA:
  `native-mine.py` (binutils symbols + hardening),
  `disasm-mine.py` (Capstone instructions),
  `ghidra-mine.py` (Ghidra 10.4 headless: 412 functions in `/bin/ls`,
  largest decompiled to 1,267 lines of C),
  `frida-mine.py` (Frida 17, enumerate only: 8 modules, 2,539 libc
  exports on a test process).
- `il2cpp-mine.py`, `electron-mine.py`, `dart-mine.py`,
  `cil-mine.py` (ECMA-335 opcode decoder, verified on a synthetic
  assembly: ldarg.0, ldarg.1, add, ret).
- `docs/deep-analysis.md` — Ghidra/Capstone/Frida setup notes.
- `quick-mine.py` routes ELF, asar, global-metadata.dat, libapp.so,
  and .NET assemblies (PE + metadata + CIL) too.
- Fixed `dotnet-mine.py` table ids: MethodDef is 0x06, Param is 0x08
  (the old map had both wrong; caught while building the CIL test).

## 0.5.0 — 2026-11-29

- New miners for every remaining platform: `wasm-mine.py` (WASM sections,
  imports, exports), `godot-mine.py` (PCK version + resource inventory),
  `fw-mine.py` (firmware magic detection), `dotnet-mine.py` (.NET
  metadata streams + table row counts).
- `mcp-server.py` — all 17 miners as MCP tools over stdio JSON-RPC.
  Any MCP client can call them.
- `examples/rea-vs-us.md` — REA vs re-method on `/bin/ls`, same target,
  both tools, side by side.
- `docs/faq.md`, `docs/roadmap.md`, issue/PR templates.
- `quick-mine.py` routes `.wasm`, `.pck`, and firmware images too.
- `check-parity.py` also finds `rea` in `~/.local/bin` when it is not
  on PATH.

## 0.4.0 — 2026-11-29

- Universal miners: `diff-bin.py`, `pe-mine.py`, `macho-mine.py`,
  `js-mine.py`, `pyc-mine.py`, `archive-mine.py`.
- `quick-mine.py` routes every file type to the right miner.
- `docs/seo.md` — About description, topics, ranking keywords.

## 0.3.0 — 2026-11-29

- `diff-apk.py`, `docs/first-mine.md` tutorial, `docs/cheatsheet.md`,
  `examples/real-app-walkthrough.md`, `assets/demo.svg` (generated from
  a real run), logo + social preview banner.

## 0.2.0 — 2026-11-29

- `verify-apk-integrity.py`, `quick-mine.py`, `AGENTS.md`,
  `method.json`, AI analysis prompt, `install.sh`, CI workflow,
  `docs/safe-edge.md`.

## 0.1.0 — 2026-11-29

- Initial method: `decompile.py`, `static-mine.py`, `docs/method.md`,
  `docs/platforms.md`, `docs/rea-gaps.md`, `docs/rea-coverage.md`,
  templates, MIT license.
