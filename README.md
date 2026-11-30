# REAnything

![REAnything — Mine, then build. Reverse-engineer anything.](assets/social-preview.webp)

A practical, field-tested workflow to **reverse engineer anything** —
Android apps (APK), iOS apps (IPA), Windows PE executables, macOS
Mach-O binaries, JavaScript and Electron apps, .NET assemblies,
firmware, and web apps — with a method that pairs with
[REA](https://github.com/morluto/rea) (Reverse Engineer Anything):
mine a feature down to the code, understand how it works, and rebuild
it as your own original implementation. One command triages any file;
every finding carries its evidence. No proprietary code, strings,
icons, images, or branding ever leaves the reference app.

**Website:** <https://reverseanything.github.io/REAnything/> (GitHub
Pages — enable it in repo Settings → Pages → main branch → `/docs`
folder; the files are already in the repo).

## The method in one paragraph

**Mine, then build.** Before writing a line of implementation, mine the
reference target in waves: static evidence first, then targeted
decompiles of the exact classes behind each feature, then a full batch
pass. Every finding is tagged with what proves it. Findings become a
ranked gap list (behaviour + your own implementation note). Only then does
building start — one wave at a time, each wave gated on its mining being
done. The waves, tags, and gap ranking never change; only the tools change
per platform (see `docs/platforms.md`).

## What it can do

Every capability below is a script you can run, with a real target
it was verified on. If a row says "ahead of REA", the gap was
checked against REA 7.0.0 on 2026-11-30 (see `docs/rea-gaps.md`).

### Android APK reverse engineering

Batch-decompile any APK with JADX (`scripts/decompile.py` —
resumable, smallest-first), mine the manifest and resources with
`aapt2`, count keyword-group hits in the string pool
(`scripts/static-mine.py`), prove an APK untampered against an
expected signer certificate (`scripts/verify-apk-integrity.py`),
and diff two versions file by file (`scripts/diff-apk.py`).
Android App Bundles get their own miner (`scripts/aab-mine.py`):
the manifest is protobuf, not binary XML, and the inventory lists
package, version, modules, dex files, and ABIs.

### iOS IPA reverse engineering

REA has no iOS target — this repo does. `scripts/ipa-mine.py`
reads the Info.plist, inventories the bundle, checks the Mach-O
binary, and counts keyword hits. Verified on a synthetic IPA
(the format is the same either way).

### .NET and C# decompilation

REA stops at metadata and CIL. This repo goes further:
`scripts/dotnet-mine.py` inventories the metadata tables,
`scripts/cil-mine.py` decodes the CIL opcodes (verified on a
real .NET assembly: 4 methods, 0 unknown-opcode stops), and
`scripts/csharp-mine.py` returns real, readable C# through ILSpy
8.2 — ahead of REA.

### EVM smart contract decompilation

REA returns dispatch selectors only. `scripts/evm-mine.py` runs
Heimdall 0.9.3 and returns full Solidity functions (verified on a
59-byte dispatcher: 1 function recovered) — ahead of REA.

### Godot games: PCK, scripts, full projects

`scripts/godot-mine.py` inventories a .pck file,
`scripts/godot-decomp.py` recovers GDScript with GDRE Tools
(verified: a script compiled with GDRE decompiles back
byte-identical), and `scripts/godot-recover.py` recovers the
whole project — files, scenes, and scripts — ahead of REA,
which only inventories PCK files.

### Unity games: bundles and IL2CPP

`scripts/unity-mine.py` inventories a Unity AssetBundle with
UnityPy (verified on a hand-built UnityFS v7 bundle: a real
TextAsset recovered by name and content), and
`scripts/il2cpp-mine.py` reads the IL2CPP `global-metadata.dat`
(version, methods, types, assemblies). Method bodies stay in
native code — `scripts/native-mine.py` and `scripts/ghidra-mine.py`
cover that side.

### Go, Rust, and Erlang binaries

`scripts/go-mine.py` reads the Go buildinfo blob — Go version,
main module, dependencies, build settings — in pure Python, no Go
toolchain needed (verified on a real Go 1.27.4 binary against
`go version -m`). `scripts/rust-mine.py` reads the rustc version
from the ELF `.comment` section (verified on a real ripgrep 14.1.1
musl build: 1.83.0-nightly). `scripts/beam-mine.py` parses an
Erlang .beam file chunk by chunk — atoms, exports, imports
(verified on a hand-built .beam: 6 chunks, 5 atoms, 2 exports).

### Windows PE and macOS Mach-O binaries

`scripts/pe-mine.py` reports the PE machine, sections, and import
DLLs; `scripts/pe-overlay-mine.py` measures the overlay — the
bytes after the last section (verified on a real ffmpeg.exe: 12
sections, overlay 0 bytes). `scripts/macho-mine.py` reports the
Mach-O CPU, file type, load commands, and linked dylibs.
`scripts/elf-notes-mine.py` adds the ELF side: build ID, ABI tags,
debug-link, and unwind sections.

### Firmware and IoT images

`scripts/fw-mine.py` detects image magic (uImage, SquashFS,
bootimg, and more) and measures entropy; `scripts/fw-carve.py`
carves with binwalk (verified: a gzip payload at offset 256);
`scripts/uimage-mine.py` parses the 64-byte U-Boot header — OS,
architecture, image type, compression, load and entry addresses
(verified on a proper Linux / ARM / Kernel / gzip header).

### Web, JavaScript, and Electron apps

`scripts/js-mine.py` measures a JS bundle (lines, minification
signal, import/export counts), `scripts/electron-mine.py`
inventories an asar archive, and `scripts/har-mine.py` +
`scripts/pcap-mine.py` inventory recorded traffic — HAR and pcap
in pure Python, no tshark needed.

### AI model artifacts

`scripts/model-mine.py` inventories safetensors and GGUF files:
tensors, data types, and parameter totals (verified on both
formats).

### Databases, SBOMs, and Maven metadata

`scripts/sqlite-mine.py` inventories a SQLite database — tables,
columns, row counts — and never prints row contents (verified on
a real database: 2 tables, 3 + 3 rows). `scripts/sbom-mine.py`
reads a CycloneDX SBOM (components by type and ecosystem,
licenses, dependency edges). `scripts/maven-mine.py` reads Maven
`maven-metadata.xml` and `pom.xml` files (verified on real Maven
Central files: commons-lang3, latest 3.22.0).

### Deep native analysis

`scripts/ghidra-mine.py` runs Ghidra 10.4 headless (verified on
/bin/ls: 412 functions, the largest decompiled to 1,267 lines of
C), `scripts/disasm-mine.py` decodes instructions with Capstone
(20,009 instructions on /bin/ls), `scripts/native-mine.py` reads
ELF headers, symbols, and hardening flags, and
`scripts/frida-mine.py` enumerates loaded modules and exports at
runtime with Frida 17 — observe only, never modify.

### One-command triage and AI-agent use

`scripts/quick-mine.py` detects any file and writes one dated
Markdown report — static mine plus the right specialist miners
(Go/Rust on ELF, C# on .NET, recovery on .pck). And
`scripts/mcp-server.py` exposes all 74 miners as MCP tools, so
any AI agent can call them the same way REA's MCP works. The repo
also ships an installable agent skill bundle for Claude Code,
Codex, and Cursor (`.agents/skills/reanything/SKILL.md` plus the
plugin manifests) — see `docs/agent-skills.md`.

### YARA rule matching

`scripts/yara-mine.py` runs your own YARA rule files against any
target with yara 4.5.0 and reports the rule names, tags, and
offsets that matched (verified on /bin/ls: 2 of 3 rules matched —
ELF magic at 0x0, a text rule at 0x1ae4e). Rules are
caller-supplied, like REA's guide says — no rules ship in the
repo, and matched bytes are never printed.

### ROM and firmware containers: bFLT, iNES, UF2

Three small header parsers, each verified on a hand-built valid
fixture: `scripts/bflt-mine.py` (bFLT revision, entry, segments,
relocations — rev 4 verified), `scripts/ines-mine.py` (iNES and
NES 2.0: mapper, PRG/CHR sizes, regions — mapper 1 classic and
NES 2.0 mapper 0 verified), `scripts/uf2-mine.py` (UF2 blocks,
families, regions, numbering — 2 RP2040 blocks verified).

### Playwright traces and build provenance

`scripts/playwright-mine.py` reads a Playwright trace ZIP —
trace events, actions (`page.goto`, `page.click`), network
requests by method, status, and host (verified on a hand-built
trace v10: 8 events, 3 requests). `scripts/provenance-mine.py`
reads an SLSA build attestation — builder, materials, subjects,
level (verified on a hand-built SLSA_LEVEL_3 attestation: 3
materials, 2 subjects).

### Apple crash logs and media headers

`scripts/ips-mine.py` parses an Apple IPS crash log — crash
class, threads, images, register names (verified on a
hand-built log: abort/SIGABRT, 3 threads, 3 images).
`scripts/media-mine.py` reads media headers: RIFF/WAV chunks
with duration (verified on a real .wav: 1.000 s) and Ogg pages
with CRC checks (verified on a hand-built OggS page: 1/1 CRC
valid). Bink 2 and Vulkan pipeline-cache headers are covered
too (verified on hand-built valid fixtures: Bink 2 revision `i`,
3 frames, 640×360, 29.970 fps, 1 audio track at 48 kHz;
Vulkan headerSize 32, vendorID `0x10de`, deviceID `0x2684`,
16-byte UUID).

### HarmonyOS bundles and kernel configs

`scripts/hap-mine.py` inventories a HarmonyOS .hap bundle —
package, version, module, abilities (verified on a synthetic
.hap: com.example.demoapp 1.1.0, 2 abilities).
`scripts/kernel-config-mine.py` counts a Linux kernel config —
options by value (y/m/n/not-set/string/number) and by prefix
(verified on a real Ubuntu 7.0.0-44-generic config: 11,163
options, 3,347 built-in, 6,708 modular).
`scripts/modinfo-mine.py` reads a real kernel module's
`.modinfo` — key/values in file order, `__versions` symbols,
signature trailer (verified on a real `e1000e.ko` from the
Ubuntu linux-modules .deb: 145 entries, 206 `__versions`,
every value cross-checked exactly against the system `modinfo`).

### LabVIEW RSRC containers

`scripts/labview-mine.py` reads a LabVIEW `.vi`/`.ctl`/`.llb`
RSRC container with no LabVIEW installed — the same approach
REA's guide uses: header (format version, file type, creator,
data/info ranges), the `vers` block decoded to its three digits,
and BDH*/FPH* heap presence (verified on a hand-built valid
fixture: format version 3, LabVIEW 21.0, BDH* + FPH* present, 3
blocks / 3 sections, one zlib-compressed diagram section decoded
to 104 bytes). It also scans a host file — a LabVIEW-built PE
carries its RSRC inside RT_RCDATA, and the miner finds the
container at its offset (verified at offset 4096).

### GPU code objects

`scripts/gpu-mine.py` inventories GPU targets and kernels with
no CUDA/ROCm tools — PTX text (`.version`, `.target`, `.entry`
kernels with param counts), standalone CUDA fatbins (container +
entry headers, compression declared), and ELF `.nv_fatbin`
sections (verified on hand-built fixtures: PTX 8.3, sm_80 +
sm_90, kernels `vec_add` and `scale`; fatbin with a PTX sm_90
object and a CUBIN sm_80 object). And SASS disassembly — which
REA's own doc puts outside its coverage — is now ours:
`scripts/sass-mine.py` inventories the `.text.*` SASS sections
of a cubin or fatbin in pure Python and disassembles them with
`nvdisasm` (or `cuobjdump -sass`) when one is present,
reporting per-function instruction counts and a mnemonic
histogram. Verified on a real sm_80 cubin built with ptxas from
a 5-line PTX kernel of our own: 1 kernel, 384 SASS bytes, 24
instructions (10 NOP, 4 IMAD, 3 MOV, 2 LDG). Without a decoder
it still reports the inventory and the exact install command.

### Signal recordings

`scripts/signal-mine.py` decodes a recorded signal with
caller-supplied sigrok-cli 0.7.2 (free, same version REA uses),
named by absolute path like REA does. With no file it
synthesizes a UART test recording and cross-checks the decode;
with a VCD it decodes it (verified: 7 bytes `RE-MINE` decoded
at 9600 8N1, MATCH). It never acquires samples or talks to
hardware — recordings only, like REA.

### Node SEA, Deno, and Bun standalones

Three container readers for compiled JavaScript standalones,
each verified on a real binary built from a hello-world source
with the free runtime: `scripts/sea-mine.py` finds the Node SEA
blob via the `.note.node.sea` ELF section (verified: blob at
offset 150,690,092, 260 bytes, 2 embedded assets, fuse flags);
`scripts/deno-mine.py` reads the Deno `.note.sui` section
(verified: 1,575-byte description, entrypoint `hello.ts`, 1 VFS
file of 50 bytes); `scripts/bun-mine.py` reads the `.bun`
section (verified: 217-byte section, 1 module-table record,
entry `/$bunfs/root/hello-bun`). `quick-mine.py` runs all three
opportunistically on any ELF file — they exit non-zero when
their blob is absent, so a plain ELF costs nothing.

### NTFS volumes

`scripts/ntfs-mine.py` parses an NTFS volume image or a raw
acquired `$MFT` stream with pure stdlib: boot sector → `$MFT`
record 0 → `$DATA` runs → FILE records with USA fixup
verification (verified on a real 16 MiB `mkntfs` image with 3
files written by `ntfscp`: 67 records scanned, all three files
found with exact sizes — `hello.txt` 17 B, `readme.md` 60 B,
`blob.bin` 4,096 B). Filenames and sizes only, never contents.
One quirk, documented in the code: `ntfscp` writes `$FILE_NAME`
real-size 0, so the authoritative size comes from the unnamed
`$DATA` attribute.

### WeChat mini-programs

`scripts/wxapkg-mine.py` inventories a `.wxapkg` package: V1
header, both index-length conventions, member names/offsets/
sizes, coverage accounting (verified on hand-built valid
fixtures: 3 members, coverage complete 119/119 in both
conventions; encrypted `V1MMWX` detected, never decrypted).

### JEB, Hopper, and Rizin — the engines, REA's way

REA does not ship these engines either — it drives your own
licensed copy or reads the format. This repo does the same.
`scripts/jeb-mine.py` probes a caller-started JEB MCP server
(`REA_JEB_MCP_URL`) and reports the advertised tools (verified
against a mock MCP server: 4 tools advertised; absent JEB
reports cleanly, exit 0). `scripts/hopper-mine.py` inventories
a Hopper disassembly text export — procedures, instructions,
symbols (verified on a synthetic export: 2 procedures, 10
instructions) — and reports the bring-your-own route when
Hopper is absent. Correction to our own earlier note: Hopper
is NOT macOS-only — REA's installer supports macOS 12+ **and**
x86_64 Linux (Ubuntu 24.04+); the free demo is on
hopperapp.com, and this VM could not fetch it (the site blocks
direct downloads), so the driver is verified on the absent
path + a synthetic export, not on real Hopper.
`scripts/rizin-mine.py` runs the free Rizin 0.9.1 (installed
from the upstream release — Rizin is in no Ubuntu/Debian repo)
headless on a binary (verified on /bin/ls: 318 functions vs
Ghidra's 412, same order of magnitude). `quick-mine.py --deep`
adds the Rizin inventory to any ELF triage.

### RL environments

REA's RL support is a workflow, not a miner — capture →
bundle → serve (`environment-build` / `export` / `serve`) —
and `docs/rl-environments.md` documents the same workflow for
this repo: recording rules, build-report fields, bundle
contents, replay-vs-state, and the own-test-instances-only
boundary. The one validatable artifact, the environment
manifest, has a validator: `scripts/rl-env-mine.py` (verified:
a valid 3-tool manifest passes; an invalid one fails with all
9 expected errors).

### What it cannot do (honest limits)

Dart code recovery — no AOT decompiler exists for anyone, REA
included; only sections, headers, and the string pool.
Hopper, IDA, and JEB themselves — paid commercial tools
(Hopper runs on macOS 12+ and x86_64 Linux, not macOS-only);
Ghidra covers their class for free, and `scripts/jeb-mine.py`,
`scripts/hopper-mine.py`, and `scripts/ida-mine.py` drive your
own licensed copy or your own export. And the permanent
boundary: no DRM, licence, or anti-cheat bypass, no modded
builds, no one else's backend.

## Try it in 60 seconds

![Terminal demo — quick-mine on /bin/ls, then the parity check.](assets/demo.svg)

```bash
sh install.sh                    # verifies the checkout
python3 scripts/quick-mine.py /bin/ls
# -> reports/ls-<date>.md: what it is, what to mine next
```

One command, one report. That is the whole day-to-day workflow: drop a
file on `quick-mine`, read the report, open the interesting spots
yourself.

New here? Start with the 10-minute tutorial: `docs/first-mine.md`.
Keep the one-pager beside you: `docs/cheatsheet.md`.

## Quickstart

```bash
git clone https://github.com/reverseanything/REAnything.git
cd REAnything

# Or install it with pip (see docs/pypi.md):
bash tools/make-pypi-layout.sh
pip install .
reanything quick-mine <file>

# 1. Pick your platform in docs/platforms.md, then mine it:
#    Android:
python3 scripts/decompile.py reference.apk --out decompiled
#    Anything (binary, package, firmware image):
python3 scripts/static-mine.py target.bin --keywords login,session,export
#    See the plan without running anything:
python3 scripts/decompile.py reference.apk --dry-run

# 2. Mine in waves (see docs/method.md), filling in the templates:
#    templates/mining-wave.md  — per-wave findings, evidence-tagged
#    templates/gap-map.md      — ranked gap list
#    templates/re-report.md    — per-target report

# 3. Build wave by wave, original code only, then verify on a real device.
```

### Prerequisites

- Python 3.8+, `file` and `strings` (binutils) for `static-mine.py`
- For Android: JDK 17+ (`--java-home` or `$JAVA_HOME`) and JADX — on
  your `PATH`, at `./tools/jadx/bin/jadx`, or pass `--jadx`
- `aapt2` (Android SDK build-tools) for Android manifest/resources mining
- For the parallel REA track: Node.js 24+ and `rea` — see below

## What is in this repo

| Path | What it is |
|---|---|
| `scripts/quick-mine.py` | One-command triage for any file: detect, mine, write a dated report. |
| `scripts/decompile.py` | Batch JADX decompiler (Android): APKs/bundles in, Java sources out. Resumable, smallest-first, jadx exit-code aware. |
| `scripts/static-mine.py` | Generic static miner (any binary): file type, size, hash, string stats, keyword-group hit counts. Counts only — never dumps verbatim strings. |
| `scripts/ipa-mine.py` | iOS IPA miner: Info.plist, bundle inventory, Mach-O check, keyword counts. REA has no iOS target — this is the fill. |
| `scripts/verify-apk-integrity.py` | APK tamper detection: signature schemes, signer cert SHA-256, expected-cert comparison. |
| `scripts/diff-apk.py` | Diff two APK versions: added/removed/changed files, size deltas, signer comparison. |
| `scripts/diff-bin.py` | Diff two versions of any binary: size, entropy, string-pool delta (counts only). |
| `scripts/pe-mine.py` | Windows PE miner: machine, sections, import DLL names. |
| `scripts/macho-mine.py` | macOS Mach-O miner: CPU, file type, load commands, linked dylibs, LC_FUNCTION_STARTS + LC_DATA_IN_CODE. |
| `scripts/js-mine.py` | JavaScript bundle miner: lines, minification signal, import/export/require counts. |
| `scripts/pyc-mine.py` | Python bytecode miner: code-object tree, definitions, imports. |
| `scripts/archive-mine.py` | Container inventory: zip, tar, deb, ar members and sizes. |
| `scripts/wasm-mine.py` | WebAssembly miner: sections, imports, exports, function counts. |
| `scripts/godot-mine.py` | Godot PCK miner: pack version, resource inventory by extension. |
| `scripts/fw-mine.py` | Firmware triage: magic detection (uImage, SquashFS, bootimg, ...), entropy, strings. |
| `scripts/dotnet-mine.py` | .NET assembly miner: metadata streams and table row counts. |
| `scripts/mcp-server.py` | All 74 miners as MCP tools (stdio JSON-RPC) for any MCP client. |
| `scripts/native-mine.py` | Deep ELF inventory: header, sections, symbols, libraries, hardening flags. |
| `scripts/disasm-mine.py` | Instruction analysis with Capstone: histogram, calls, branches, syscalls. |
| `scripts/ghidra-mine.py` | Deep native analysis with Ghidra headless: function inventory + decompile. |
| `scripts/frida-mine.py` | Runtime inventory with Frida 17: loaded modules, exports (enumerate only). |
| `scripts/il2cpp-mine.py` | IL2CPP metadata inventory: version, methods, types, assemblies. |
| `scripts/electron-mine.py` | Electron asar inventory: files, sizes, extension counts. |
| `scripts/dart-mine.py` | Flutter/Dart triage: markers, Dart VM version. |
| `scripts/cil-mine.py` | .NET CIL opcode inventory: method bodies decoded, histogram. |
| `scripts/csharp-mine.py` | Real C# decompilation with ILSpy: types, methods, lines. |
| `scripts/wasm-decomp.py` | WebAssembly decompilation with wabt: functions, lines. |
| `scripts/fw-carve.py` | Firmware carving with binwalk: signatures, carved files. |
| `scripts/evm-mine.py` | EVM bytecode decompilation with Heimdall: functions, lines. |
| `scripts/godot-decomp.py` | GDScript decompilation with GDRE Tools: functions, lines. |
| `scripts/ida-mine.py` | Function inventory from an IDA Pro .asm export (bring-your-own IDA). |
| `scripts/godot-recover.py` | Full Godot project recovery with GDRE Tools: files, scripts. |
| `scripts/aab-mine.py` | Android App Bundle inventory: package, version, modules, dex, ABIs. |
| `scripts/har-mine.py` | HTTP Archive inventory: hosts, methods, statuses, slowest request. |
| `scripts/pcap-mine.py` | Packet capture inventory: protocols, endpoints, QUIC long headers (no tshark needed). |
| `scripts/model-mine.py` | AI model artifact inventory: tensors, dtypes, parameters. |
| `scripts/unity-mine.py` | Unity AssetBundle inventory with UnityPy: objects by type; native UnityFS read with block decompression + member reads. |
| `scripts/go-mine.py` | Go binary buildinfo: Go version, main module, dependencies, build settings. |
| `scripts/rust-mine.py` | Rust binary inventory: rustc version from .comment, .rustc crate hash. |
| `scripts/beam-mine.py` | Erlang BEAM inventory: chunks, atoms, exports, imports. |
| `scripts/sqlite-mine.py` | SQLite database inventory: tables, columns, row counts (never contents). |
| `scripts/sbom-mine.py` | CycloneDX SBOM inventory: components by type and ecosystem, licenses. |
| `scripts/maven-mine.py` | Maven metadata/POM inventory: coordinates, versions, dependencies. |
| `scripts/uimage-mine.py` | uImage (U-Boot) header facts: OS, arch, type, compression, addresses. |
| `scripts/elf-notes-mine.py` | ELF notes, debug-link, unwind: build ID, ABI tags, .eh_frame. |
| `scripts/pe-overlay-mine.py` | PE overlay: bytes after the last section, size + fingerprint. |
| `scripts/yara-mine.py` | YARA rule matches: rule names, tags, offsets (rules are caller-supplied). |
| `scripts/bflt-mine.py` | bFLT executable header: revision, entry, segments, relocations. |
| `scripts/ines-mine.py` | iNES / NES 2.0 ROM header: mapper, PRG/CHR sizes, regions. |
| `scripts/uf2-mine.py` | UF2 container inventory: blocks, families, regions, numbering. |
| `scripts/playwright-mine.py` | Playwright trace inventory: events, actions, network requests. |
| `scripts/provenance-mine.py` | SLSA build provenance: builder, materials, subjects, level. |
| `scripts/ips-mine.py` | Apple IPS crash log: crash class, threads, images, registers. |
| `scripts/media-mine.py` | Media asset headers: RIFF/WAV chunks, Ogg pages, Bink 2 video, Vulkan pipeline cache. |
| `scripts/hap-mine.py` | HarmonyOS .hap bundle inventory: package, version, abilities. |
| `scripts/kernel-config-mine.py` | Kernel build config: CONFIG_ counts by value and prefix. |
| `scripts/modinfo-mine.py` | Kernel module inventory: .modinfo key/values, __versions, signature trailer. |
| `scripts/labview-mine.py` | LabVIEW RSRC container: header, version, BDH/FPH heaps, sections; PE-scan fallback for LabVIEW-built PEs. |
| `scripts/deb-mine.py` | Debian .deb package inventory: ar members, control fields, relationships, md5sums cross-check, data entries. |
| `scripts/esp-nvs-mine.py` | ESP-IDF NVS partition decoder: pages, namespaces, live entries (read-only). |
| `scripts/oci-mine.py` | OCI image-layout directory reader: indexes, images, configs, layers with digest checks (no decompression, no registry). |
| `scripts/vsix-mine.py` | VS Code .vsix package reader: identity from both manifests, activation events, contributes, contents. |
| `scripts/gpu-mine.py` | GPU code objects: PTX kernels, CUDA fatbin entries, ELF .nv_fatbin sections. |
| `scripts/sass-mine.py` | SASS disassembly for CUDA cubins/fatbins: section inventory, kernels, per-function instruction counts + mnemonic histogram (nvdisasm/cuobjdump BYO decode; REA has no SASS). |
| `scripts/wxapkg-mine.py` | WeChat mini-program package inventory: members, offsets, sizes, encryption. |
| `scripts/signal-mine.py` | Signal recording decode: sigrok UART decode of a VCD file. |
| `scripts/rizin-mine.py` | Rizin function inventory: functions, sizes, cross-check vs Ghidra count. |
| `scripts/jeb-mine.py` | JEB client probe: drives a caller-started JEB MCP server (BYO licence). |
| `scripts/hopper-mine.py` | Hopper export inventory: procedures, instructions, symbols (BYO Hopper). |
| `scripts/ntfs-mine.py` | NTFS volume inventory: $MFT records, filenames, sizes (never contents). |
| `scripts/sea-mine.py` | Node SEA standalone inventory: embedded blob, assets, fuse flags. |
| `scripts/deno-mine.py` | Deno compile standalone inventory: SUI note, entrypoint, VFS files. |
| `scripts/bun-mine.py` | Bun --compile standalone inventory: .bun section, module table, entry. |
| `scripts/rl-env-mine.py` | RL environment manifest validator: tools, records, template rules. |
| `scripts/check-parity.py` | Self-audit: proves `docs/rea-coverage.md` mentions every live REA command. Run after every REA upgrade. |
| `scripts/make-demo-svg.py` | Regenerate the README demo terminal (`assets/demo.svg`) from a real quick-mine run. |
| `docs/first-mine.md` | 10-minute tutorial: three real targets, real expected outputs. |
| `docs/cheatsheet.md` | One-page command reference. |
| `docs/live-intercept.md` | Live API interception workflow (mitmproxy) for your own traffic only. |
| `docs/safe-edge.md` | The safe edge near DRM, modded builds, and other people's backends — what you CAN do, and what stays out. |
| `docs/seo.md` | How this repo ranks next to REA: About description, topics, ranking keywords. |
| `docs/faq.md` | Common questions: legality, REA vs REAnything, adding a platform. |
| `docs/roadmap.md` | What is next (0.14.0, 1.0.0) and what stays out of scope. |
| `docs/deep-analysis.md` | The deep tier: Ghidra, Capstone, Frida — setup notes and lessons. |
| `docs/byo-engines.md` | Your options: Hopper/IDA (bring-your-own), Dart (no tool exists). |
| `AGENTS.md` | Instructions for AI agents using this repo. |
| `method.json` | Machine-readable manifest of every script, doc, and boundary. |
| `templates/ai-analysis-prompt.md` | Copy-paste prompt: analyse any mining report with any AI, inside the same boundaries. |
| `install.sh` | One-command setup + verification. |
| `.github/workflows/verify.yml` | CI: every script runs on every push; parity map must stay complete. |
| `docs/method.md` | The full method: waves, evidence tags, mining steps, gap ranking, report structure. |
| `docs/platforms.md` | Platform matrix: Android, iOS, macOS, Windows, Linux, web, Electron/JS, .NET, Unity, Godot, ROMs, firmware, APIs, models, contracts — format, extract, REA coverage, tools. |
| `docs/rea-gaps.md` | Honest inventory of what REA 7.0.0 does not cover (checked 2026-11-30) and how this method fills each gap. |
| `docs/rea-coverage.md` | Parity map: every REA capability area mapped to this repo's cover, so nothing REA does is left out. |
| `examples/ls-walkthrough.md` | Worked example: the full method on `/bin/ls`, real output, end to end. |
| `examples/real-app-walkthrough.md` | Worked example: the full method on a real 25 MB Android app — triage, keyword mine, version diff, conclusions. |
| `assets/logo.webp` | Project logo. |
| `assets/social-preview.webp` | Social preview banner. |
| `assets/demo.svg` | README demo terminal, generated from a real run (`scripts/make-demo-svg.py`). |
| `templates/mining-wave.md` | Blank per-wave mining sheet. |
| `templates/gap-map.md` | Blank ranked gap list. |
| `templates/re-report.md` | Blank per-target reverse-engineering report. |
| `LICENSE` | MIT. |

## What is NOT in this repo (on purpose)

- No decompiled output. `decompiled/` is git-ignored; it is large and it
  contains someone else's code.
- No reference binaries, packages, or target-specific findings. Your
  targets stay yours.
- No credentials, keys, or account details of any kind.

## Parallel track: REA

This method pairs with [REA](https://github.com/morluto/rea) run in
parallel: REA's CLI/MCP analysis and this repo's mining cross-check each
other. Neither replaces the other — and REA itself has gaps
(`docs/rea-gaps.md`): no iOS target, no C# decompilation, no Dart code
recovery, no IL2CPP method bodies, no live-intercept workflow. This method
fills those gaps with bring-your-own tools and honest limit notes. REA is
a separate project (MIT) — install it from its own repo, not from here.

## REA vs REAnything

| | REA | REAnything |
|---|---|---|
| Commands / areas | 219 commands, all mapped in `docs/rea-coverage.md` | parity map + self-check (`scripts/check-parity.py`, 219/219) |
| iOS IPA target | none (only Mach-O/plist fragments) | `scripts/ipa-mine.py` |
| .NET decompile | metadata + CIL only | `scripts/dotnet-mine.py` + `scripts/cil-mine.py` + **`scripts/csharp-mine.py` (real C# via ILSpy) — ahead of REA** |
| EVM decompile | dispatch selectors only | **`scripts/evm-mine.py` (Heimdall: full Solidity) — ahead of REA** |
| WASM decompile | structure only | **`scripts/wasm-decomp.py` (wabt: readable code) — ahead of REA** |
| Firmware carving | structure only | **`scripts/fw-carve.py` (binwalk: real extraction) — ahead of REA** |
| Godot scripts | PCK inventory only | **`scripts/godot-decomp.py` (GDRE: real script recovery) — ahead of REA** |
| Godot projects | PCK inventory only | **`scripts/godot-recover.py` (GDRE: full project recovery) — ahead of REA** |
| Unity assets | inventory only | **`scripts/unity-mine.py` (UnityPy: objects by type + native UnityFS read: LZMA/LZ4/LZ4HC decode, member reads) — ahead of REA** |
| AAB bundles | APK only | **`scripts/aab-mine.py` (protobuf manifest reader) — ahead of REA** |
| Network evidence | recorded HAR/SAZ/pcap only | **`scripts/har-mine.py` + `scripts/pcap-mine.py` (pure Python, no tshark; QUIC long-header inventory) — ahead of REA** |
| AI model artifacts | inventory only | **`scripts/model-mine.py` (safetensors + GGUF) — ahead of REA** |
| Go binaries | modules, versions | `scripts/go-mine.py` (buildinfo, pure Python, no Go needed) — covered |
| Rust binaries | crates, versions | `scripts/rust-mine.py` (.comment rustc version, readelf) — covered |
| Erlang BEAM | atoms, exports, imports | `scripts/beam-mine.py` (chunk parser, pure Python) — covered |
| SQLite databases | tables, columns, rows | `scripts/sqlite-mine.py` (stdlib only, never contents) — covered |
| SBOM (CycloneDX) | component inventory | `scripts/sbom-mine.py` (components, licenses, edges) — covered |
| Maven / Gradle metadata | coordinates, deps | `scripts/maven-mine.py` (metadata.xml + pom.xml) — covered |
| uImage / firmware headers | regions, facts | `scripts/uimage-mine.py` (64-byte header) — covered |
| ELF notes / unwind | notes, debug-link | `scripts/elf-notes-mine.py` (build ID, .eh_frame) — covered |
| PE overlay | overlay bytes | `scripts/pe-overlay-mine.py` (size + fingerprint) — covered |
| YARA matches | matching rules, tags, offsets | `scripts/yara-mine.py` (yara 4.5.0, rules caller-supplied) — covered |
| bFLT / iNES / UF2 headers | headers, members, ranges | `scripts/bflt-mine.py` + `scripts/ines-mine.py` + `scripts/uf2-mine.py` — covered |
| Playwright traces | endpoints, traces, events | `scripts/playwright-mine.py` (events, actions, network) — covered |
| Build provenance (SLSA) | builder, materials, subjects | `scripts/provenance-mine.py` (SLSA_LEVEL_3 verified) — covered |
| Apple IPS crashes | threads, images, registers | `scripts/ips-mine.py` (crash class, threads, images) — covered |
| Media asset headers | Ogg/RIFF/Bink headers | `scripts/media-mine.py` (RIFF/WAV + Ogg + Bink 2 + Vulkan pipeline cache) — covered |
| HarmonyOS .hap | package identification, inventory | `scripts/hap-mine.py` (package, version, abilities) — covered |
| Kernel build config | config keys | `scripts/kernel-config-mine.py` (11,163 options on a real config) — covered |
| Kernel module .modinfo | .modinfo keys, __versions | `scripts/modinfo-mine.py` (145 entries on real e1000e.ko, cross-checked vs system modinfo) — covered |
| Rizin / Cutter engines | engine-backed pseudocode | `scripts/rizin-mine.py` (free Rizin 0.9.1 from upstream, 318 functions on /bin/ls) — covered; Cutter is the Rizin GUI, same engine |
| Hopper / IDA | Hopper / Ghidra / IDA engines | `scripts/hopper-mine.py` (own Hopper export; Hopper runs on macOS 12+ **and** x86_64 Linux, not macOS-only) + `scripts/ida-mine.py` (own IDA export) — covered as BYO drivers, same as REA |
| Dart code recovery | sections/headers/string pool only | `scripts/dart-mine.py` (Flutter detection + markers) — same level, no code recovery claimed |
| IL2CPP method bodies | metadata only | `scripts/il2cpp-mine.py` (metadata counts) + native analysis of libil2cpp.so (`native-mine`, `disasm-mine`, `ghidra-mine`) |
| Live API intercept | recorded captures only | `docs/live-intercept.md` (mitmproxy, your traffic only) |
| Deep native analysis | Hopper / Ghidra / IDA engines | `scripts/ghidra-mine.py` (Ghidra headless, free) + `scripts/native-mine.py` + `scripts/disasm-mine.py` — see `docs/deep-analysis.md` |
| Runtime (Frida) | `instrument-with-frida` | `scripts/frida-mine.py` (Frida 17, enumerate only) |
| Electron apps | `analyze-javascript-application` | `scripts/electron-mine.py` (asar inventory) + `scripts/js-mine.py` |
| One-command triage | — | `scripts/quick-mine.py` |
| APK tamper detection | signature inspection only | `scripts/verify-apk-integrity.py` (expected-cert comparison) |
| LabVIEW RSRC | container header, version, blocks | `scripts/labview-mine.py` (RSRC header, vers 21.0, BDH/FPH heaps — no LabVIEW installed; PE-scan fallback finds the container inside a LabVIEW-built PE) — covered |
| Debian packages | ar + control + data inventory | `scripts/deb-mine.py` (verified on the real 7zip 23.01 .deb: 31 data entries, md5sums 19/19) — covered |
| ESP-IDF NVS | partition decode | `scripts/esp-nvs-mine.py` (pure Python; seeded CRC32; verified on a hand-built fixture: 6 entries, all CRCs valid) — covered |
| OCI image layouts | layout + index + config + layers | `scripts/oci-mine.py` (pure Python; no decompression, no registry; digest checks verified on a hand-built layout) — covered |
| VS Code packages | both manifests + contents | `scripts/vsix-mine.py` (pure Python; identity disagreements listed; verified on a hand-built fixture) — covered |
| GPU code objects | CUDA/HIP targets, kernels | `scripts/gpu-mine.py` (PTX + fatbin + ELF sections, no CUDA toolkit) — covered |
| SASS disassembly | none — REA's own doc excludes it | `scripts/sass-mine.py` (SASS section inventory in pure Python + decode via nvdisasm/cuobjdump; verified on a real sm_80 cubin: 1 kernel, 24 instructions) — **ahead of REA** |
| Mach-O function starts | ULEB128 starts + data-in-code | `scripts/macho-mine.py` (4 starts + 2 data entries on a hand-built ARM64 fixture; paging/coverage counters not implemented) — covered |
| WeChat mini-program | package inventory | `scripts/wxapkg-mine.py` (V1 header, both index conventions, encrypted detection) — covered |
| NTFS volumes | $MFT inventory | `scripts/ntfs-mine.py` (real mkntfs image: 67 records, 3 files exact) — covered |
| Node SEA / Deno / Bun | standalone containers | `scripts/sea-mine.py` + `scripts/deno-mine.py` + `scripts/bun-mine.py` (real built standalones) — covered |
| Signal recordings | decoder annotations | `scripts/signal-mine.py` (sigrok-cli 0.7.2, UART decode verified) — covered |
| RL environments | recorded session → env | `docs/rl-environments.md` (workflow) + `scripts/rl-env-mine.py` (manifest validator) — covered |
| JEB client | engine-backed pseudocode | `scripts/jeb-mine.py` (drives caller-started JEB MCP, same as REA) — covered as BYO driver |
| AI-agent ready | MCP server | `AGENTS.md` + `method.json` + `templates/ai-analysis-prompt.md` + MCP server (`scripts/mcp-server.py`, 74 tools) |
| DRM / mods / backends | refuses (DISCLAIMER.md) | refuses too — safe edge in `docs/safe-edge.md` |

Same target through both tools, side by side:
`examples/rea-vs-us.md` (REA evidence records vs our one-command
report on `/bin/ls`).

### Use it from your AI agent (MCP)

REA's pitch is "one MCP for reverse engineering" — this repo matches
it. Register the server in your MCP client (stdio, no dependencies
beyond Python):

```json
{
  "mcpServers": {
    "REAnything": {
      "command": "python3",
      "args": ["/absolute/path/to/REAnything/scripts/mcp-server.py"]
    }
  }
}
```

74 tools, grouped by area — `quick_mine`, `static_mine`,
`decompile`, `ipa_mine`, `pe_mine`, `macho_mine`, `js_mine`,
`pyc_mine`, `wasm_mine`, `archive_mine`, `godot_mine`,
`godot_decomp`, `godot_recover`, `fw_mine`, `fw_carve`,
`dotnet_mine`, `cil_mine`, `csharp_mine`, `diff_bin`, `diff_apk`,
`verify_apk_integrity`, `check_parity`, `native_mine`,
`disasm_mine`, `ghidra_mine`, `frida_mine`, `il2cpp_mine`,
`electron_mine`, `dart_mine`, `wasm_decomp`, `evm_mine`,
`ida_mine`, `aab_mine`, `har_mine`, `pcap_mine`, `model_mine`,
`unity_mine`, `go_mine`, `rust_mine`, `beam_mine`, `sqlite_mine`,
`sbom_mine`, `maven_mine`, `uimage_mine`, `elf_notes_mine`,
`pe_overlay_mine`, `yara_mine`, `bflt_mine`, `ines_mine`,
`uf2_mine`, `playwright_mine`, `provenance_mine`, `ips_mine`,
`media_mine`, `hap_mine`, `kernel_config_mine`, `modinfo_mine`, `labview_mine`,
`deb_mine`, `esp_nvs_mine`, `oci_mine`, `vsix_mine`,
`gpu_mine`, `wxapkg_mine`, `signal_mine`, `rizin_mine`,
`jeb_mine`, `hopper_mine`, `ntfs_mine`, `sea_mine`, `deno_mine`,
`bun_mine`, `rl_env_mine`. Local-only, like
REA — it runs the miners on paths the client supplies.

## Rules (non-negotiable)

1. **Behaviour research only.** Study how a feature behaves and how it is
   structured. Never copy code, verbatim strings, icons, images, or
   branding into your own app.
2. **Tag every finding** with its evidence (`[DEC-TARGET]`, `[LAYOUT]`,
   `[STRINGS]`, `[ASSET]`, `[WEB]`, `[INFERRED]`). An untagged claim is a
   guess, not a finding.
3. **Unknowns stay unknown.** If evidence cannot settle something, write
   UNKNOWN — never "absent".
4. **Paraphrase, never quote.** String-pool findings are paraphrased
   patterns, never verbatim text.
5. **Verify on a real device.** Disk evidence, simulated evidence, and
   real-device evidence are separate tiers. Nothing is called ready until
   a real device says so.
6. **Out of scope, always:** DRM / licence bypass, modded or re-signed
   builds as reference, backends you don't own, credentials found in a
   target.

## License

MIT — see `LICENSE`.
