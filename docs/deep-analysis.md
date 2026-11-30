# Deep analysis — the working answer to Hopper / IDA

REA's native engines are Hopper, Ghidra, and IDA. Hopper is macOS-only
and commercial; IDA is commercial. Ghidra is free, open-source, and
does the same job — disassembly plus decompilation — so this repo
answers the native gap with Ghidra, not with a copy of either
commercial tool.

## The tiers (shallow to deep)

| Tier | Tool | What it gives |
|---|---|---|
| Triage | `scripts/static-mine.py`, `scripts/quick-mine.py` | size, hash, entropy, string counts |
| Symbols | `scripts/native-mine.py` (binutils `readelf`) | header, sections, symbols, libraries, hardening flags |
| Instructions | `scripts/disasm-mine.py` (Capstone) | instruction histogram, calls, branches, syscalls |
| Decompilation | `scripts/ghidra-mine.py` (Ghidra headless) | function inventory + decompiled signature of the largest function |
| Runtime | `scripts/frida-mine.py` (Frida 17) | loaded modules, exports — enumerate only |

## Durable installs (VM replacements wipe system installs)

A VM replacement wipes everything installed system-wide (apt
packages, system pip). The repo's tools must live under `~`
(which survives) or be reinstalled. What survives: Ghidra,
heimdall, GDRE, Godot headless, wabt's static release, the .NET
SDK, and the Python venv — all under `~/workspace` or `~/.dotnet`.
What does NOT survive: `apt install binwalk wabt`, `pip install
--break-system-packages` (capstone, frida, UnityPy, scapy).

The deep-tier Python tools (UnityPy, scapy, capstone, frida)
live in a venv at `~/workspace/app-venture/tools/venv`; the
miners that need them (`unity-mine.py`, `disasm-mine.py`,
`frida-mine.py`) fall back to that venv's site-packages when no
system install is present. Recreate it with:

    python3 -m venv ~/workspace/app-venture/tools/venv
    ~/workspace/app-venture/tools/venv/bin/pip install UnityPy scapy capstone frida

binwalk stays apt-only: its PyPI package is broken, and v2.3.4
needs the `imp` module that Python 3.12 removed. After a VM
replacement, run `apt update && apt install binwalk` again. On
Python 3.12 the Debian package also needs a minimal `imp` shim
(`/usr/lib/python3/dist-packages/imp.py`, `load_source` via
importlib) — binwalk only uses `imp.load_source` in three places,
so the shim is enough. If apt's lists are stale, the .debs can
be fetched directly from the Debian pool
(`binwalk_2.3.4+dfsg1-1_all.deb` + `python3-binwalk_2.3.4+dfsg1-1_all.deb`)
and installed with `dpkg -i`.

## Unity bundle builder notes

`examples/make-test-unity-bundle.py` hand-assembles a UnityFS v7
bundle. Each lesson below cost a failed load:
- The bundle header and blocks info are BIG-endian (UnityPy's
  EndianBinaryReader defaults to ">").
- The serialized file header is BIG-endian too; the endian byte
  after it switches the body to little-endian.
- ObjectReader.align_stream() aligns to 4, not 8 — the path_id
  must sit at a 4-aligned offset.
- Files under 128 bytes are classified ResourceFile by UnityPy's
  check_file_type, so the test script text is long enough to push
  the serialized file past 128 bytes.
- ArchiveFlags (new): BlocksInfoAtTheEnd is 0x80, not 0x40.

## Go buildinfo format notes

The layout comes from Go's own `debug/buildinfo` source (Go 1.27),
not from guessing: a 32-byte header — magic `\xff Go buildinf:`
(14 bytes), pointer size at [14], flags at [15] — bit 0 is the
endianness, bit 1 (0x2) is the inline format. Go >= 1.18 writes
the version and modinfo strings inline after the header, each
varint-length-prefixed; the modinfo string carries 16-byte
sentinels (infoStart/infoEnd) that are stripped before parsing.
Pre-1.18 binaries store pointers in the header instead — the
miner reports that and stops. The blob is found by a raw magic
scan, so the miner works on ELF, PE, and Mach-O alike and needs
no Go toolchain. Ground truth for verification: `go version -m`.

## Rust and BEAM notes

Rust leaves its toolchain version in the ELF `.comment` section
(`rustc version 1.83.0-nightly (adf8d168a 2024-09-08)` — verified
on a real ripgrep 14.1.1 musl build). The `.rustc` section holds
an 8-byte crate hash when present; a stripped static build has
no `.rustc` section, only the `.comment` line. A BEAM file is a
FOR1 container: big-endian chunk headers, Atom (count + 1-byte
length + bytes), ExpT/ImpT (u32 triples), StrT, LitT (zlib),
Code (info size + opcode max + labels + functions). The test
`.beam` is hand-built chunk by chunk — chunk-valid, not
VM-loadable (a real BEAM VM would need valid labels and code).

## Specialist miners (0.11.0) notes

- SQLite: the header is exactly `SQLite format 3\x00` (16 bytes);
  the miner opens read-only and reports schema + row counts only.
  A real database is built with the stdlib `sqlite3` module.
- CycloneDX: the SBOM is JSON with `bomFormat == "CycloneDX"`;
  the miner counts components by type and by purl ecosystem.
- Maven: real POMs carry the namespace
  `{http://maven.apache.org/POM/4.0.0}project` — strip namespaces
  before matching tags, or a real pom.xml fails to parse (caught
  live on commons-lang3 3.14.0).
- uImage: a proper header is 64 bytes — magic 0x27051956, then
  OS/arch/type/compression bytes and load/entry addresses. A
  header with only the magic and zeros parses but reports
  "Invalid" everywhere; the test image now carries a real Linux /
  ARM / Kernel / gzip header.
- PE overlay: the last section's file offset + raw size is the
  file end when there is no overlay (verified on a real
  ffmpeg.exe: 12 sections, overlay 0 bytes).

## Specialist miners (0.12.0) notes

- YARA: yara 4.5.0 installs from apt on Ubuntu 24.04 (unlike
  rizin — see below). Rules are caller-supplied, like REA's
  guide; matched bytes are parsed out and discarded. One live
  catch: yara 4.5.0 does not print the `ymN:` namespace token in
  match lines, so a regex that expects it swallows the `[tags]`
  bracket — the trailing token must be optional.
- bFLT: 64-byte big-endian header (Linux `flat.h`), rev 4,
  reloc table of u32 offsets after the data segment.
- iNES: magic `NES\x1a`, then PRG/CHR sizes in 16 KiB / 8 KiB
  units; NES 2.0 is flags byte 7 == 0x08 with the mapper in
  bits 4-7 of bytes 6-8 and exponent-multiplier sizes.
- UF2: 512-byte little-endian blocks, three magics
  (0x0A324655, 0x9E5D5157, 0xAB16F82F), family IDs per the
  UF2 family table (RP2040 is 0xe48bff56).
- Playwright trace: a ZIP with `trace.trace` (v10: first line
  is the numeric version + context-options JSON) and
  `trace.network` (one JSON object per line).
- SLSA provenance: an in-toto Statement (`_type`
  `https://in-toto.io/Statement/v1`) with predicate type
  `https://slsa.dev/provenance/v1`; v0.2 uses `materials` too.
- IPS: a crash log is JSON with `bug_type` "309" (stackshots
  are "288" and are not parsed); threads, images, and the
  faulting thread's register names are the evidence.
- RIFF/WAV: `RIFF` + size + `WAVE`, then `fmt ` and `data`
  chunks; Ogg: `OggS` pages, CRC-32 with poly 0x04C11DB7,
  verified with the CRC field zeroed.
- .hap: a ZIP with a root `config.json` (bundle name, version,
  module, abilities) — the same zip+manifest shape as IPA.
- Kernel config: from the `linux-buildinfo` .deb
  (`/usr/lib/linux/<version>/config`) — the `linux-image`
  .deb ships only vmlinuz, no config. `/proc/config.gz` is a
  different, smaller config (the VM's own kernel).
- Rizin is NOT in Debian main at all (trixie/bookworm/sid
  package indexes checked 2026-11-29) — BYO from rizin.re.

## Ghidra setup

```bash
# Download Ghidra 10.4 (JDK 17) into ~/workspace/app-venture/tools/
# (the repo never bundles it — 370 MB, NSA's release, not ours)
export GHIDRA_HOME=~/workspace/app-venture/tools/ghidra_10.4_PUBLIC
export JAVA_HOME=/path/to/jdk-17   # Ghidra 10.4 needs JDK 17+
python3 scripts/ghidra-mine.py /bin/ls
```

Notes from getting it running here:

- `analyzeHeadless` needs `JAVA_HOME` set — without it, "Java runtime
  not found" even when a JDK exists on disk.
- `analyzeHeadless` needs the project directory to exist before it
  runs; the wrapper creates it.
- First run on `/bin/ls` takes ~60-70 seconds (JVM start + analysis);
  412 functions found, largest decompiled to 1,267 lines of C.
- The GhidraScript (`scripts/ghidra/DumpFunctions.py`) must be ASCII:
  Ghidra runs scripts under Jython 2.7, which rejects non-ASCII
  without an encoding declaration. It also skips blank lines and
  `/* WARNING ... */` comments when picking the decompiled signature.

## Capstone and Frida setup

```bash
pip install --break-system-packages capstone frida-tools
```

Notes:

- This VM disables the user site (`ENABLE_USER_SITE: False`), so
  `pip install --user` installs invisibly. Install system-wide
  (or use a venv) or the scripts will keep saying "not installed".
- Frida 17 removed `Module.enumerateModules()` and
  `Module.enumerateExports()`. The replacements are
  `Process.enumerateModules()` and
  `Process.getModuleByName(name).enumerateExports()` — probed live,
  not from memory.
- `device.get_process()` takes a name in Frida 17, not a PID. Find
  the name via `device.enumerate_processes()` first.

## What stays out

Hopper and IDA themselves: one is macOS-only, the other is a paid
license. Neither is needed — Ghidra covers their capability class.
If you own an IDA license, its output feeds the same report templates
as `[DEC-TARGET]` findings; the method does not care which engine
produced them.

## Beyond REA — the tools that go further

REA stops at metadata + CIL for .NET, selectors for EVM, structure
for WASM and firmware. These four close the gap and pass it:

- **C# decompile** — `scripts/csharp-mine.py` runs `ilspycmd`
  (ILSpy 8.2). Setup: .NET 8 SDK in `~/.dotnet`
  (`curl -sSL https://dot.net/v1/dotnet-install.sh`), then
  `dotnet tool install -g ilspycmd --version 8.2.0.7535`. Notes:
  the latest ilspycmd needs SDK 9+, so pin 8.2 on SDK 8; ilspycmd
  8.2 targets .NET 6, so the wrapper sets
  `DOTNET_ROLL_FORWARD=Major` and `DOTNET_ROOT` (the apphost cannot
  find a custom SDK location otherwise).
- **EVM decompile** — `scripts/evm-mine.py` runs Heimdall 0.9.3
  (`~/workspace/app-venture/tools/heimdall`). Use
  `--include-sol`, otherwise the output is ABI only. The
  `disassemble` fallback reads `./output/local/disassembled.asm`
  relative to the working directory — heimdall ignores `-o` there.
- **WASM decompile** — `scripts/wasm-decomp.py` runs `wasm-decompile`
  from wabt (`apt install wabt`).
- **Firmware carving** — `scripts/fw-carve.py` runs binwalk
  (`apt install binwalk`) with `--run-as=root`, otherwise the
  extractor refuses to run its utilities.

Two environment lessons from installing all of this:

- `/tmp` on this VM is a 512 MB tmpfs. The dotnet SDK download
  (217 MB) plus extraction overflowed it and failed with "No space
  left on device". Set `TMPDIR` to a disk-backed directory before
  running `dotnet-install.sh`.
- The dotnet-install script prints "Extraction failed" and still
  exits 0 with a working SDK — verify with `dotnet --list-sdks`,
  not with the script's last line.

## v0.13.0 format notes (the "REA does it, so do we" round)

- **LabVIEW RSRC** — `scripts/labview-mine.py` follows REA
  `docs/guides/native/labview-analysis.md` + `src/labview/LabviewRsrc.ts`:
  32-byte big-endian header (`RSRC\r\n`, u16 format version @6,
  file type @8, creator @12, info/data offsets+lengths @16–31),
  block-info list (count-1 word, 12-byte block headers, 20-byte
  section-start records), section data (u32 stored length), coding
  (`LVzp`→xor, RFC 1950 zlib header + declared length→zlib decode),
  `vers` decode (byte-0 nibbles = major digits, byte-1 high nibble =
  minor). Verified on a hand-built fixture: version 21.0, BDH* +
  FPH* present. PE-embedded RSRC (`RT_RCDATA`) is a stated
  limitation.
- **GPU fatbin** — `scripts/gpu-mine.py` follows REA
  `docs/gpu-code-objects.md` + `src/gpu/CudaFatbinary.ts`: LE magic
  `0xba55ed50`, 16-byte container header, 64-byte entry headers
  (kind @0, version @2, width @4, padded @8, encoded @16, arch @28,
  flags @40 — the first build was 8 bytes short here: flags @40 and
  decoded size @56 have padding between them). PTX: highest-numbered
  `.target` wins, `compute_xx`→`sm_xx`. CUBIN entries are inventoried
  by kind/target/size only.
- **wxapkg** — `scripts/wxapkg-mine.py` follows REA `docs/wxapkg.md` +
  `src/domain/wxapkgFormat.ts`: 18-byte BE header (`0xBE` @0, info @1,
  index length @5, data length @9, `0xED` @13, count @14 — the first
  build read the count at 13 and the `0xED` mark polluted it). Two
  index-length conventions (rows-only vs rows+4 count bytes): the
  layout whose rows parse and whose extents fit the data region wins.
  `V1MMWX` = encrypted, never decrypted.
- **NTFS $MFT** — `scripts/ntfs-mine.py` is pure stdlib: boot sector →
  `$MFT` record 0 → `$DATA` runs → FILE records with USA fixup
  verification (mismatches counted, never silently repaired). Quirk
  found live: `ntfscp` writes `$FILE_NAME` real-size 0 (stale), so
  the authoritative size comes from the unnamed `$DATA` attribute
  with `$FILE_NAME` as fallback. Real image: `mkntfs -F -f` on a
  16 MiB file, files in with `ntfscp` (ntfs-3g 1:2022.10.3, plain
  apt — no Debian-pool fallback needed).
- **Node SEA** — `scripts/sea-mine.py` follows Node v26.13.1
  `src/node_sea.h` / `src/node_sea.cc`: the blob lives in ELF
  section `.note.node.sea`, magic `0x0143da20`, flags `0x9`
  (disable-warning + include-assets), size_t-prefixed string views.
  The fuse string sits at a fixed offset in the node binary
  (`:0` plain → `:1` injected). Build with `node --build-sea`
  (sea-config.json + `node --experimental-sea-config` for the blob).
- **Deno standalone** — `scripts/deno-mine.py` follows Deno v2.9.8
  `cli/standalone/binary.rs` + `cli/lib/standalone/binary.rs`: the
  payload is an ELF note named `SUI`, description ends with the
  `d3n0l4nd` magic — the parse only accepts when the magic lands
  exactly at the end of the description. Metadata JSON gives the
  entrypoint, VFS files, permissions (as counts only).
- **Bun standalone** — `scripts/bun-mine.py` follows Bun v1.4.5
  `src/standalone_graph/StandaloneModuleGraph.rs`: `.bun` section,
  payload length = section − 8, module table (offset/length/record
  count), entry record with loader/format/side, offsets flags `0x17c`
  decoded. Note: Bun publishes no checksum file for the 1.4.5
  release zip — integrity rests on the exact GitHub asset-size
  match plus successful builds, not a hash.
- **Signal decoding** — `scripts/signal-mine.py` uses sigrok-cli
  0.7.2 (exactly REA's version, plain apt) by absolute path
  (`--sigrok`, or `$REA_SIGROK_COMMAND`, default
  `/usr/bin/sigrok-cli`), UART decoder on a VCD. With no file it
  synthesizes a UART test recording (timescale 1 µs, 9600 8N1)
  and cross-checks the decode. Recordings only — never hardware.
- **Rizin** — `scripts/rizin-mine.py` runs Rizin 0.9.1 (upstream
  static x86_64 tarball, `~/workspace/app-venture/tools/rizin/`)
  with `-AA` + `aflj`. Two gotchas: `scr.color=false` is required
  or `aflj` output embeds ANSI codes and is unparseable JSON, and
  plain `aaa` finds only 206 functions vs 318 with `-AA` (Ghidra:
  412). Also `realpath('/bin/ls')` is `/usr/bin/ls` on merged-/usr
  Ubuntu — the Ghidra cross-check accepts both spellings.
- **Hopper correction** — REA `getting-started/installation.md`
  §Hopper: the automated installer supports macOS 12+ **and**
  x86_64 Linux (Ubuntu 24.04+, Fedora 41+, Nobara 44+, Arch,
  CachyOS, Omarchy). Our earlier "macOS-only" note was wrong and
  is corrected in `docs/byo-engines.md` + README. The Hopper demo
  could not be fetched from this VM: hopperapp.com returns 403 to
  direct downloads (bot check), and the guessed CloudFront URL
  failed — so `hopper-mine.py` is verified on the absent path +
  a synthetic export only.
- **RL environments** — REA's support is the capture → bundle →
  serve workflow (`rea environment-build/export/serve`,
  AgentEnv 0.9.1431 + Python 3.12 + Docker), documented in
  `docs/rl-environments.md`. The one validatable artifact is the
  environment manifest (kebab-case name ≤63 chars, tools with
  `[a-z0-9_]` names ≤60 chars, template rules each at most once)
  — `scripts/rl-env-mine.py` validates it (exit 0 valid, exit 2
  invalid).

- **Bink 2 + Vulkan pipeline cache (0.14.0)** — `scripts/media-mine.py`
  now reads Bink 2 (`KB2` + revision letter; header words at the
  offsets FFmpeg's `bink.c` reads: frame count, largest frame,
  width/height, fps num/denom, video flags, audio track tables;
  revisions i/j/k carry one more header word; frame-offset table
  is frame_count + 1 u32 entries, last entry = file size) and
  Vulkan pipeline cache VersionOne (headerSize 32, headerVersion
  1, vendorID, deviceID, 16-byte UUID). Fixture builder
  `examples/make-test-bink-vulkan.py` cross-checks every Bink
  field at its absolute offset independently of its sequential
  builder (20 checks). Revisions outside FFmpeg's probe set, or
  video flags `0x4`/`0x10000`, leave the tables unlocated with a
  limitation; >256 tracks is malformed.
- **QUIC long headers (0.14.0)** — `scripts/pcap-mine.py` parses
  QUIC long headers on UDP/443 (RFC 9000 §16 varints, Initial /
  0-RTT / Handshake / Retry, DCID/SCID, token length). No
  decryption, no payload: HTTP/3 URI semantics are NOT covered
  (REA's HTTP URI profile covers HTTP/1 and HTTP/2 only, and
  HTTP/3 URIs live inside the encrypted payload). Fixture pcap
  built with scapy 2.8.0 from the venv (its `QUIC_Initial` /
  `QUIC_Handshake` layers), kept in
  `~/workspace/app-venture/tools/re-method-fixtures/quic-initial.pcap`.
- **Kernel .modinfo (0.14.0)** — `scripts/modinfo-mine.py` is a
  pure-Python ELF parser: `.modinfo` key/values in file order
  (duplicates kept), `__versions` 64-byte records (CRC width
  from ELF class), `__ksymtab*` sections, PKCS#7 signature
  trailer. Verified on real `e1000e.ko` from the Ubuntu
  `linux-modules-7.0.0-44-generic` .deb (no `/lib/modules` on
  this VM; modules are `.ko.zst`, decompress with `zstd -d`),
  cross-checked exactly against the system `modinfo`.
- **UnityFS native read (0.14.0)** — `scripts/unity-mine.py`
  now parses the UnityFS container itself (format 6–8; format 9
  unsupported with header facts kept): header, blocks-info table
  (front or at-end), block table, directory nodes. Block decode:
  none, LZMA via stdlib (both the 5-byte Unity header and the
  13-byte LZMA-Alone header), LZ4/LZ4HC via the `lz4` package
  already in the venv. Real Unity LZMA blocks use the 5-byte
  header — the builder defaulted to 13 first and UnityPy
  rejected it ("Corrupt input data"). Member reads hash decoded
  bytes and cross-check against UnityPy (identical hash across
  7 variants). 64 MiB per-decode bound, same as REA's policy.
- **Mach-O function starts (0.14.0)** — `scripts/macho-mine.py`
  decodes `LC_FUNCTION_STARTS` (ULEB128 deltas from the first
  `__TEXT` vmaddr, zero terminator, Thumb bit-0 on 32-bit ARM)
  and `LC_DATA_IN_CODE` (offset/length/kind + owning start).
  Fixture builder `examples/make-test-macho-funcstarts.py`
  hand-assembles a valid ARM64 Mach-O (no macOS toolchain on
  this VM). Two root-cause fixes in the same file: `0x26` was
  mapped to `LC_LOAD_WEAK_DYLIB` (it is `LC_FUNCTION_STARTS`),
  and four more constants were wrong (`0x18` labelled `LC_UUID`
  — real `0x1b`; `0x24` labelled `LC_MAIN` — real
  `LC_VERSION_MIN_MACOSX`; `0x32` labelled `LC_RPATH` — real
  `LC_BUILD_VERSION`; `0x1d` labelled `LC_LOAD_UPWARD_DYLIB` —
  real `LC_CODE_SIGNATURE`), and `0x1d` was wrongly in the
  dylib-name branch. Also fixed in `quick-mine.py`: `sniff()`
  compared the 16-byte magic against 4-byte Mach-O/WASM
  entries, so the Mach-O route (and magic-based WASM route)
  could never fire — both now slice `magic[:4]`.
- **SASS disassembly (0.14.0)** — checked, not built: REA
  6.10.1 has no SASS capability anywhere. The only SASS mention
  in its docs is the exclusion in `docs/gpu-code-objects.md:7`
  ("SASS disassembly... remain outside coverage"), repeated in
  its source (`GpuInventory.ts`, `gpuToolContracts.ts`), and
  `rea capabilities` lists no GPU/SASS command. The row is
  marked **neither** in `docs/rea-coverage.md`. A SASS
  disassembler would need `nvdisasm` (CUDA-toolkit-only, not on
  this VM), so it cannot be built honestly anyway.
  Re-checked against REA 7.0.0 (2026-11-30): still no SASS
  command in the list; the row stays **neither**.
