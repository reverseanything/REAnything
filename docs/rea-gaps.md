# What REA does not cover (gap inventory)

Stamped **REA 6.10.1, checked 2026-11-29** from `rea capabilities`,
`docs/reference/supported-targets.md`, `rea --help` (220 entries), and the
REA README. REA is a fast-moving project — re-check its docs before
treating a gap as permanent. If a gap closes upstream, delete its row here
and use REA for it (see `docs/rea-coverage.md` for the full parity map).

Re-checked against **REA 7.0.0 (2026-11-30)**: all 8 gaps still open;
none closed upstream. The 7.0.0 audit added 8 new coverage rows to
`docs/rea-coverage.md`, none of which touch these gaps. 0.21.0 fills
the SASS row (it was "neither" in the coverage map — REA's doc
excludes SASS, and neither side had it): `scripts/sass-mine.py`
now inventories SASS sections and decodes them via nvdisasm.

## Corrections

- **2026-11-29 (deep audit): Frida was wrongly listed here as missing.**
  REA 6.10.1 *does* have Frida: `instrument-with-frida` (attach/spawn),
  `list-frida-devices`, `list-frida-processes`, plus
  `docs/guides/runtime/frida-instrumentation.md`. The gap is removed;
  Frida is covered in `docs/rea-coverage.md`. The mistake is recorded
  here so it isn't repeated.

## How to read this

- **Gap** — what REA cannot do (verified, not assumed).
- **Evidence** — where the limit is stated.
- **Our fill** — how this method covers it instead.
- **Status** — `open` (still missing) or `closed upstream` (REA now does it).

## Gaps

### 1. iOS apps (IPA) — no iOS target at all [open]
- **Evidence:** `supported-targets.md` has no IPA row. Only fragments
  exist: Image4 static parsing ("nothing decrypted"), Mach-O headers,
  plist inspection, Apple IPS crashes, bundle anatomy.
- **Our fill:** `docs/platforms.md` iOS row — IPA unzip, class-dump /
  Swift demangling (bring-your-own, macOS), `scripts/static-mine.py`.
  Static only; no jailbreak, no DRM bypass, no sideloaded-mod reference.

### 2. .NET decompilation to C# [open]
- **Evidence:** `rea-dotnet-static` states it "never loads the target
  assembly, resolves dependencies through a CLR, decompiles C#, or
  executes target code." Inventory is metadata + CIL only.
- **Our fill:** ILSpy / dnSpy (bring-your-own) for C# reconstruction;
  REA stays the inventory + comparison layer.

### 3. Flutter Dart code recovery [open]
- **Evidence:** `inspect-dart-aot` exists but returns only sections,
  headers, and the string pool of one ABI's snapshot; the Flutter row
  returns "Dart snapshot hash, per-ABI library digests and engine build
  provenance" — no Dart method bodies or source.
- **Our fill:** sections/headers/string-pool inventory via
  `inspect-dart-aot` + `scripts/static-mine.py`, and an honest limit note
  in the report. Dart AOT code recovery is not a solved problem; don't
  fake it.

### 4. Unity IL2CPP method bodies [open]
- **Evidence:** IL2CPP row returns metadata (type/method names, index
  ranges) for versions 24/27/29/31/39 — no method bodies.
- **Our fill:** metadata inventory + native analysis of `libil2cpp.so`
  with a native engine (Hopper/Ghidra). Bodies stay native pseudocode.

### 5. Live API / protocol interception workflow [open]
- **Evidence:** REA covers *recorded* captures (HAR/SAZ/pcap, tshark)
  but offers no live-intercept setup (mitmproxy) or protobuf/gRPC schema
  recovery workflow.
- **Our fill:** `docs/method.md` §3 step 7 + the network row in
  `docs/platforms.md` — record your own client's traffic, decode, recover
  the schema by hand, replay only against your own backend.

### 6. macOS-gated features on a Linux host [open]
- **Evidence:** `rea capabilities` on Linux: `native-macos` provider 0/4
  groups available ("requires macOS"); asset catalogs need macOS
  `assetutil`.
- **Our fill:** the platform matrix marks host requirements per row. If a
  row needs macOS and you are on Linux, that row's evidence is UNKNOWN —
  never borrowed from another platform's run.

### 7. Full Solidity reconstruction (beyond EVM dispatch) [open]
- **Evidence:** EVM row returns dispatch selectors, byte offsets,
  inferred arguments, mutability — not source reconstruction.
- **Our fill:** out of scope for this method unless a verified tool
  lands; record selectors + behaviour only.

### 8. Native engine not configured on a fresh machine [setup, not a gap]
- **Evidence:** `analysis_provider_candidates` on this VM: Ghidra
  `not_configured` ("Set GHIDRA_INSTALL_DIR..."). Hopper/Ghidra/IDA/Kuna
  are all bring-your-own.
- **Our fill:** `rea setup` configures providers; `scripts/decompile.py`
  covers the Android batch path without any engine. Never claim an
  engine analysed something when it was never installed.

## Deliberately not gaps

- **DRM / unlock / licence bypass.** Not missing — refused. See
  `docs/platforms.md` out-of-scope list. REA itself refuses the same
  things — its DISCLAIMER.md states it "does not support, and will not
  help with" circumventing DRM, license checks, anti-cheat systems or
  other technical protection measures, developing game cheats, tampering
  with online services, or bypassing authentication, bot protection or
  access controls on systems you are not authorized to test. So this is
  not a gap behind REA; it is shared ground. Adding it would not make
  this repo competitive — it would get the repo removed and make it
  unusable for the audience it is built for.
- **Server backends.** You cannot reverse a server you don't own; only
  its observable API surface is in scope.
- **Modded builds.** Re-signed/modded APKs are never reference material.
