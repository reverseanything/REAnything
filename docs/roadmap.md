# Roadmap

## 0.22.1 — done (2026-11-30)

- Fix the two CI failures that blocked the v0.17.0–v0.22.0
  publish (run #33): deterministic static-mine fixture instead
  of `/bin/ls`, and `pip install` with build isolation instead
  of `--no-build-isolation`. Suite stays 29/29.

## 0.22.0 — done (2026-11-30)

- PyPI packaging prep (Phase 6): pyproject + package + layout
  script + install test (29 tests). All six REA-level phases
  are now done: website, skill bundle, release automation,
  per-miner tests, SASS, PyPI prep. What still needs the
  owner: enable GitHub Pages in repo settings, create the
  first release tag in the web UI, create a PyPI account for
  publishing. 1.0.0 criteria: (1) every platform row has a
  miner or BYO workflow — met; (2) check-parity in CI against
  latest REA — met; (3) first community miners merged — waits
  on publishing + community.

## 0.21.0 — done (2026-11-30)

- SASS disassembly (Phase 5): `sass-mine.py`, real sm_80
  cubin fixture, fatbin branch, 4 new tests (28 total).
  The 11th ahead area — the coverage map no longer has a
  "neither" row. Remaining program phase: PyPI prep.

## 0.20.0 — done (2026-11-30)

- Per-miner tests (Phase 4): 24 tests, CI step, testing doc.
  Remaining program phases: SASS, PyPI prep.

## 0.19.0 — done (2026-11-30)

- Release automation (Phase 3): tag-triggered workflow +
  releases doc. The first real release happens when the
  parent creates the tag in the web UI. Remaining program
  phases: per-miner tests, SASS, PyPI prep.

## 0.18.0 — done (2026-11-30)

- Agent skill bundle (Phase 2): canonical skill + references +
  Claude/Codex/Cursor manifests, install doc. The forward link
  from the website landing page (`docs/index.md`) now resolves.
  Remaining program phases: release automation, per-miner
  tests, SASS, PyPI prep.

## 0.17.0 — done (2026-11-30)

- Website (Phase 1): GitHub Pages from `docs/` — landing page
  + Jekyll config, all links checked. Still needs the parent to
  enable Pages in repo settings (main branch, `/docs` folder)
  and to update the live About description to 219-command parity.
  Remaining program phases: skill bundle, release automation,
  per-miner tests, SASS, PyPI prep.

## 0.16.0 — done (2026-11-30)

- REA 7.0.0 audit: 219 commands, all 8 new ones covered (4 new
  miners + 1 PE-scan extension + 3 doc rows). 75 scripts, MCP
  73 tools, parity 219/219 on 7.0.0 and 206/206 on 6.10.1.
  `docs/rea-coverage.md` re-stamped to REA 7.0.0; `docs/rea-gaps.md`
  re-checked — all 8 gaps still open, none closed upstream.
  The remaining program phases (website, skill bundle, release
  automation, per-miner tests, SASS, PyPI prep) are still open.

## 0.14.0 — done (2026-11-29)

- The user approved closing the last small lagging bits vs REA
  6.10.1: Bink 2 + Vulkan pipeline cache (`media-mine.py`),
  QUIC long headers (`pcap-mine.py`, HTTP/3 URIs unexamined by
  both), kernel `.modinfo` (new `modinfo-mine.py`, real .ko),
  UnityFS native read + block decode (`unity-mine.py`),
  Mach-O function starts (`macho-mine.py`). SASS disassembly
  checked first and NOT built — REA has no SASS capability
  anywhere, so the row is honestly **neither**. 71 scripts, MCP
  69 tools, parity 206/206. 1.0.0 criterion 1 is now fully met;
  criterion 3 (first community miners) still waits on
  publishing.

## 0.13.0 — done (2026-11-29)

- The user's challenge ("paid hain tou wo un k pass kaise hain?
  wo dekh k samjh k wo tum b karo na") answered with the fact:
  REA does not own the paid tools either — it reads the format
  without the tool, or drives the user's own licensed copy. This
  round implements the same approach for every remaining lagging
  area: `labview-mine.py` (RSRC, no LabVIEW), `gpu-mine.py`
  (PTX/fatbin, no CUDA), `signal-mine.py` (sigrok-cli 0.7.2),
  `jeb-mine.py` + `hopper-mine.py` (BYO drivers, same as REA),
  `rizin-mine.py` (free Rizin 0.9.1 from upstream),
  `wxapkg-mine.py`, `ntfs-mine.py` (real mkntfs image),
  `sea-mine.py` / `deno-mine.py` / `bun-mine.py` (real built
  standalones), `rl-env-mine.py` + `docs/rl-environments.md`.
  70 scripts, MCP 68 tools, parity 206/206.
- Correction owned: Hopper is NOT macOS-only — REA's own
  installation.md says its installer supports macOS 12+ and
  x86_64 Linux (Ubuntu 24.04+). The Hopper demo could not be
  fetched from this VM (hopperapp.com blocks direct downloads),
  so `hopper-mine.py` is verified on the absent path + a
  synthetic export, not on real Hopper.
- 1.0.0 criterion 1 (every platform row has a miner or a
  documented BYO workflow) is now met except for the small
  "still REA" bits (Bink/pipeline-cache headers, HTTP/3, .modinfo,
  UnityFS, Mach-O function starts, SASS disassembly). Criterion
  3 (first community miners) still waits on publishing.

## 0.12.0 — done (2026-11-29)

- Ten more miners (YARA, bFLT, iNES, UF2, Playwright, SLSA
  provenance, Apple IPS, media headers, HarmonyOS .hap, kernel
  config) — every row that can be built without someone else's
  toolchain, files, or hardware is now ours.
- The rows that stay BYO/REA-only are documented with reasons
  in `docs/platforms.md` (Rizin, JEB, Hopper, LabVIEW, NTFS,
  signal decoding, GPU, wxapkg, Node SEA/Bun/Deno, RL).
- 1.0.0 still waits on the first community miners + a publish
  decision.

## 0.11.0 — done (2026-11-29)

- Six more specialist miners (SQLite, SBOM, Maven, uImage,
  ELF notes, PE overlay) — every row that can be built without
  someone else's toolchain or files is now ours.
- Publish-readiness: SECURITY.md + CODE_OF_CONDUCT.md.
- 1.0.0 criterion 3 (first community miners) can only be met
  AFTER publishing — the community cannot arrive while the repo
  is local-only. Publishing is the next step, and it needs the
  user's GitHub account.

## 0.10.0 — done (2026-11-29)

- New miners: Go buildinfo, Rust `.comment`/`.rustc`, Erlang BEAM
  chunk parser — the last specialist rows that were "REA only".
- `quick-mine.py` runs go-mine/rust-mine opportunistically on ELF
  and routes `.beam` files.
- 1.0.0 criterion 1 (every platform row has a miner or a BYO
  workflow) and criterion 2 (CI installs the latest REA — the
  workflow already clones REA fresh on every run) are now met.

## 0.9.0 — done (2026-11-29)

- `quick-mine.py`: `--deep` for non-APK targets (C# decompile for
  .NET, full Godot recovery for .pck).
- `docs/platforms.md`: Unity asset inventory (real UnityPy miner,
  verified on a hand-built UnityFS bundle).
- New miners: Godot full recovery, AAB inventory, HAR/PCAP network
  evidence, AI model artifacts (safetensors + GGUF).

## 1.0.0

- Every platform row in `docs/platforms.md` has a working miner or a
  documented bring-your-own workflow — no row left as "REA only".
- `check-parity.py` runs in CI against the latest REA release, not
  just the installed one.
- First community miners merged under `CONTRIBUTING.md`.

## Out of scope, always

DRM/licence bypass, modded builds, someone else's backend, copying
proprietary code/strings/branding. See `docs/safe-edge.md`.
