---
layout: default
title: REAnything — reverse engineer anything
---

# REAnything

A practical, field-tested workflow to **reverse engineer anything** —
Android apps (APK), iOS apps (IPA), Windows PE executables, macOS
Mach-O binaries, JavaScript and Electron apps, .NET assemblies,
firmware, and web apps — with a method that pairs with
[REA](https://github.com/morluto/rea): mine a feature down to the
code, understand how it works, and rebuild it as your own original
implementation. One command triages any file; every finding carries
its evidence.

## Quick start

```bash
git clone https://github.com/reverseanything/REAnything.git
cd REAnything
python3 scripts/quick-mine.py <file>
```

No install step, no account, no paid tool. Python 3.9+ is the only
requirement for the core miners; the deep tier (Ghidra, ILSpy,
Heimdall, GDRE) is bring-your-own and documented in
[byo-engines](byo-engines.md).

## What it can do

| Target | What you get |
|---|---|
| Android APK / AAB | Batch decompile, manifest + resource mining, signer verification, version diffs, AAB protobuf manifest |
| iOS IPA | Bundle inventory, Info.plist, Mach-O check, keyword counts — REA has no iOS target, this repo does |
| Windows PE / macOS Mach-O | Layout, hardening, symbols, disassembly, function starts |
| .NET / C# | Metadata tables, CIL decode, and real readable C# via ILSpy — REA stops at CIL |
| JavaScript / Electron | Bundle inventory, export shapes, asar mining |
| EVM contracts | Full Solidity via Heimdall — REA gives selectors only |
| Godot / Unity | Script recovery and full project recovery; UnityFS native read |
| Firmware / ROMs | Magic detection, carving, uImage, bFLT, iNES, UF2 |
| GPU SASS | SASS section inventory + disassembly via nvdisasm — REA has no SASS |
| Data | SQLite, SBOM, Maven, HAR, pcap (incl. QUIC), YARA, SLSA provenance |
| AI models | safetensors + GGUF inventory |

## REA parity, self-checked

Every REA command has a row in the
[parity map](rea-coverage.md): **219/219 on REA 7.0.0, 206/206 on
REA 6.10.1**. Anyone can re-run the check:

```bash
python3 scripts/check-parity.py
```

Where REA cannot do something, this repo either does it itself
([the gaps](rea-gaps.md)) or documents the bring-your-own tool
and the honest limit. Nothing is left as "someone else's problem".

## The method

Mine, then build. Mine in waves (inventory → strings → layout →
behaviour → gaps), tag every finding with its evidence, file the
ranked gap list, and only then build — one wave at a time. The
full method is in [method](method.md); the first run is in
[first-mine](first-mine.md); the one-page reference is the
[cheatsheet](cheatsheet.md).

## AI-agent ready

All 74 miners are exposed as MCP tools over stdio
(`scripts/mcp-server.py`), and the repo ships an installable
agent skill bundle for Claude, Cursor, and Codex — see
[agent-skills](agent-skills.md).

## Docs

- [Method](method.md) — the waves, tags, and gap ranking
- [Platforms](platforms.md) — what applies where
- [REA coverage map](rea-coverage.md) — the 219-command parity map
- [REA gaps](rea-gaps.md) — what REA cannot do, and what we do instead
- [Deep analysis](deep-analysis.md) — Ghidra, Capstone, Frida
- [Bring-your-own engines](byo-engines.md) — Hopper, IDA, JEB, Dart
- [Live intercept](live-intercept.md) — capturing your own traffic
- [RL environments](rl-environments.md) — capture → bundle → serve
- [Safe edge](safe-edge.md) — the lawful boundary, read first
- [FAQ](faq.md) — common questions
- [Roadmap](roadmap.md) — what is next
- [Releases](releases.md) — how to cut a release
- [Testing](testing.md) — the per-miner test suite
- [PyPI](pypi.md) — install with pip, publish when ready
- [How this repo ranks](seo.md) — the SEO notes

## Boundaries

No DRM, licence-check, or anti-cheat bypass. No modded builds,
no re-signing someone else's app, no unlock patches. No
intercepting, probing, or replaying against someone else's
backend. No copying proprietary code, strings, icons, or
branding. The safe versions of the near-boundary work are in
[safe-edge](safe-edge.md).
