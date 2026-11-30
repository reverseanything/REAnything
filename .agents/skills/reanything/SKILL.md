---
name: reanything
description: Reverse engineer a shipped binary or package — APK, IPA, PE, Mach-O, JavaScript/Electron, .NET/C#, firmware, ROMs, AI models — with the REAnything mine-then-build method. Triage any file in one command, mine in waves with evidence tags, file a ranked gap list, then rebuild the behaviour as original code. Use when a claim depends on a shipped artifact, decompilation, or comparison with a reference build — not for ordinary source-repository analysis.
metadata:
  version: "0.18.0"
---

# REAnything

Mine, then build. Before writing a line of implementation, mine the
reference target in waves; only then does building start. This skill
is the method. The tools are plain Python scripts in `scripts/`; the
MCP server (`scripts/mcp-server.py`) exposes all 74 miners as tools
over stdio.

## When to use it

Use this skill when the task depends on a shipped binary or package:
what a feature does in the reference build, how it is implemented,
or how two versions differ. Do not use it for ordinary analysis of
a complete source repository — normal repository tools are the
right ones there.

## Triage first

```bash
python3 scripts/quick-mine.py <file>
```

One report, no flags needed. Read it before opening anything else.
It routes the file to the right miner and runs the opportunistic
checks (Go/Rust buildinfo on ELF, .NET tables + CIL on PE, and so
on). The full miner list is in
[references/miner-table.md](references/miner-table.md).

## Mine in waves

`docs/method.md` §3: inventory → strings → layout → behaviour →
gaps. One wave at a time, file the evidence, then move on. Run the
specific miner for the target instead of guessing:

- Android APK: `scripts/decompile.py`, `scripts/static-mine.py`,
  `scripts/diff-apk.py`, `scripts/verify-apk-integrity.py`
- iOS IPA: `scripts/ipa-mine.py`
- Windows PE / macOS Mach-O: `scripts/pe-mine.py`,
  `scripts/macho-mine.py`, `scripts/native-mine.py`,
  `scripts/disasm-mine.py`, `scripts/ghidra-mine.py`
- .NET / C#: `scripts/dotnet-mine.py`, `scripts/cil-mine.py`,
  `scripts/csharp-mine.py`
- JavaScript / Electron: `scripts/js-mine.py`,
  `scripts/electron-mine.py`
- Everything else: see the miner table. Every script has `--help`.

## Tag every finding

`[DEC-TARGET]` decompiled code, `[DEC-PIPE]` pipeline output,
`[LAYOUT]` structure, `[STRINGS]` string-pool counts, `[ASSET]`
files, `[WEB]` network, `[INFERRED]` guesses. A finding without
a tag is not a finding. Details in
[references/evidence-tags.md](references/evidence-tags.md).

## Report in the templates

`templates/re-report.md` for findings, `templates/gap-map.md` for
what to rebuild. Counts only in reports — never paste verbatim
strings, keys, or tokens from the target.

## Boundaries — never cross, never route around

- No DRM, licence-check, anti-cheat, or other protection bypass.
- No modded builds, no re-signing someone else's app, no unlock
  patches.
- No intercepting, probing, or replaying against someone else's
  backend.
- No copying proprietary code, strings, icons, or branding.

The safe versions of the near-boundary work are in
`docs/safe-edge.md` — read it before working anywhere near them.

## Verify parity

After any REA upgrade, run `python3 scripts/check-parity.py`.
If it reports missing commands, add the coverage row before
claiming parity again. The parity map is `docs/rea-coverage.md`
(219/219 on REA 7.0.0, 206/206 on 6.10.1); the gaps REA cannot
cover are in `docs/rea-gaps.md`.

## If the MCP tools are absent

Installing this skill supplies instructions; it does not register
the MCP server. Register it in the client config (stdio):

```json
{
  "mcpServers": {
    "reanything": {
      "command": "python3",
      "args": ["/absolute/path/to/REAnything/scripts/mcp-server.py"]
    }
  }
}
```

Python 3.9+ is the only requirement for the core miners. The deep
tier (Ghidra, ILSpy, Heimdall, GDRE, Rizin) is bring-your-own —
see `docs/byo-engines.md` and `config/engines.yaml`.
