# AGENTS.md — instructions for AI agents using this repo

This repo is a reverse-engineering method. Use it to analyse software you
own or are authorized to examine, and to rebuild behaviour from scratch.
It is not a bypass toolkit.

## How to work

1. **Triage first.** `python3 scripts/quick-mine.py <file>` — one report,
   no flags needed. Read it before opening anything else.
2. **Mine in waves.** `docs/method.md` §3: inventory → strings → layout →
   behaviour → gaps. One wave at a time, file the evidence, then move on.
3. **Tag every finding.** `[DEC-TARGET]` decompiled code, `[DEC-PIPE]`
   pipeline output, `[LAYOUT]` structure, `[STRINGS]` string-pool counts,
   `[ASSET]` files, `[WEB]` network, `[INFERRED]` guesses. A finding
   without a tag is not a finding.
4. **Report in the templates.** `templates/re-report.md` for findings,
   `templates/gap-map.md` for what to rebuild. Counts only in reports —
   never paste verbatim strings, keys, or tokens.
5. **Verify parity.** After any REA upgrade, run
   `python3 scripts/check-parity.py`. If it reports missing commands,
   add the coverage row before claiming parity again.

## Hard boundaries (never cross, never route around)

- No DRM, licence-check, anti-cheat, or other protection bypass.
- No modded builds, no re-signing someone else's app, no unlock patches.
- No intercepting, probing, or replaying against someone else's backend.
- No copying proprietary code, strings, icons, or branding.
- The safe versions of these are in `docs/safe-edge.md` — read it before
  working anywhere near them.

## Verification rules

- Never claim a build is ready from compile evidence. Disk evidence,
  simulated evidence, and real-device evidence are separate tiers.
- Never present a worker's report as your own verification. Check the
  files yourself and say which tier the evidence is.
- If a script fails, report the failure and the next step — do not
  smooth it over.

## File map

- `scripts/` — the tools (each has `--help`). `scripts/mcp-server.py`
  exposes all 74 miners as MCP tools over stdio.
- `docs/method.md` — the method. `docs/platforms.md` — what applies
  where. `docs/rea-gaps.md` — what REA cannot do. `docs/rea-coverage.md`
  — the 219-command parity map. `docs/live-intercept.md` — own-traffic
  capture. `docs/safe-edge.md` — the lawful edge. `docs/deep-analysis.md`
  — the deep tier: Ghidra, Capstone, Frida. `docs/byo-engines.md`
  — your options: Hopper/IDA bring-your-own, Dart (no tool exists).
  `docs/rl-environments.md` — the RL capture → bundle → serve workflow.
  `docs/testing.md` — the per-miner test suite (`tests/run-tests.py`).
  `docs/seo.md` — how
  the repo ranks. `docs/faq.md` — common questions. `docs/roadmap.md`
  — what is next. `CHANGELOG.md` — version history.
- `method.json` — machine-readable manifest of all of the above.
- `templates/` — report templates. `examples/` — worked examples,
  including `examples/rea-vs-us.md` (REA vs REAnything, same target).
