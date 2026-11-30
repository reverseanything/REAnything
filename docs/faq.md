# FAQ

## Is this legal?

Yes — when used as documented. Behaviour research on software you own
or are authorized to examine: security research, interoperability,
software preservation, education. The boundaries are in `AGENTS.md`
and `docs/safe-edge.md`: no DRM/licence bypass, no modded builds, no
someone else's backend. REA refuses the same three things.

## Does this replace REA?

No. It pairs with REA — the parallel rule. REA gives deep per-area
evidence (Hopper/Ghidra/IDA, 219 commands); this repo gives the
triage, the method, and the rebuild plan, plus the gaps REA leaves
(iOS IPA, live intercept, one-command triage). See
`examples/rea-vs-us.md` for the same target through both tools.

## Why is there no DRM/modded-build/backend support?

Because REA refuses it too (its DISCLAIMER.md), and adding it would
get the repo removed and make it unusable. The safe versions — tamper
detection, protection inventory, your own traffic — are in
`docs/safe-edge.md`.

## How do I add a platform?

1. Read `docs/platforms.md` for the format and tools.
2. Write a miner in `scripts/` — counts and structure only, never
   verbatim strings, keys, or tokens.
3. Verify it on a real or synthetic target and say which one.
4. Register it in `method.json`, the README table, and
   `docs/rea-coverage.md` if it covers a REA area.
5. Run `python3 -m py_compile scripts/*.py` and
   `python3 scripts/check-parity.py` before opening the PR.
   (`CONTRIBUTING.md` has the full checklist.)

## How do I use this with my AI agent?

Two ways: read `AGENTS.md` into your agent's context, or register
`scripts/mcp-server.py` as an MCP server (stdio) — 17 tools, no
dependencies beyond Python. `templates/ai-analysis-prompt.md` analyses
any mining report with any AI.

## The parity check says a REA command is missing. What now?

Add the coverage row to `docs/rea-coverage.md` first, then re-run
`python3 scripts/check-parity.py`. A missing command is a hole in the
map, not a failure — the script exists to find it.
