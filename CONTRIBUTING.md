# Contributing

Small, verified, lawful. That is the whole bar.

## Adding a miner

1. Put the script in `scripts/`, with `--help` and a docstring that
   states its inputs, outputs, and prerequisites.
2. It must run on a target you can verify it on. Synthetic targets count
   (see `scripts/ipa-mine.py`, verified on a synthetic IPA) — say which
   target you verified on, in the docstring or the PR.
3. Output is counts and structure, never verbatim strings, keys, or
   tokens. If your script prints strings, it does not belong here.
4. Register it in `method.json` and in the README table, and add a row
   to `docs/rea-coverage.md` if it covers a REA area.
5. Run the checks before opening the PR:
   `python3 -m py_compile scripts/*.py` and
   `python3 scripts/check-parity.py` (needs `rea` on PATH; skip the
   parity step only if REA is not installed, and say so).

## Adding a doc

- Keep it concrete: commands to run, what the output means, what stays
  out. A doc that only describes a tool belongs in that tool's `--help`.
- New platforms go in `docs/platforms.md`; new REA gaps in
  `docs/rea-gaps.md` with the exact REA version you checked against.

## What will be declined

- Anything that bypasses DRM, licence checks, or anti-cheat; modded
  builds; re-signing someone else's app; probing someone else's backend.
  The safe versions live in `docs/safe-edge.md`.
- Anything that copies proprietary code, strings, icons, or branding.
- A claim of parity with no `check-parity.py` run to back it.
