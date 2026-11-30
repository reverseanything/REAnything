# The Method

## 0. Principles

- **Mine, then build.** No implementation wave starts until its mining wave
  is done. A wave's builders must be able to see what is decompile-proven
  vs static-only before they touch code.
- **Behaviour research only.** The goal is understanding, not copying. Your
  implementation is always original code, in your own voice.
- **Evidence honesty.** Every finding carries a tag (see §2). If the
  evidence is thin, the finding says so.
- **One method, every platform.** The waves, tags, and gap ranking never
  change. Only the tools change. Pick the platform row in
  `docs/platforms.md` first, then run the steps below with that row's
  tools. If REA can't cover your platform, check `docs/rea-gaps.md` for
  the fill before improvising.

## 1. Waves

Work in waves, smallest and highest-impact first. A typical split:

- **Wave 0 — responsiveness / hygiene.** Fix what is broken at small
  widths and large fonts before adding features. (Exempt from the
  mine-first rule: these fixes stand on your own code evidence.)
- **Wave 1 — daily-use core.** The features users touch every day.
- **Wave 2 — depth.** The next tier of features, ranked by user impact.
- **Wave 3 — polish / parity.** Long tail, edge cases, nice-to-haves.

Each wave = mine → gap list → build → device-verify. Never queue a wave's
build behind another wave's clip-generation-style bottleneck: waves are
sequential in scope, but the mining for the next wave can start while the
current wave builds.

## 2. Evidence tags

Tag every finding. No exceptions.

| Tag | Meaning |
|---|---|
| `[DEC-TARGET]` | Decompiled from a single targeted dex/classes file. Name the dex and whether the job finished. |
| `[DEC-PIPE]` | From the full batch-decompile pipeline (`scripts/decompile.py` output). |
| `[DEC-PIPE-PENDING]` | Full decompile not done yet; finding is static-only until the marker lands. |
| `[LAYOUT]` | Decoded compiled layout structure (view types, sizes, hierarchy). No artwork. |
| `[STRINGS]` | String-pool pattern mining — **paraphrased, never quoted verbatim**. |
| `[ASSET]` | File/asset inventory of the base APK. |
| `[WEB]` | Public documentation / prior reports. |
| `[INFERRED]` | Reasonable reading of static artefacts, not observed running. |

Re-check any `[DEC-PIPE-PENDING]` finding against `decompiled/<slug>/src/`
once its `.done` marker lands, before calling that feature final.

## 3. Mining steps (per target)

Run in this order. Stop at the step that answers the question — don't
decompile the world to find a toggle. The examples below are Android;
swap in your platform's row from `docs/platforms.md`.

0. **Pick the platform row.** Read `docs/platforms.md` for your target's
   format, extract step, REA coverage, and tools. If the row says REA
   coverage is partial or missing, read `docs/rea-gaps.md` for the fill.

1. **Identify.** `aapt2 dump badging` — package, version, SDKs, sizes.
   Record the verified package name. If the Play listing disagrees with
   the APK, the APK wins.
2. **Manifest.** `aapt2 dump xmltree` on `AndroidManifest.xml` — count
   activities, services, receivers. This is your screen/feature inventory.
3. **Resources.** `aapt2 dump resources` + asset listing — layouts,
   drawables, models, locales. Note what exists and what does not.
4. **Strings.** Streaming DEX string greps for the feature's vocabulary
   (e.g. `export`, `auto`, `erase`). Paraphrase patterns; note the dex
   file each pattern lives in — that tells you where to target next.
5. **Targeted decompile.** JADX on the single dex file holding the
   feature's classes (`jadx -d out classesN.dex`). Mine the exact classes:
   activities, fragments, ViewModels, entities/DAOs, engines/services.
   Record class names and structure, not code.
6. **Full decompile.** `scripts/decompile.py` for the whole app when a
   feature spans many classes or you need the full picture. Smallest app
   first; the script resumes with `.done` markers.
7. **Runtime (optional, separate tier).** Install on a real device, walk
   every screen, and note what static evidence got wrong. Runtime evidence
   outranks static evidence. Never install a modded/re-signed build as a
   reference — only the app as shipped. For API targets: record your own
   client's traffic (HAR/pcap), decode it, recover the schema by hand.
   Never intercept traffic you have no right to see.

## 4. Gap list

Turn findings into a ranked gap list (`templates/gap-map.md`):

- **Tier 1** — daily-use, highest user impact, feasible.
- **Tier 2** — important but narrower, or harder.
- **Tier 3** — long tail.

Each gap has: behaviour (what the user experiences), evidence (tags +
where), and an implementation note (how *you* will build it from original
code — never "copy X"). Rank by user impact, not by how interesting the
code is.

## 5. Per-app report

One `re-report.md` per reference app (`templates/re-report.md`): verified
package, evidence table (tool used per app), what was actually mined
(exact class/screen list), the gap list it feeds, and the unknowns.
A report that hides its unknowns is worse than no report.

## 6. Parallel track: REA

Run [REA](https://github.com/morluto/rea) in parallel with this method and
cross-check the two:

- JADX mining finds *structure* (classes, entities, flows).
- REA finds *behaviour* (runtime, UI scenarios, native analysis) and
  produces Evidence bundles with provenance.
- Where they disagree, the disagreement is a finding — investigate it,
  don't pick a side by habit.

REA needs its own setup (Node.js, `rea setup`, bring-your-own Hopper /
Ghidra / IDA for native work). It does not replace the steps above.
**And REA has gaps** — no iOS target, no C# decompilation, no Dart code,
no IL2CPP bodies, no live-intercept workflow, macOS-gated features on
Linux. See `docs/rea-gaps.md` for the verified list and how this method
fills each one. If a gap closes upstream, use REA for it and delete the
row. The full parity proof lives in `docs/rea-coverage.md`: every REA
capability area mapped to this repo's cover.

## 7. Build rules

- Original code only. Competitor code is never pasted, ported, or
  paraphrased line-by-line into your project.
- One speaker per dialogue clip, one feature per build step — keep changes
  small enough to verify.
- Device verification is the acceptance test. Disk evidence and simulated
  (screenshot) evidence are lower tiers.
- When a fix is claimed, name the files changed and the evidence that it
  works. A green test suite alone does not prove a feature works in use.
