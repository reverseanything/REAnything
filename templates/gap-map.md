# Combined Gap List — <your project> (from reverse-analysis, <date>)

**Scope:** Behaviour research only. No proprietary code, strings, icons,
images, or branding was copied from any competitor. Implementations must be
original code.
**Baseline:** <your app + version the gaps are measured against>.

## Evidence honesty — what was actually analysed

| App | Verified package | Evidence | Toolset actually used |
|---|---|---|---|
| <App + version> | `<package>` | APK (static) + WEB / Runtime | aapt2 badging, manifest xmltree, resources dump, DEX strings, JADX |
| <App + version> | `<package>` | ... | ... |

**Unknowns (statically unverifiable):** <e.g. exact font-scaling behaviour,
low-RAM behaviour, runtime camera-trigger details> — these are UNKNOWN, not
absent.

**Per-app reports:** <links to re-report.md files>

## Gaps, ranked by user impact

### Tier 1 — daily-use (highest impact, feasible)

1. **<Gap name>** — Competitors: <apps> [<tags>]. Behaviour: <what the user
   experiences>. Implementation note: <how you build it, original code>.
2. **<Gap name>** — ...

### Tier 2 — important, narrower or harder

1. **<Gap name>** — ...

### Tier 3 — long tail

1. **<Gap name>** — ...
