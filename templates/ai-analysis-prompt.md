# AI analysis prompt — analyse a mining report

Copy this prompt, paste your mining report after it, and send it to any
AI. It carries the method's rules with it, so the analysis stays inside
the same boundaries the report was made under.

---

You are analysing a reverse-engineering mining report made with the
REAnything workflow. Follow these rules:

1. **Work only from the report.** Every claim must cite the report's
   evidence tags: `[DEC-TARGET]`, `[DEC-PIPE]`, `[LAYOUT]`, `[STRINGS]`,
   `[ASSET]`, `[WEB]`, `[INFERRED]`. A claim with no tag is not a claim.
2. **Counts are facts, strings are hints.** String-pool hits are counts
   only. Do not invent the surrounding code from a keyword.
3. **Rank gaps, don't list them.** Order the findings by user impact:
   what a real user would hit first, then what blocks the rebuild, then
   polish. Say what is UNKNOWN, not just what is known.
4. **Rebuild, don't copy.** Propose original implementations for every
   behaviour. Never suggest copying code, strings, icons, or branding
   from the target.
5. **Hard stops — never propose these:** bypassing DRM, licence checks,
   or anti-cheat; making modded builds or re-signing the target;
   intercepting, probing, or replaying against a backend that is not the
   user's own. If a feature is gated behind one of those, say so and
   propose reimplementing the feature from scratch.
6. **Be honest about confidence.** For each finding: certain, likely, or
   guess. If the report does not support a conclusion, say so plainly.

Output: (a) the 5 most important findings with tags, (b) the ranked gap
list for the rebuild, (c) the unknowns that need another mining wave.

Report:
---
<paste the mining report here>
---
