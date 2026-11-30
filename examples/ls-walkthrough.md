# Worked example — mining `/bin/ls` with `static-mine.py`

A full pass of the method on a target we own, so you can see every step
produce real evidence. No reference app, no proprietary code — just the
system's own `ls`.

## 1. Run the miner

```bash
python3 scripts/static-mine.py /bin/ls --keywords version,error --out /tmp/ls-mine.md
```

## 2. What came back (real output, 2026-11-29)

| Field | Value |
|---|---|
| File type | `ELF 64-bit LSB pie executable, x86-64, ... stripped` |
| Size | 142312 bytes |
| SHA-256 | `2726eb35864608ff34969fbf45ef4afcbba95eefed5ce5653c9c0124c4cd26cf` |
| Entropy (first 1 MB) | 5.93 / 8.0 |
| Strings (len >= 4) | 1114 |
| Keyword hits | `version`: 6, `error`: 3 (`[STRINGS]`, counts only) |

Nothing here is a finding yet — it is inventory. The sheet is the
`[ASSET]` + `[STRINGS]` evidence a report would cite.

## 3. File it as a gap-map entry (illustrative)

```markdown
### Tier 1 — daily-use

1. **List directory contents with options** — Target: `/bin/ls` [ASSET +
   STRINGS]. Behaviour: lists files; flags change sorting, format, and
   detail. Implementation note: reimplement as your own listing command
   with the same flags users expect — original code, same behaviour.
```

## 4. What this proves

- The script runs on any binary with zero setup beyond Python +
  `file`/`strings`.
- The evidence sheet carries everything a report needs to cite it:
  type, size, hash, entropy, string counts.
- The gap entry is the bridge from evidence to build: behaviour first,
  implementation note second, never a copy.

## 5. Try it on your own target

```bash
python3 scripts/static-mine.py <your-binary> --keyword-file keywords.txt
```

`keywords.txt` format — one group per line:

```text
auth: login, session, token
export: share, pdf, drive
```
