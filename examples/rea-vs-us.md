# REA vs REAnything — same target, both tools, side by side

Target: `/bin/ls`, 142,312 bytes, SHA-256
`2726eb35864608ff34969fbf45ef4afcbba95eefed5ce5653c9c0124c4cd26cf`.
Everything below is from actual runs on 2026-11-29.

## REA: structured evidence, one command per question

```bash
rea inspect-elf-dependencies /bin/ls
rea inspect-binary-hardening /bin/ls
rea inspect-byte-entropy /bin/ls
```

Each command returns a structured evidence record (YAML) with an
`evidence_id`, the subject file with the same SHA-256, and the provider
name — e.g. `rea-elf-dependencies`, "REA ELF dependency parser". The
answers are precise and machine-readable. The cost: one command per
question, and you must know which command answers it (`rea search`
helps).

## REAnything: one command, one report

```bash
python3 scripts/quick-mine.py /bin/ls
```

```text
Detected: extension `none`, magic `elf`, size 142312 bytes.
File type: ELF 64-bit LSB pie executable, x86-64 ... stripped
SHA-256: 2726eb35864608ff34969fbf45ef4afcbba95eefed5ce5653c9c0124c4cd26cf
Entropy (first 1 MB): 5.93 / 8.0
Strings (len >= 4): 1114
```

Same SHA-256, same entropy (5.93), same file — one report, no command
hunting. Then the method takes over: waves, evidence tags, gap ranking,
and a rebuild plan in the templates. REA's evidence records feed the
same report as `[DEC-PIPE]` findings.

## What each is for

| | REA | REAnything |
|---|---|---|
| Answer shape | structured evidence record per command | one Markdown report per file |
| Asking | you pick the command (`rea search <term>`) | one command, it picks the miners |
| Depth | deep per-area analysis (Hopper/Ghidra/IDA) | triage + method + rebuild plan |
| iOS IPA | no target | `ipa-mine.py` |
| Live intercept | recorded captures only | mitmproxy workflow |
| As an MCP server | yes — the pitch | yes — `scripts/mcp-server.py`, 17 tools |
| Verifying parity | — | `scripts/check-parity.py` (206/206) |

Use both: REA for the deep per-area evidence, REAnything for the
triage, the workflow, and the rebuild. That is the parallel rule —
neither replaces the other.
