# Evidence tags

Every finding carries one tag. A finding without a tag is not a
finding.

| Tag | Means |
|---|---|
| `[DEC-TARGET]` | Decompiled code from the target itself |
| `[DEC-PIPE]` | Output of a decompile/mine pipeline step |
| `[LAYOUT]` | Structure: headers, sections, tables, layout |
| `[STRINGS]` | String-pool counts and keyword-group hits |
| `[ASSET]` | Files inside the package (resources, assets) |
| `[WEB]` | Network evidence (HAR, pcap, endpoints) |
| `[INFERRED]` | A guess — always labelled, never presented as fact |

## Rules

- Counts only in reports — never paste verbatim strings, keys, or
  tokens from the target.
- `[INFERRED]` findings go in the gap list with the exact missing
  evidence named, not in the findings section as if proven.
- Reports use `templates/re-report.md`; the rebuild list uses
  `templates/gap-map.md`.
