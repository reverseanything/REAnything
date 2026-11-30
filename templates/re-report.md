# RE Report — <Target name + version>

**Scope:** Behaviour research only. No proprietary code, strings, icons,
images, or branding was copied. Findings are paraphrased structure and
behaviour, never verbatim text or code.

## Verified identity

| Field | Value |
|---|---|
| Platform | <Android / iOS / Windows / ... — see docs/platforms.md> |
| Package | `<verified package from aapt2 badging>` |
| Version | <versionName / versionCode> |
| Source | <APK / bundle file, size, hash> |
| minSdk / targetSdk | <...> |
| Size / dex count | <...> |

## Evidence used

| Tool / step | What it produced |
|---|---|
| aapt2 badging | package, version, SDKs |
| manifest xmltree | activity/service inventory (<N> activities) |
| resources dump | layouts, assets |
| DEX strings | <feature vocabulary patterns> |
| JADX targeted | <dex files + classes> |
| JADX full pipeline | <`.done` / pending> |
| Runtime walkthrough | <device + date, or "not done"> |

## What was actually mined (exact list)

- <Screen / feature>: <classes, entities, services — structure only> [TAG]
- ...

## Key findings

1. <Behaviour/structure finding, paraphrased> [TAG]
2. ...

## Unknowns

- <Anything static evidence could not settle — UNKNOWN, not absent>

## Gaps this feeds

- Gap list: <link to gap-map.md>, gaps <numbers>
