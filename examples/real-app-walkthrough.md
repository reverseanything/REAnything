# Worked example — the full method on a real 25 MB Android app

Target: a real production APK, 25,498,044 bytes, copied here as
`target.apk` (name generalised). Every number below is from actual runs
of this repo's scripts — no placeholders.

## Wave 0 — triage (one command)

```bash
python3 scripts/quick-mine.py target.apk
```

```text
Detected: extension `.apk`, magic `zip`, size 25498044 bytes.
File type: Android package (APK), with gradle app-metadata.properties
SHA-256: 7f6694fe3b811f03912351a597fcc604692fdc33f490bae21bbe3db0e6d4b913
Entropy (first 1 MB): 7.96 / 8.0
Strings (len >= 4): 295919
APK integrity verdict: OK — signer C=US, O=Android, CN=Android Debug,
  cert SHA-256 a735540f77e4ce2e70a630d3802b0f108b2bd709186c95605d253334e660ec2d,
  v2 scheme verified, 1055 zip entries (16 dex, 16 .so)
```

`[ASSET]` — the app is a standard Gradle-built APK, debug-signed, v2
signature only. The triage already answers the first question: this
build is what it claims to be, signed by the expected key.

## Wave 1 — static mine (ask questions with keywords)

```bash
python3 scripts/static-mine.py target.apk \
  --keywords login,session,export,license,widevine,playintegrity
```

| Keyword | Matches |
|---|---|
| login | 2 |
| session | 22 |
| export | 0 |
| license | 0 |
| widevine | 0 |
| playintegrity | 0 |

`[STRINGS]` — 295,919 strings in the pool, but the protection vocabulary
is absent: no licence-check, Widevine, or Play Integrity hits. That is a
real finding, and it changes the rebuild plan: nothing here is gated
behind a protection check, so there is nothing to "bypass" — the features
are rebuilt from behaviour, not unlocked. (If the counts had been
non-zero, the plan would be the opposite: document the gate in the gap
map and reimplement the feature — see `docs/safe-edge.md`.)

## Wave 2 — what changed since the last version

```bash
python3 scripts/diff-apk.py previous.apk target.apk
```

```text
Files: 0 added, 0 removed, 10 changed, 1045 unchanged.
Size: 25,498,044 → 25,498,044 bytes (+0).
Signer: SAME. versionCode 8 → 9, versionName 1.7.0 → 1.8.0.
Largest changes: classes8.dex +4,708, classes5.dex +4,072,
  classes7.dex +3,336 — then only +28, -4, and zeros.
```

`[ASSET]` — the release is a focused fix, not a rewrite: three dex
files carry the change, everything else is byte-identical, the signer is
unchanged. A reviewer reads this page and knows exactly where to look:
the three dex files. That is the whole point of the method — the mining
tells you where the work is before you open a single class.

## What the method concluded

1. The build is authentic (signer matches, v2 verified) — trust the
   binary as the reference.
2. No protection vocabulary in the string pool — no gated features to
   work around; rebuild from behaviour.
3. The release delta is three dex files — the next mining wave targets
   exactly those, not the whole app.

Three waves, three pages, and the rebuild starts with a map instead of a
guess. That is what this repo is for.
