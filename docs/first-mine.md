# Your first mine — 10 minutes, three targets, zero setup beyond this repo

You will mine three real targets and end with a report you could hand to
someone. Every expected output below is real — copied from actual runs.

## Minute 0–2: one command, one report

```bash
sh install.sh
python3 scripts/quick-mine.py /bin/ls
```

You get `reports/ls-<date>.md`. It should say:

```text
Detected: extension `none`, magic `elf`, size 142312 bytes.
File type: ELF 64-bit LSB pie executable, x86-64 ... stripped
SHA-256: 2726eb35864608ff34969fbf45ef4afcbba95eefed5ce5653c9c0124c4cd26cf
Entropy (first 1 MB): 5.93 / 8.0
Strings (len >= 4): 1114
```

That is the whole day-to-day workflow: drop a file, read the report.

## Minute 2–5: ask a question with keywords

```bash
python3 scripts/static-mine.py /bin/ls --keywords version,error
```

You get counts, not strings: `version` and `error` hit counts for the
string pool. Counts are the evidence; the matching lines you look at
yourself with `strings` + `grep`, then paraphrase. Never paste verbatim
strings into a report.

## Minute 5–8: an iOS app (synthetic, so you can follow along)

Make a test IPA — any `.app` folder zipped as `Payload/*.app` works:

```bash
mkdir -p /tmp/TestApp/Payload/Test.app
cp /bin/ls /tmp/TestApp/Payload/Test.app/Test
# write a minimal Info.plist (see docs/method.md for the shape)
cd /tmp/TestApp && zip -qr /tmp/Test.ipa Payload
python3 scripts/ipa-mine.py /tmp/Test.ipa --keywords version,error
```

Expected: bundle id, version `1.0 (1)`, 2 bundle files, 1114 strings in
the executable, `version` 8 hits, `error` 3 hits. REA has no iOS target —
this script is the fill.

## Minute 8–10: a real Android app

```bash
python3 scripts/quick-mine.py target.apk
python3 scripts/diff-apk.py previous.apk target.apk
```

On a real 25 MB app the triage says: 25,498,044 bytes, entropy 7.96,
295,919 strings, 1,055 zip entries (16 dex, 16 .so), signature verdict
OK. The diff against the previous version says: 0 added, 0 removed, 10
changed, 1,045 unchanged, SAME signer, versionCode 8 → 9 — and the
largest change is one dex file, +4,708 bytes. That is the story of the
release, in one page. The full worked example is
`examples/real-app-walkthrough.md`.

## What you just learned

- **Triage first** (`quick-mine`), details later.
- **Counts are evidence.** A keyword count tells you where to look; the
  code tells you what it means.
- **Verify the signer.** A re-signed build looks identical in a file
  manager. The certificate is the only thing that tells it apart.

Next: `docs/method.md` for the waves, `docs/cheatsheet.md` for the
commands, `templates/re-report.md` for filing what you find.
