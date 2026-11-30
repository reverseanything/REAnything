# Safe edge — what you CAN do near DRM, modded builds, and other people's backends

Three areas are **out** as goals: breaking DRM or licence checks, making
modded builds, attacking someone else's backend. REA refuses the same
three (see its DISCLAIMER.md). This doc is the safe edge around them —
the work that is lawful, useful day to day, and already in this repo.

## 1. DRM / protection — inventory it, don't break it

**Safe, do this:**

- **Protection inventory.** Before rebuilding a feature, find out whether
  it is gated. Mine the binary for the protection vocabulary and count
  the hits (never dump the code):
  `python3 scripts/static-mine.py app.apk --keywords widevine,playintegrity,safetynet,license,verify,checklicense`
  Then `inspect-binary-hardening` in REA for the hardening flags. Record
  the result as a gap: "feature X is gated behind a licence check —
  reimplement the feature from scratch, do not bypass the check."
- **Protect your own app.** The same knowledge builds protection instead
  of breaking it: Play Integrity / Play Licensing for your own releases,
  your own server-side licence check, obfuscation + hardening flags on
  your own build. Write the checklist in your gap map as a feature to
  build, not a lock to pick.

**Out:** stripping, patching, or bypassing any protection; distributing a
build with the check removed; sharing keys or tokens found in a target.

## 2. Modded builds — detect them, don't make them

**Safe, do this:**

- **Tamper detection.** A re-signed mod looks identical in a file
  manager — the certificate is the only thing that tells it apart.
  `python3 scripts/verify-apk-integrity.py suspicious.apk --expect-cert <official SHA-256>`
  FAIL on mismatch = re-signed. We caught exactly this in the wild:
  two builds claiming to be official turned out re-signed — different
  signer names against the official certificate. The script's whole job
  is that one comparison.
- **Verify your own build.** Same command, your own expected cert:
  proves the APK you ship is signed with your key and nobody swapped it
  on the way to the device.
- **Design for legitimate extension.** If users want mods, give them a
  lawful path: themes, config files, a plugin interface in your own app.
  A moddable app you designed beats a modded build someone else made.

**Out:** building, distributing, or installing a modded build of someone
else's app; re-signing another developer's APK; publishing a build with
someone else's branding.

## 3. Other people's backends — your traffic, your server, or permission

**Safe, do this:**

- **Your own traffic.** `docs/live-intercept.md` — mitmproxy on a device
  you own, against an app you own or are authorized to test. Inventory
  the endpoints, recover the schema by hand, file it as `[WEB]` evidence.
- **Rebuild against a public or your own API.** The lawful rebuild path:
  observe your own client's calls → write your own client → point it at
  a documented public API or a backend you control. The observation is
  research; the new client is your code.
- **Authorized testing only.** If a backend is not yours, you need
  written permission with a scope: what you may test, what is off
  limits, where to report. No permission = no testing. Keep the
  permission with the report.

**Out:** intercepting someone else's traffic, replaying captured
credentials or tokens against a service you don't own, probing or
disrupting a live backend, publishing raw captures (they contain tokens
and personal data).

## The rule in one line

If the work needs someone else's key, someone else's signature, or
someone else's server without their say-so — it is out. Everything that
stays on your side of that line is in this repo.
