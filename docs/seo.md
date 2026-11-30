# SEO — how this repo ranks next to REA

REA (morluto/rea) is the ranking reference: ~473,000 GitHub stars, #1 on
GitHub Trending, created April 2026. Its description is "Reverse engineer
anything with agents, from app behavior down to native binaries", its
tagline is "One MCP for reverse engineering across binaries, applications,
and runtime behavior", and its pitch is "See a feature you like.
Understand how it works, down to the binary level."

People find REA by searching the same words over and over. This repo
uses those words — in its own sentences, never copied — so the same
searches surface it too, and the differentiators pull REA's users over.

## The ranking keywords

reverse engineering, reverse engineer anything, REA, MCP server, CLI,
native binaries, Android, APK, AAB, JADX, iOS, IPA, Windows PE, macOS
Mach-O, JavaScript, Electron, .NET assemblies, C# decompile, firmware,
Ghidra, Hopper, IDA, Frida, IL2CPP, Flutter, Dart, binary analysis,
evidence, coding agents, decompile, EVM, Solidity, Godot, Unity,
Go binary, Rust binary, Erlang BEAM, SQLite, SBOM, CycloneDX, Maven,
uImage, PE overlay, ELF notes, AI model, GGUF, safetensors, HAR, pcap,
YARA, bFLT, iNES, NES ROM, UF2, Playwright trace, SLSA, provenance,
Apple IPS, crash log, Ogg, RIFF, WAV, HarmonyOS, hap, kernel config,
Rizin, LabVIEW, RSRC, CUDA fatbin, PTX, JEB, wxapkg, NTFS, Node SEA,
Deno compile, Bun compile, sigrok, UART decode, RL environment,
environment manifest, signal recording, Bink, Bink 2, Vulkan pipeline
cache, QUIC, HTTP/3, kernel module, modinfo, UnityFS decompression,
Mach-O function starts, LC_FUNCTION_STARTS, SASS, SASS disassembly,
nvdisasm, cuobjdump, CUDA cubin, fatbin, sm_80.

## GitHub About description (set in repo settings on publish)

> Reverse engineer anything: a mine-then-build method + tools for
> Android APK, iOS IPA, Windows PE, macOS Mach-O, JavaScript, .NET,
> firmware. Pairs with REA — 219-command parity, one-command triage,
> AI-agent ready. Free, MIT.

## Website (GitHub Pages, free)

`docs/index.md` is the landing page and `docs/_config.yml` is the
Jekyll config (Cayman theme). Enable it in repo Settings → Pages →
"Deploy from a branch" → main → `/docs` folder. The site then
lives at <https://reverseanything.github.io/REAnything/>. Every
`docs/*.md` file becomes a page, so the landing page links to all
of them; keep the link table in `docs/index.md` in sync when a doc
is added or renamed.

## GitHub topics (set in repo settings on publish, max 20)

reverse-engineering, reverse-engineer-anything, rea, mcp, apk, ipa,
jadx, frida, ghidra, hopper, ida, il2cpp, flutter, dart, android, ios,
binary-analysis, firmware, electron, dotnet

## Where the keywords live

- **README first paragraph** — "Reverse engineer anything" + every
  platform + REA, in the first 3 lines. GitHub and Google both weight
  the top of the README.
- **README "What it can do"** — one heading per capability (APK, IPA,
  C#, EVM, Godot, Unity, Go, Rust, BEAM, firmware, AI models, SQLite,
  SBOM, Maven...), each in its own sentences. This is what ranks on
  multiple keywords: a search for "Godot reverse engineering" or
  "C# decompile" or "Go binary" lands on the matching heading.
- **README "REA vs REAnything" table** — the comparison page. People
  searching "REA alternative" or "REA vs" land here.
- **`method.json` keywords** — the machine-readable copy, so AI
  search and agents index the same terms.
- **Docs and script names** — `pe-mine`, `macho-mine`, `js-mine`,
  `ipa-mine`, `diff-apk`, `diff-bin` are the words people type.

## The differentiators (why a REA user clicks through)

1. **iOS IPA** — REA has no iOS target. Anyone searching "iOS reverse
   engineering" finds a gap REA leaves open and we fill.
2. **One command** — `quick-mine` triages any file. REA needs setup +
   a command per job.
3. **Method, not just tools** — waves, evidence tags, gap ranking,
   device verification. REA gives commands; we give the workflow.
4. **219/219 parity, self-checked** — the claim is a script anyone can
   run, not a slogan.
5. **The deep cuts REA stops short on** — real C# instead of CIL,
   full Solidity instead of selectors, Godot project recovery
   instead of PCK inventory, AAB instead of APK-only. Each one is a
   search term of its own ("C# decompile", "EVM decompile",
   "Godot reverse engineering") that lands on the README heading
   for it.
6. **SASS disassembly** — REA's own doc puts it outside coverage;
   this repo does it (inventory in pure Python, decode via
   nvdisasm). Anyone searching "SASS disassembly" or "CUDA cubin
   reverse engineering" finds a gap REA leaves open and we fill.

## Rules

- Same keywords, our own sentences. Never copy REA's description,
  tagline, or README text.
- No keyword stuffing: if a sentence reads like a tag list, rewrite it.
- Every ranking claim must be verifiable on disk (`check-parity.py`,
  fresh-clone runs). A claim Google can check and we cannot prove is
  worse than no claim.
