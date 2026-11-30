# Bring-your-own engines — the user's options

Some things cannot be done for free on this machine. For those,
the repo gives the user an option instead of a dead end. The
config lives in `config/engines.yaml`.

## Hopper (commercial — macOS 12+ AND x86_64 Linux)

Correction to our own earlier note: Hopper is **not** macOS-only.
REA's own `getting-started/installation.md` says its automated
installer supports macOS 12+ and x86_64 hosts running Ubuntu
24.04+, Fedora 41+, Nobara 44+, Arch, CachyOS, or Omarchy. It is
a paid licence, but a free demo exists (vendor-defined limits)
on hopperapp.com. The demo could not be fetched from this VM —
hopperapp.com blocks direct downloads (403) — so
`scripts/hopper-mine.py` is verified on the absent path plus a
synthetic export, not on real Hopper.

**Your option:** if you have Hopper (Mac or Linux), export the
disassembly and run `python3 scripts/hopper-mine.py export.txt`.
It inventories procedures, instructions, and symbols the same
way `ghidra-mine.py` inventories a Ghidra analysis. Ghidra
already covers Hopper's job for free, so this is a convenience,
not a gap.

## JEB (commercial — bring your own, same as REA)

JEB is paid and REA does not ship it either: REA drives a
caller-started JEB client serving MCP (`REA_JEB_MCP_URL`).
`scripts/jeb-mine.py` does exactly the same — it probes the
MCP server and reports the advertised tools, never opening a
project or fabricating units. If no JEB is running it reports
cleanly, exit 0.

## IDA Pro (commercial)

IDA needs a paid licence. There is no free IDA.

**Your option:** if you own IDA, export the disassembly
(File > Produce file > Create ASM file) and run
`python3 scripts/ida-mine.py exported.asm`. It inventories the
export — function count, instruction counts, largest functions —
the same way `ghidra-mine.py` inventories a Ghidra analysis.
Ghidra covers IDA's job for free, so again this is a convenience.

## Dart code recovery (nobody can do it)

No decompiler exists for Dart AOT snapshots — not in REA, not
anywhere public. The snapshot's code section is machine code with
no metadata linking it back to Dart source.

**Your option:** two things, both already in the repo.
`scripts/dart-mine.py` gives the string-pool level (Flutter
detection, Dart VM version, marker counts). `scripts/frida-mine.py`
gives the runtime level: attach to the running app and enumerate
its loaded modules and exports. That is the furthest anyone gets
with Dart today, and the repo says so instead of faking a
decompiler.

## Godot script decompilation (free — do it)

GDScript decompilation is possible with GDRE / gdsdecomp
(free, open-source). `scripts/godot-decomp.py` runs it on a
`.gdsc` file and reports the functions and lines it recovers.
See `docs/deep-analysis.md` for setup.

## Rizin (free — installed from upstream, not in Ubuntu/Debian)

Rizin is not shipped in Ubuntu 24.04 or in Debian main at all
(checked 2026-11-29: `apt-cache search` finds nothing, the
Debian pool directory 404s, and the trixie/bookworm/sid package
indexes contain no rizin stanza). `apt-get update` does not fix
it — there is simply no package.

**Installed here:** Rizin 0.9.1 from the upstream GitHub release
(static x86_64 tarball) at
`~/workspace/app-venture/tools/rizin/`, and `scripts/rizin-mine.py`
runs it headless (`-AA` + `aflj`, `scr.color=false` or the JSON
is unparseable) and reports the function inventory — 318
functions on /bin/ls vs Ghidra's 412, same order of magnitude.
Ghidra already covers the job for free, so this is a
convenience, not a gap.

## What is not an option

DRM circumvention, licence bypass, modded builds, and attacking
someone else's backend are not options in this repo — not as a
free tool and not as a paid one. REA refuses them too.
