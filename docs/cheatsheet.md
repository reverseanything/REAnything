# Cheat sheet — REAnything

One page. Everything you run in a normal week.

## Triage

```bash
python3 scripts/quick-mine.py <file>                 # detect + mine + report
python3 scripts/quick-mine.py app.apk --deep         # + full JADX decompile
python3 scripts/quick-mine.py app.apk --expect-cert <sha256>
```

## Mine

```bash
python3 scripts/static-mine.py <binary> --keywords login,session,export
python3 scripts/decompile.py app.apk --out decompiled        # Android batch
python3 scripts/decompile.py app.apk --dry-run                # plan only
python3 scripts/ipa-mine.py app.ipa --keywords version,error  # iOS
python3 scripts/pe-mine.py program.exe                        # Windows PE
python3 scripts/macho-mine.py program                         # macOS Mach-O + LC_FUNCTION_STARTS
python3 scripts/js-mine.py bundle.js                          # JS bundle
python3 scripts/pyc-mine.py module.pyc                        # Python bytecode
python3 scripts/archive-mine.py package.deb                   # zip/tar/deb
python3 scripts/wasm-mine.py module.wasm                      # WASM
python3 scripts/godot-mine.py game.pck                        # Godot pack
python3 scripts/fw-mine.py firmware.bin                       # firmware image
python3 scripts/dotnet-mine.py library.dll                    # .NET assembly
python3 scripts/native-mine.py /bin/ls                        # ELF symbols + hardening
python3 scripts/disasm-mine.py /bin/ls                        # Capstone instructions
python3 scripts/ghidra-mine.py /bin/ls                        # Ghidra functions + decompile
python3 scripts/frida-mine.py --spawn /bin/sleep 30           # Frida modules + exports
python3 scripts/il2cpp-mine.py global-metadata.dat            # IL2CPP metadata
python3 scripts/electron-mine.py app.asar                     # Electron asar
python3 scripts/dart-mine.py libapp.so                        # Flutter/Dart markers
python3 scripts/cil-mine.py library.dll                       # .NET CIL opcodes
python3 scripts/csharp-mine.py library.dll                    # real C# (ILSpy)
python3 scripts/wasm-decomp.py module.wasm                    # WASM decompile
python3 scripts/fw-carve.py firmware.bin                      # firmware carving
python3 scripts/evm-mine.py contract.hex                      # EVM decompile
python3 scripts/godot-decomp.py script.gdc                    # GDScript recovery
python3 scripts/godot-recover.py game.pck                     # full Godot recovery
python3 scripts/aab-mine.py app-release.aab                   # AAB inventory
python3 scripts/har-mine.py capture.har                       # HAR inventory
python3 scripts/pcap-mine.py capture.pcap                     # packet inventory + QUIC long headers
python3 scripts/model-mine.py model.safetensors               # model inventory
python3 scripts/unity-mine.py game.unity3d                    # Unity bundle inventory + block decode
python3 scripts/go-mine.py hello                              # Go buildinfo
python3 scripts/rust-mine.py rg                               # rustc version
python3 scripts/beam-mine.py my_module.beam                   # BEAM inventory
python3 scripts/sqlite-mine.py app.db                          # SQLite schema
python3 scripts/sbom-mine.py sbom.json                         # CycloneDX inventory
python3 scripts/maven-mine.py pom.xml                          # Maven coordinates
python3 scripts/uimage-mine.py firmware.bin                    # uImage header
python3 scripts/elf-notes-mine.py /bin/ls                      # ELF notes/unwind
python3 scripts/pe-overlay-mine.py app.exe                     # PE overlay
python3 scripts/yara-mine.py /bin/ls --rules rules.yar         # YARA matches
python3 scripts/bflt-mine.py app.bflt                          # bFLT header
python3 scripts/ines-mine.py game.nes                          # iNES header
python3 scripts/uf2-mine.py firmware.uf2                       # UF2 inventory
python3 scripts/playwright-mine.py trace.zip                   # Playwright trace
python3 scripts/provenance-mine.py attestation.json            # SLSA provenance
python3 scripts/ips-mine.py crash.ips                          # Apple crash log
python3 scripts/media-mine.py tone.wav                         # RIFF/WAV + Ogg + Bink 2 + Vulkan cache
python3 scripts/hap-mine.py app.hap                            # HarmonyOS bundle
python3 scripts/kernel-config-mine.py config-7.0.0-44-generic  # kernel config
python3 scripts/modinfo-mine.py module.ko                      # kernel module .modinfo
python3 scripts/labview-mine.py app.vi                        # LabVIEW RSRC
python3 scripts/gpu-mine.py kernel.ptx                        # PTX / fatbin / ELF GPU
python3 scripts/sass-mine.py kernel.cubin                     # SASS inventory + decode (nvdisasm BYO)
python3 scripts/wxapkg-mine.py app.wxapkg                     # WeChat package
python3 scripts/signal-mine.py capture.vcd                    # sigrok UART decode
python3 scripts/rizin-mine.py /bin/ls                         # Rizin functions
python3 scripts/jeb-mine.py                                   # JEB MCP probe (BYO)
python3 scripts/hopper-mine.py export.txt                     # Hopper export (BYO)
python3 scripts/ntfs-mine.py volume.img                       # NTFS $MFT inventory
python3 scripts/sea-mine.py hello-sea                         # Node SEA blob
python3 scripts/deno-mine.py hello-deno                       # Deno standalone
python3 scripts/bun-mine.py hello-bun                         # Bun standalone
python3 scripts/rl-env-mine.py manifest.json                  # RL manifest check
python3 scripts/ida-mine.py exported.asm                      # IDA .asm export
python3 scripts/mcp-server.py                                # MCP server (stdio)
```

## Verify

```bash
python3 scripts/verify-apk-integrity.py app.apk --expect-cert <sha256>
python3 scripts/diff-apk.py old.apk new.apk --out diff.md    # what changed
python3 scripts/check-parity.py                              # 219/219?
```

## Report

```bash
python3 scripts/make-demo-svg.py                             # regenerate assets/demo.svg
# templates/mining-wave.md  — per-wave findings
# templates/gap-map.md      — ranked rebuild list
# templates/re-report.md    — per-target report
# templates/ai-analysis-prompt.md — analyse a report with any AI
```

## REA (parallel track)

```bash
rea --version            # 7.0.0 here
rea capabilities         # what this machine can do
rea doctor               # when setup fails
rea search <term>        # find the command for a job
```

## Rules

- Counts only in reports — never verbatim strings, keys, or tokens.
- Tag every finding: `[DEC-TARGET]` `[DEC-PIPE]` `[LAYOUT]` `[STRINGS]`
  `[ASSET]` `[WEB]` `[INFERRED]`.
- Unknowns stay UNKNOWN. Never "absent".
- Out, always: DRM/licence bypass, modded builds, someone else's
  backend. The safe edge is `docs/safe-edge.md`.
