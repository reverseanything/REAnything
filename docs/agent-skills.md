# Agent skills — install REAnything in your agent

The repo ships one canonical skill,
`.agents/skills/reanything/SKILL.md`, plus plugin manifests for
Claude Code, Codex, and Cursor that point at it. Installing the
skill supplies instructions; it does not register the MCP server
— the plugin install does that, or you register it by hand (below).

## What the skill does

The skill tells the agent the method: triage first
(`scripts/quick-mine.py`), mine in waves (inventory → strings →
layout → behaviour → gaps), tag every finding with its evidence,
report in the templates, and never cross the boundaries (no DRM,
no modded builds, no one else's backend, no copied code/strings/
branding). The full reference tables are in
`.agents/skills/reanything/references/` — the miner table is
generated from `method.json`, so it never goes stale.

## Claude Code

Plugin (marketplace, registers the MCP server too):

```
/plugin marketplace add reverseanything/REAnything
/plugin install reanything
```

Manual (skill only, no MCP registration):

```bash
cp -r .agents/skills/reanything ~/.claude/skills/
```

Then register the MCP server by hand in your client config
(stdio):

```json
{
  "mcpServers": {
    "reanything": {
      "command": "python3",
      "args": ["/absolute/path/to/REAnything/scripts/mcp-server.py"]
    }
  }
}
```

## Codex

Plugin: add the repo as a plugin source in Codex and install
`reanything` (`.codex-plugin/` carries the manifest and the MCP
config). Manual: copy `.agents/skills/reanything/` into your
skills directory and register the server with the same stdio
config as above.

## Cursor

Plugin: `.cursor-plugin/plugin.json` carries the manifest.
Manual: copy `.agents/skills/reanything/` into your Cursor
skills directory and register the MCP server as above.

## Any MCP client

Any client that speaks MCP over stdio can use the miners
without any plugin: `python3 scripts/mcp-server.py`. All 73
miners are tools; Python 3.9+ is the only requirement for the
core miners. The deep tier (Ghidra, ILSpy, Heimdall, GDRE,
Rizin) is bring-your-own — see `docs/byo-engines.md` and
`config/engines.yaml`.

## Honest limits

- The marketplace entries are provided but untested on a live
  client install until someone runs the commands above — if a
  host rejects the GitHub-source form, the manual copy path
  always works.
- One canonical skill file: the three plugin manifests point
  their `skills` field at `.agents/skills` instead of carrying
  copies, so the skill cannot drift between hosts.
- The skill describes the repo at its own version (see the
  `version` in the SKILL.md frontmatter). A skill installed
  from `main` may describe miners absent from an older release.
