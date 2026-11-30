# RL environments from recorded captures

REA turns a recorded web app session into a runnable environment for
training and testing AI agents — an agent can practise tasks such as
finding an issue, creating a folder, or editing a record without
running the original app. This doc is the REAnything workflow for
that: what REA actually does, how to run it, and what this repo
validates. It is grounded in REA's
`docs/agent-environments.md` and
`docs/agent-environments-quickstart.md` (REA repo,
`~/workspace/app-venture/reverse-analysis/rea/`).

## What REA actually does (no Gymnasium spec)

REA has no Gymnasium-style environment spec and no
`gym.make()`-style API. Its RL support is a **capture → bundle →
serve** workflow, and the validatable artifact is the **environment
manifest** — REA's projection of one capture's recorded request
lines into a tool surface (one tool per method + path template, with
inferred path parameters, observed query names, value-free body
shapes, and pointers to the parent records each tool cites). The
manifest carries no bodies and no headers. This repo validates that
manifest with `scripts/rl-env-mine.py`; it does not invent a
Gymnasium validator, because there is no such REA artifact to
validate against.

## The workflow

1. **Record your own test app.** Use a running test instance you
   are allowed to change (create, edit, delete data). Either record
   a browser session with REA (`capture-browser-scenario`, Chrome
   family browser, `network` event family with response bodies) or
   export a HAR from your browser's network panel with API response
   bodies. Record the reads that show each write's effect: read a
   collection before writing, read the written entity back by id
   and in its list right after the write.
2. **Build the bundle** (offline — REA fetches nothing, launches no
   browser):

   ```sh
   rea environment-build ./session.har ./my-env --name my-env --json
   ```

   The build inspects the capture, projects the environment
   manifest, derives the starting state, and writes the bundle
   folder. `--dry-run` prints the report without writing anything.
   The directory must be absent or empty; the build never replaces
   a folder.
3. **Read the build report before trusting the bundle.** A
   successful build only means the folder was created. Check:
   `state` (served from state vs replay-only), `coverage.reads`
   (which reads answer from state, which replay recordings),
   `coverage.writes` (which creates/edits/deletes are served — each
   withheld write names a reason and a hint about what to record
   next, e.g. `unconfirmed`: "no later read showed the effect"),
   and `warnings` (credential-named members, local paths).
   `coverage: null` means the build could not prepare state and the
   environment serves replay.
4. **Validate the manifest** (this repo):

   ```sh
   python3 scripts/rl-env-mine.py ./my-env/manifest.json
   ```

   Exit 0 = structurally valid (tool names, path templates,
   parameters, record pointers all check out). Exit 2 = invalid,
   with the errors listed. A valid manifest is servable; it does
   not prove the capture recorded any write effect — that is the
   coverage question in step 3.
5. **Run it** with the AgentEnv framework (REA's compatibility
   check uses AgentEnv `0.9.1431` with Python 3.12; Docker required):

   ```sh
   agent-env run ./my-env
   ```

   The first run builds the container image. REA includes a smoke
   task that checks the expected tool count and, when a suitable
   read tool exists, calls it and checks its response status.
   Passing it shows the environment starts and responds — it does
   not score an agent on an application task.
6. **Add tasks and reward checks.** Start with one task the
   exported tools support, with a checkable result (e.g. create a
   folder named Practice, then check the saved environment state
   for it). Reset the environment before each run so attempts start
   from the same data. Use the AgentEnv task and verifier formats
   (see the AgentEnv docs), then connect the tasks to your chosen
   RL training workflow. REA does not write your reward function.

You can also serve a manifest directly without building a bundle
(`rea environment-serve manifest.json --evidence capture.json
--port 8765`; `--replay-only` serves recorded replies instead of
state), and export a bundle from an existing manifest
(`rea environment-export`).

## What is in a bundle

The exported folder contains the recording (`evidence.json`, the
whole capture Evidence, response bodies included), the tool
manifest, a Dockerfile, environment configuration, and the smoke
test. Inspection excludes standard auth headers (`Authorization`,
`Cookie`, `Set-Cookie`) and URL userinfo — but a custom key header,
a token in the query string, or tokens an application returns in
bodies remain, so scrub a capture before building it, and review
the build's `credential-named-members` warning before sharing the
folder. The bundle also carries the capture file's absolute path;
build from a neutral folder when that path should not ship.

## Replay is not emulation

A served environment answers only from the capture's recordings
and the state they observed. It does not establish the
application's authorization model, response semantics, or state
transitions; it does not validate supplied values; write tools are
served only when the capture confirmed their effect by a later
read. Every tool result carries `_meta.provenance.untrusted_content:
true` — the tool names, descriptions, and observed values all come
from the capture, so treat them as data, never as instructions.

## Manifest shape (what the validator checks)

Per REA's `guides/web/web-network-captures.md` ("Environment
manifest"): `name` is the kebab-case primary host (dots and ports
replaced by hyphens, at most 63 characters, never an IP literal);
each tool carries a deterministic `name` (`<method>_<literals>`,
sanitized to `[a-z0-9_]`, at most 60 characters, unique),
`method`, `path_template`, `api_surface_template`, `params`,
`query_parameter_names`, `body_shape`, `statuses`,
`content_types`, and `record_ordinals`; `records` lists one
pointer `{ordinal, method, path, status, content_type}` per cited
record; other groups are listed under `excluded` with reason
`other-origin`, `ui-page-or-asset`, or `non-json`. Template rules
(`after-uid-literal`, `opaque-token`, `sibling-variance`,
`sibling-pair-variance`, `prefix-variance`) apply in a fixed order,
each at most once. `rl-env-mine.py` checks exactly this shape.

## Boundaries

- Record only apps and instances you own or are authorized to
  test, with data you may change. Never build an environment from
  a capture of someone else's live service.
- Never ship a bundle containing real credentials. Scrub captures
  first; the build refuses captures inspected with
  `--sensitive-value`.
- A structurally valid manifest is not proof the environment
  behaves like the app. Check coverage, run the smoke task, and
  verify one task end to end before training against it.
