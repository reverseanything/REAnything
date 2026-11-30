# Releases — how to cut one

Releases are version tags. The `release` workflow
(`.github/workflows/release.yml`) does the rest: sanity checks,
a `git archive` tarball, a smoke test of the tarball, and the
GitHub Release with the tarball attached.

## Cutting a release

1. Bump the version in `method.json` (and the SKILL.md
   frontmatter if the skill changed), add a CHANGELOG.md entry,
   and a roadmap entry. Commit.
2. Create the tag in the GitHub web UI — no push access needed:
   repo → Releases → Draft a new release → "Choose a tag" →
   type `v0.19.0` (or the new version) → "Create new tag" →
   set the title to the version → Publish release. The workflow
   runs on the tag push.
   - Local alternative (needs push access, which this repo's
     connector does not have): `git tag v0.19.0 && git push
     origin v0.19.0`.
3. Watch the Actions tab: the `release` job and the `verify`
   job both run on the tag push. The release appears only after
   the release job passes.
4. Check the release page: the tarball
   `reanything-v0.19.0.tar.gz` must be attached, and the smoke
   test in the log must show a quick-mine report written.

## What the tarball contains

`git archive` of the tagged tree: `scripts/`, `docs/`,
`templates/`, `examples/`, `config/`, `method.json`,
`README.md`, `LICENSE`, `install.sh`, the skill bundle, and the
plugin manifests. Tracked files only — no `.git`, no
`__pycache__`, no fixtures (those live outside the repo).

## Version discipline

- Minor bump (`0.18.0` → `0.19.0`) per round of work, matching
  CHANGELOG.md and the roadmap. Patch bumps are for fixes
  only.
- The workflow asserts `method.json`'s version equals the tag
  (without the `v`). If they disagree, the release fails —
  fix the version, re-tag.
- Never re-use a tag. A bad release gets a new version, not a
  force-pushed tag.

## PyPI

Not wired yet. The PyPI prep (Phase 6) adds `pyproject.toml`
so `pip install reanything` can work, but publishing needs the
owner's PyPI account and token — no account exists yet, and no
token is stored anywhere. When it exists: build with
`python3 -m build`, upload with `twine`, and the release
workflow gains a PyPI step.
