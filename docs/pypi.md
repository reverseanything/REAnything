# PyPI — install REAnything with pip

The repo is packaged for PyPI, but **not published yet**:
publishing needs the owner's PyPI account and token, and no
account exists. Everything below works locally today; the
publish step is the only part waiting on the owner.

## Install from the repo

```bash
bash tools/make-pypi-layout.sh   # copies scripts/ -> src/reanything/miners/
pip install .                    # installs `reanything` + `reanything-mcp`
```

The layout script is idempotent and rebuilds the miners dir
from scratch every run, so a deleted or renamed script cannot
linger in the package. The generated files
(`src/reanything/miners/`, `src/reanything/_version.py`) are
git-ignored build artifacts — the source of truth stays
`scripts/` + `method.json`.

Then:

```bash
reanything --version              # 0.22.0
reanything --list                 # 76 miners
reanything quick-mine <file>      # one-command triage
reanything sass-mine f.cubin      # any miner, by name
reanything mcp                    # the MCP server on stdio
```

`reanything <miner>` shells out to the bundled miner script,
so behaviour, exit codes, and output are identical to running
`scripts/<miner>.py` directly. Python 3.10+ is required;
there are no third-party dependencies (stdlib only). The deep
tier (Ghidra, ILSpy, Heimdall, GDRE, Rizin, nvdisasm) is
bring-your-own, exactly as in the repo — see
`docs/byo-engines.md`.

## Build a wheel

```bash
bash tools/make-pypi-layout.sh
python3 -m pip wheel . --no-deps --no-build-isolation -w dist/
# -> dist/reanything-0.22.0-py3-none-any.whl
```

## Publishing (owner only)

1. Create a PyPI account at pypi.org and a project token
   (API token, scoped to the `reanything` project).
2. Build the wheel and the sdist:
   `python3 -m build` (needs the `build` package).
3. Upload: `python3 -m twine upload dist/*` (needs `twine`).
4. Never commit the token, never paste it in chat, never put
   it in a file in the repo. Store it in the CI secret
   `PYPI_API_TOKEN` if the release workflow gains a PyPI step.

The version in `pyproject.toml` must match `method.json` —
`tests/run-tests.py` asserts they agree, so a drift fails CI
instead of shipping.

## Honest limits

- The wheel contains the miners, the CLI, and the docs
  listed in `MANIFEST.in`. It does not contain the proof
  fixtures (those live outside the repo) or any BYO engine.
- `pip install reanything` does nothing until the publish
  step above is done — the name is not reserved on PyPI by
  this repo yet. Check the name is still free before the
  first upload.
- The installed `reanything --version` reads the generated
  `_version.py`; a source checkout without a generated
  layout reports `0.0.0+unknown` until the layout script runs.
