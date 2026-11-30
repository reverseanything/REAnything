# Testing — per-miner tests

`tests/run-tests.py` is the test suite: 29 tests, stdlib only,
no pytest. No network except `test_pypi_layout`, which lets
pip fetch the setuptools build backend from PyPI (build
isolation). It builds fixtures with the repo's own
`examples/make-test-*.py` builders plus small stdlib fixtures
(a compiled `.pyc`, a real SQLite db, a CycloneDX SBOM, a zip,
a hand-built WASM module, a synthetic IPA), runs each miner as
a subprocess, and asserts on stable fields of its report.

```bash
python3 tests/run-tests.py            # exit 0 = all pass/skip
python3 tests/run-tests.py --keep-tmp # keep the fixture dir
```

## What is covered

The 8 new REA 7.0.0 miners (deb, ESP-NVS, OCI, vsix, LabVIEW
direct + in-PE), media (Bink 2 + Vulkan), Unity, Mach-O
function starts, pyc, SQLite, SBOM, archive, WASM, IPA,
diff-bin, JS, static-mine keywords, quick-mine routing
(.deb + .vsix + .cubin), the parity self-check, the MCP server's
tool list (74 tools), and the method.json manifest (every
script and doc path exists, version matches CHANGELOG). The
SASS tests use the committed fixture `tests/tiny-sm80.cubin`
(a real sm_80 cubin, rebuilt byte-identically by
`examples/make-test-cubin.py`): inventory fields, the
pure-Python fatbin wrapper, the no-decoder path, and the decode
assertions, which run only when `nvdisasm` is found.

## Skips, not failures

- `test_check_parity` needs `rea` on PATH — skipped where
  REA is not installed. CI installs REA before the tests step,
  so it runs there.
- `test_unity_mine` needs UnityPy — skipped where it is not
  installed. CI installs `UnityPy==1.25.4` before the tests
  step, so it runs there. The persistent venv on the dev VM
  has it too.

A skip is honest, not a pass: the runner prints `SKIP` with
the reason and counts skips separately.

## Adding a test

1. Add a fixture builder under `examples/` if the miner needs
   a real file (hand-built, valid, with a cross-check in the
   builder's output), or build the fixture inline with stdlib.
2. Add a `test_<miner>` function that runs the miner and
   asserts on stable report fields — versions, counts, offsets,
   never hashes of the fixture itself (those change when the
   builder changes).
3. Append it to `TESTS` and run the suite. The CI step runs
   the same command, so a green local run is a green CI run.
