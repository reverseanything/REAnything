#!/usr/bin/env bash
# Generate the PyPI layout: copy scripts/ into src/reanything/miners/
# and write src/reanything/_version.py from method.json.
#
# The generated files are build artifacts (git-ignored). Run this
# before `pip install .` or `python -m build`. It is idempotent:
# the miners dir is rebuilt from scratch every run, so a deleted
# or renamed script cannot linger in the package.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

rm -rf "$ROOT/src/reanything/miners"
mkdir -p "$ROOT/src/reanything/miners/ghidra"
cp "$ROOT"/scripts/*.py "$ROOT/src/reanything/miners/"
cp -r "$ROOT"/scripts/ghidra/* "$ROOT/src/reanything/miners/ghidra/"
touch "$ROOT/src/reanything/miners/__init__.py"
touch "$ROOT/src/reanything/miners/ghidra/__init__.py"

python3 - "$ROOT" <<'PY'
import json, sys
root = sys.argv[1]
m = json.load(open(root + "/method.json"))
open(root + "/src/reanything/_version.py", "w").write(
    f'__version__ = "{m["version"]}"\n')
import glob, os
n = len(glob.glob(root + "/src/reanything/miners/*.py")) - 1  # minus __init__
print(f"layout ready: version {m['version']}, {n} miners")
assert n == len(m["scripts"]), (
    f"miner count mismatch: {n} copied vs {len(m['scripts'])} in method.json")
PY
