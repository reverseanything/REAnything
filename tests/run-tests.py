#!/usr/bin/env python3
"""Per-miner tests for REAnything (stdlib only, no pytest).

Builds fixtures with the repo's own `examples/make-test-*.py`
builders plus small stdlib fixtures, runs each miner as a
subprocess, and asserts on stable fields of its report. No
REA, no paid tool — except `test_check_parity`, which needs
`rea` on PATH (skipped when absent), and `test_unity_mine`,
which needs UnityPy (skipped when absent; CI installs it).
`test_pypi_layout` lets pip fetch the setuptools build backend
from PyPI (build isolation); every other test is network-free.

Usage:
    python3 tests/run-tests.py [--keep-tmp]

Exit 0 when every test passes (or skips); exit 1 on any failure.
A failure prints the miner's output so the next step is visible.
"""

import json
import os
import plistlib
import py_compile
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import zipfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(REPO, "scripts")
EXAMPLES = os.path.join(REPO, "examples")
PY = sys.executable


def run(argv, cwd=None):
    """Run a command, return (exit_code, stdout+stderr)."""
    p = subprocess.run(argv, capture_output=True, text=True, cwd=cwd)
    return p.returncode, p.stdout + p.stderr


def miner(name, *args):
    """Run a miner script, return (exit_code, output)."""
    return run([PY, os.path.join(SCRIPTS, name)] + list(args))


def check(cond, what, out=""):
    if not cond:
        raise AssertionError(what + ("\n--- output ---\n" + out[:2000] if out else ""))


class _Skip(Exception):
    """Raised by skip() — caught in main(), counted as skipped."""


def skip(name, reason):
    raise _Skip(f"{name} ({reason})")


def rea_available():
    if shutil.which("rea"):
        return True
    return os.path.isfile(os.path.expanduser("~/.local/bin/rea"))


def unitypy_available():
    try:
        import UnityPy  # noqa: F401
        return True
    except ImportError:
        pass
    import glob
    for venv in glob.glob(os.path.expanduser(
            "~/workspace/app-venture/tools/venv/lib/python*/site-packages")):
        if venv not in sys.path:
            sys.path.append(venv)
    try:
        import UnityPy  # noqa: F401
        return True
    except ImportError:
        return False


# --- fixtures ----------------------------------------------------

def build_fixtures(tmp):
    """Build every fixture into tmp, return a dict of paths."""
    f = {}
    run([PY, os.path.join(EXAMPLES, "make-test-deb.py"), "--out",
         os.path.join(tmp, "test.deb")])
    f["deb"] = os.path.join(tmp, "test.deb")
    run([PY, os.path.join(EXAMPLES, "make-test-esp-nvs.py"), "--out",
         os.path.join(tmp, "test-nvs.bin")])
    f["nvs"] = os.path.join(tmp, "test-nvs.bin")
    run([PY, os.path.join(EXAMPLES, "make-test-oci-layout.py"), "--out",
         os.path.join(tmp, "oci-layout")])
    f["oci"] = os.path.join(tmp, "oci-layout")
    run([PY, os.path.join(EXAMPLES, "make-test-vsix.py"), "--out",
         os.path.join(tmp, "test.vsix")])
    f["vsix"] = os.path.join(tmp, "test.vsix")
    run([PY, os.path.join(EXAMPLES, "make-test-labview.py")])
    f["labview"] = "/tmp/labview-fixture.vi"
    f["labview_pe"] = "/tmp/labview-in-pe.exe"
    bink_dir = os.path.join(tmp, "bink")
    run([PY, os.path.join(EXAMPLES, "make-test-bink-vulkan.py"),
         "--out-dir", bink_dir])
    f["bk2"] = os.path.join(bink_dir, "test.bk2")
    f["vkcache"] = os.path.join(bink_dir, "test.vkcache")
    run([PY, os.path.join(EXAMPLES, "make-test-unity-bundle.py"),
         os.path.join(tmp, "test.unity3d")])
    f["unity"] = os.path.join(tmp, "test.unity3d")
    run([PY, os.path.join(EXAMPLES, "make-test-macho-funcstarts.py"),
         os.path.join(tmp, "test-macho")])
    f["macho"] = os.path.join(tmp, "test-macho")

    # stdlib-only fixtures
    tiny = os.path.join(tmp, "tiny.py")
    open(tiny, "w").write("def add(a, b):\n    return a + b\n")
    f["pyc"] = os.path.join(tmp, "tiny.pyc")
    py_compile.compile(tiny, cfile=f["pyc"], doraise=True)

    db = os.path.join(tmp, "test.db")
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE a (id INTEGER, name TEXT)")
    c.execute("CREATE TABLE b (x REAL)")
    c.executemany("INSERT INTO a VALUES (?,?)",
                  [(1, "one"), (2, "two"), (3, "three")])
    c.commit()
    c.close()
    f["db"] = db

    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": [{"type": "library", "name": "alpha", "version": "1.0.0"},
                           {"type": "library", "name": "beta", "version": "2.0.0"},
                           {"type": "application", "name": "gamma", "version": "3.0.0"}]}
    f["sbom"] = os.path.join(tmp, "sbom.json")
    json.dump(sbom, open(f["sbom"], "w"))

    f["zip"] = os.path.join(tmp, "test.zip")
    with zipfile.ZipFile(f["zip"], "w") as z:
        z.writestr("hello.txt", "hello world")
        z.writestr("dir/nested.txt", "nested")

    f["wasm"] = os.path.join(tmp, "test.wasm")
    open(f["wasm"], "wb").write(
        b"\x00asm\x01\x00\x00\x00"
        b"\x01\x04\x01\x60\x00\x00"
        b"\x03\x02\x01\x00"
        b"\x07\x08\x01\x04main\x00\x00"
        b"\x0a\x06\x01\x04\x00\x41\x2a\x0b")

    f["js"] = os.path.join(tmp, "test.js")
    open(f["js"], "w").write(
        "export function greet(name) { return 'hello ' + name; }\n"
        "export const VERSION = '1.0';\n")

    open(os.path.join(tmp, "old.bin"), "wb").write(
        b"AAAA" + b"version-1.0" + b"\x00" * 100)
    open(os.path.join(tmp, "new.bin"), "wb").write(
        b"AAAA" + b"version-2.0" + b"\x00" * 100 + b"extra")
    f["old"] = os.path.join(tmp, "old.bin")
    f["new"] = os.path.join(tmp, "new.bin")

    app = os.path.join(tmp, "TestApp", "Payload", "Test.app")
    os.makedirs(app, exist_ok=True)
    with open(os.path.join(app, "Test"), "wb") as fh:
        fh.write(open("/bin/ls", "rb").read())
    info = {"CFBundleExecutable": "Test",
            "CFBundleIdentifier": "com.example.testapp",
            "CFBundleName": "Test",
            "CFBundleShortVersionString": "1.0",
            "CFBundleVersion": "1",
            "MinimumOSVersion": "16.0"}
    with open(os.path.join(app, "Info.plist"), "wb") as fh:
        plistlib.dump(info, fh)
    run(["zip", "-qr", os.path.join(tmp, "Test.ipa"), "Payload"],
        cwd=os.path.join(tmp, "TestApp"))
    f["ipa"] = os.path.join(tmp, "Test.ipa")

    # Committed fixture: real sm_80 cubin built by examples/make-test-cubin.py.
    f["cubin"] = os.path.join(REPO, "tests", "tiny-sm80.cubin")
    return f


# --- tests -------------------------------------------------------

def test_deb_mine(f):
    rc, out = miner("deb-mine.py", f["deb"])
    check(rc == 0, "deb-mine exit", out)
    check("| Package | `testpkg` |" in out, "package name", out)
    check("2:1.2.3-4" in out and "epoch 2" in out, "epoch split", out)
    check("| ar members | 3 |" in out, "ar members", out)
    check("| Data entries | 4 |" in out, "data entries", out)


def test_esp_nvs_mine(f):
    rc, out = miner("esp-nvs-mine.py", f["nvs"])
    check(rc == 0, "esp-nvs-mine exit", out)
    check("| Pages | 2 |" in out, "pages", out)
    check("6 (6 live, 0 superseded)" in out, "entries", out)
    check("| Anomalies | 0 |" in out, "anomalies", out)


def test_oci_mine(f):
    rc, out = miner("oci-mine.py", f["oci"])
    check(rc == 0, "oci-mine exit", out)
    check("| Images | 2 |" in out, "images", out)
    check("linux/amd64" in out and "linux/arm64" in out, "platforms", out)
    check("| Anomalies | 0 |" in out, "anomalies", out)


def test_vsix_mine(f):
    rc, out = miner("vsix-mine.py", f["vsix"])
    check(rc == 0, "vsix-mine exit", out)
    check("`test.sample`" in out, "vsixmanifest identity", out)
    check("`testpub.sample`" in out, "package.json identity", out)
    check("| Commands contributed | 1 |" in out, "commands", out)
    check("| Activation events | 1 |" in out, "activation events", out)
    check("| ZIP entries | 5 |" in out, "zip entries", out)


def test_labview_mine(f):
    rc, out = miner("labview-mine.py", f["labview"])
    check(rc == 0, "labview-mine exit", out)
    check("| RSRC offset | 0 (direct container) |" in out, "direct", out)
    check("| Format version | 3 |" in out, "format version", out)
    check("| LabVIEW version | 21.0" in out, "LabVIEW version", out)
    check("| Blocks | 3 |" in out, "blocks", out)


def test_labview_mine_in_pe(f):
    rc, out = miner("labview-mine.py", f["labview_pe"])
    check(rc == 0, "labview-mine in-PE exit", out)
    check("| RSRC offset | 4096 (embedded in host file) |" in out,
          "PE scan offset", out)
    check("| Format version | 3 |" in out, "format version", out)


def test_media_mine_bink(f):
    rc, out = miner("media-mine.py", f["bk2"])
    check(rc == 0, "media-mine bink exit", out)
    check("| Container | Bink 2 |" in out, "container", out)
    check("| Frame count | 3 |" in out, "frames", out)
    check("| Width | 640 |" in out, "width", out)


def test_media_mine_vulkan(f):
    rc, out = miner("media-mine.py", f["vkcache"])
    check(rc == 0, "media-mine vulkan exit", out)
    check("| Container | Vulkan pipeline cache |" in out, "container", out)
    check("0x000010de" in out, "vendorID", out)


def test_unity_mine(f):
    if not unitypy_available():
        skip("test_unity_mine", "UnityPy not installed")
        return
    rc, out = miner("unity-mine.py", f["unity"])
    check(rc == 0, "unity-mine exit", out)
    check("| Unity version | 2022.3.0f1 |" in out, "unity version", out)
    check("| Objects | 1 |" in out, "objects", out)
    check("| TextAsset | 1 |" in out, "object type", out)


def test_macho_mine(f):
    rc, out = miner("macho-mine.py", f["macho"])
    check(rc == 0, "macho-mine exit", out)
    check("| CPU | ARM64 |" in out, "cpu", out)
    check("4 starts" in out, "function starts", out)
    check("2 entries" in out, "data-in-code entries", out)


def test_pyc_mine(f):
    rc, out = miner("pyc-mine.py", f["pyc"])
    check(rc == 0, "pyc-mine exit", out)
    check("matches this Python: yes" in out, "magic match", out)
    check("| Code objects | 2 |" in out, "code objects", out)


def test_sqlite_mine(f):
    rc, out = miner("sqlite-mine.py", f["db"])
    check(rc == 0, "sqlite-mine exit", out)
    check("| Tables | 2 |" in out, "tables", out)
    check("| `a` | 3 | 2 |" in out, "table a rows", out)


def test_sbom_mine(f):
    rc, out = miner("sbom-mine.py", f["sbom"])
    check(rc == 0, "sbom-mine exit", out)
    check("| Components | 3 |" in out, "components", out)
    check("| Spec version | `1.6` |" in out, "spec version", out)


def test_archive_mine(f):
    rc, out = miner("archive-mine.py", f["zip"])
    check(rc == 0, "archive-mine exit", out)
    check("| Format | ZIP |" in out, "format", out)
    check("| Members | 2 |" in out, "members", out)


def test_wasm_mine(f):
    rc, out = miner("wasm-mine.py", f["wasm"])
    check(rc == 0, "wasm-mine exit", out)
    check("| Exports | 1 (main) |" in out, "exports", out)
    check("| Functions declared | 1 |" in out, "functions", out)


def test_ipa_mine(f):
    rc, out = miner("ipa-mine.py", f["ipa"])
    check(rc == 0, "ipa-mine exit", out)
    check("| Bundle ID | `com.example.testapp` |" in out, "bundle id", out)
    check("| Version | 1.0 (1) |" in out, "version", out)


def test_diff_bin(f):
    rc, out = miner("diff-bin.py", f["old"], f["new"])
    check(rc == 0, "diff-bin exit", out)
    check("| Size | 115 | 120 |" in out, "sizes", out)
    check("| Strings (unique, len >= 4) | 1 | 2 |" in out, "strings", out)


def test_js_mine(f):
    rc, out = miner("js-mine.py", f["js"])
    check(rc == 0, "js-mine exit", out)
    check("| export statements | 1 |" in out, "exports", out)
    check("| function keywords | 1 |" in out, "functions", out)


def test_static_mine(f):
    # Deterministic fixture: /bin/ls differs per machine (GNU ls vs
    # the Rust coreutils multicall binary on GitHub runners), so exact
    # keyword counts must never depend on a system binary. This file
    # has exactly 3 strings containing "version" (case-insensitive).
    kw = os.path.join(os.path.dirname(f["deb"]), "kw.bin")
    with open(kw, "wb") as fh:
        fh.write(b"version 1.0\x00VERSION string\x00no-match here\x00myversioned\x00")
    rc, out = miner("static-mine.py", kw, "--keywords", "version")
    check(rc == 0, "static-mine exit", out)
    check("| keywords | version | 3 |" in out, "keyword hits", out)


def test_quick_mine_routes_deb(f):
    outdir = os.path.join(os.path.dirname(f["deb"]), "reports")
    rc, out = run([PY, os.path.join(SCRIPTS, "quick-mine.py"),
                   f["deb"], "--out-dir", outdir])
    check(rc == 0, "quick-mine exit", out)
    check("deb-mine" in out, "deb route in stdout", out)
    reports = [p for p in os.listdir(outdir) if p.startswith("test.deb-")]
    check(len(reports) == 1, "one deb report", out)
    check("deb-mine" in open(os.path.join(outdir, reports[0])).read(),
          "deb route in report", out)


def test_quick_mine_routes_vsix(f):
    outdir = os.path.join(os.path.dirname(f["vsix"]), "reports")
    rc, out = run([PY, os.path.join(SCRIPTS, "quick-mine.py"),
                   f["vsix"], "--out-dir", outdir])
    check(rc == 0, "quick-mine exit", out)
    check("vsix-mine" in out, "vsix route in stdout", out)


def test_quick_mine_routes_cubin(f):
    outdir = os.path.join(os.path.dirname(f["deb"]), "reports")
    rc, out = run([PY, os.path.join(SCRIPTS, "quick-mine.py"),
                   f["cubin"], "--out-dir", outdir])
    check(rc == 0, "quick-mine exit", out)
    check("sass-mine" in out, "sass route in stdout", out)


def test_check_parity(f):
    if not rea_available():
        skip("test_check_parity", "rea not installed")
        return
    rc, out = run([PY, os.path.join(SCRIPTS, "check-parity.py")])
    check(rc == 0, "check-parity exit", out)
    check("missing: 0" in out, "parity complete", out)


def test_mcp_server_lists_tools(f):
    inp = ('{"jsonrpc":"2.0","id":1,"method":"initialize",'
           '"params":{"protocolVersion":"2024-11-05","capabilities":{},'
           '"clientInfo":{"name":"test","version":"0"}}}\n'
           '{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n')
    p = subprocess.run([PY, os.path.join(SCRIPTS, "mcp-server.py")],
                       input=inp, capture_output=True, text=True)
    check(p.returncode == 0, "mcp-server exit", p.stdout + p.stderr)
    tools = None
    for line in p.stdout.splitlines():
        d = json.loads(line)
        if d.get("id") == 2:
            tools = d["result"]["tools"]
    check(tools is not None, "tools/list response", p.stdout)
    check(len(tools) == 74, f"74 tools, got {len(tools)}", p.stdout)


def test_sass_mine(f):
    rc, out = miner("sass-mine.py", f["cubin"])
    check(rc == 0, "sass-mine exit", out)
    check("| CUBINs | 1 |" in out, "cubins", out)
    check("| SASS sections | 1 |" in out, "sass sections", out)
    check("| SASS bytes | 384 |" in out, "sass bytes", out)
    check("| Kernels | 1 |" in out, "kernels", out)
    check("`add_kernel`" in out, "kernel name", out)
    check("`.text.add_kernel`" in out, "sass section", out)
    check("0x700" in out, "section offset", out)
    if "| Decoder | absent" in out:
        check("Not decoded" in out, "absent-decoder note", out)
    else:
        check("| Decoded instructions | 24 |" in out, "instructions", out)
        check("`sm_80`" in out, "arch", out)
        check("NOP×10" in out, "top mnemonic", out)


def test_sass_mine_fatbin(f):
    # Wrap the cubin in a fatbin container (pure Python, no CUDA tool):
    # 16-byte header + one 64-byte CUBIN entry header + payload.
    cubin = open(f["cubin"], "rb").read()
    padded = (len(cubin) + 7) // 8 * 8
    entry = struct.pack("<HHIQ", 2, 0x101, 64, padded)
    entry += struct.pack("<I", len(cubin))          # encoded size @16
    entry += b"\x00" * 8                            # @20
    entry += struct.pack("<I", 80)                  # SM number @28
    entry += b"\x00" * 8                            # @32
    entry += struct.pack("<Q", 0)                   # flags @40
    entry += b"\x00" * 16                           # @48..64
    assert len(entry) == 64
    fatbin = struct.pack("<IHHQ", 0xBA55ED50, 1, 16, 64 + padded)
    fatbin += entry + cubin + b"\x00" * (padded - len(cubin))
    path = os.path.join(os.path.dirname(f["deb"]), "test.fatbin")
    open(path, "wb").write(fatbin)
    rc, out = miner("sass-mine.py", path)
    check(rc == 0, "sass-mine fatbin exit", out)
    check("| Container | fatbin |" in out, "container", out)
    check("fatbin entry 0 (sm_80)" in out, "entry sm", out)
    check("| SASS sections | 1 |" in out, "sass sections", out)


def test_sass_mine_inventory_only(f):
    # No decoder anywhere: HOME without the tools dir, PATH without CUDA.
    env = dict(os.environ, HOME=os.path.dirname(f["cubin"]),
               PATH="/usr/bin:/bin")
    p = subprocess.run([PY, os.path.join(SCRIPTS, "sass-mine.py"),
                        f["cubin"]], capture_output=True, text=True, env=env)
    check(p.returncode == 0, "sass-mine inventory exit", p.stdout + p.stderr)
    out = p.stdout + p.stderr
    check("| Decoder | absent" in out, "absent decoder", out)
    check("Not decoded" in out, "not-decoded note", out)
    check("| SASS sections | 1 |" in out, "inventory still present", out)
    check("pip install nvidia-cuda-nvdisasm" in out, "install hint", out)


def test_pypi_layout(f):
    """End-to-end: layout script + pip install + installed CLI works."""
    tmp = os.path.join(os.path.dirname(f["deb"]), "pypi")
    rc, out = run(["bash", os.path.join(REPO, "tools",
                                        "make-pypi-layout.sh")])
    check(rc == 0, "layout script exit", out)
    rc, out = run([PY, "-m", "pip", "install", "--no-deps",
                   "--target", tmp, REPO])
    # NB: no --no-build-isolation — pip builds in isolation and
    # fetches the setuptools backend itself. The flag used to assume
    # setuptools was pre-installed, which the GitHub runner's
    # Python 3.12 does not have (CI run #33 failed on exactly this).
    check(rc == 0, "pip install exit", out)
    env = dict(os.environ, PYTHONPATH=tmp)
    exe = os.path.join(tmp, "bin", "reanything")
    m = json.load(open(os.path.join(REPO, "method.json")))
    p = subprocess.run([exe, "--version"], capture_output=True,
                       text=True, env=env)
    check(p.returncode == 0, "installed --version exit",
          p.stdout + p.stderr)
    check(m["version"] in p.stdout, "installed version", p.stdout)
    p = subprocess.run([exe, "--list"], capture_output=True,
                       text=True, env=env)
    check(p.returncode == 0, "installed --list exit",
          p.stdout + p.stderr)
    check(len(p.stdout.splitlines()) == len(m["scripts"]),
          f"--list count {len(p.stdout.splitlines())} "
          f"!= {len(m['scripts'])}", p.stdout)
    p = subprocess.run([exe, "sass-mine", f["cubin"]],
                       capture_output=True, text=True, env=env)
    check(p.returncode == 0, "installed sass-mine exit",
          p.stdout + p.stderr)
    check("| SASS sections | 1 |" in p.stdout, "installed sass inventory",
          p.stdout)
    if "| Decoder | absent" not in p.stdout:
        check("| Decoded instructions | 24 |" in p.stdout,
              "installed sass decode", p.stdout)


def test_manifest(f):
    m = json.load(open(os.path.join(REPO, "method.json")))
    for s in m["scripts"]:
        check(os.path.exists(os.path.join(REPO, s["path"])),
              f"script exists: {s['path']}")
    for d in m["docs"]:
        check(os.path.exists(os.path.join(REPO, d)),
              f"doc exists: {d}")
    import re
    top = re.search(r"^## (\d+\.\d+\.\d+) —",
                    open(os.path.join(REPO, "CHANGELOG.md")).read(),
                    re.M)
    check(top is not None, "CHANGELOG has a version heading")
    check(m["version"] == top.group(1),
          f"method.json version {m['version']} != CHANGELOG {top.group(1)}")
    pyproject = open(os.path.join(REPO, "pyproject.toml")).read()
    pv = re.search(r'^version = "(\d+\.\d+\.\d+)"', pyproject, re.M)
    check(pv is not None, "pyproject has a version")
    check(pv.group(1) == m["version"],
          f"pyproject version {pv.group(1)} != method.json {m['version']}")


TESTS = [
    test_deb_mine, test_esp_nvs_mine, test_oci_mine, test_vsix_mine,
    test_labview_mine, test_labview_mine_in_pe,
    test_media_mine_bink, test_media_mine_vulkan,
    test_unity_mine, test_macho_mine, test_pyc_mine,
    test_sqlite_mine, test_sbom_mine, test_archive_mine,
    test_wasm_mine, test_ipa_mine, test_diff_bin, test_js_mine,
    test_static_mine, test_quick_mine_routes_deb,
    test_quick_mine_routes_vsix, test_quick_mine_routes_cubin,
    test_sass_mine, test_sass_mine_fatbin, test_sass_mine_inventory_only,
    test_pypi_layout, test_check_parity,
    test_mcp_server_lists_tools, test_manifest,
]


def main():
    keep = "--keep-tmp" in sys.argv
    tmp = tempfile.mkdtemp(prefix="reanything-tests-")
    print(f"fixtures in {tmp}")
    try:
        f = build_fixtures(tmp)
        passed = failed = skipped = 0
        for t in TESTS:
            try:
                t(f)
                print(f"PASS {t.__name__}")
                passed += 1
            except _Skip as e:
                print(f"SKIP {e}")
                skipped += 1
            except AssertionError as e:
                print(f"FAIL {t.__name__}: {e}")
                failed += 1
        print(f"\n{passed} passed, {failed} failed, "
              f"{skipped} skipped, {len(TESTS)} total")
        return 1 if failed else 0
    finally:
        if keep:
            print(f"kept {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
