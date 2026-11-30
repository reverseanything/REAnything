"""reanything CLI: dispatch to the bundled miners.

Usage:
    reanything --help            show this help
    reanything --version         print the version
    reanything --list            list the bundled miners
    reanything quick-mine <file> one-command triage (same as scripts/quick-mine.py)
    reanything <miner> [args...] run any bundled miner, e.g. `reanything sass-mine f.cubin`
    reanything mcp               run the MCP server on stdio (same as scripts/mcp-server.py)

Miner names accept dashes or underscores (`sass-mine` or
`sass_mine`). Every miner also keeps its own `--help`.
"""

import os
import subprocess
import sys

MINERS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "miners")


def list_miners():
    try:
        names = sorted(f[:-3] for f in os.listdir(MINERS_DIR)
                       if f.endswith(".py") and f != "__init__.py")
    except FileNotFoundError:
        names = []
    return names


def _version():
    try:
        from . import __version__
        return __version__
    except Exception:
        return "0.0.0+unknown"


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0
    if argv[0] == "--version":
        print(f"reanything {_version()}")
        return 0
    if argv[0] == "--list":
        for name in list_miners():
            print(name)
        return 0
    name = argv[0].replace("_", "-")
    if name.endswith(".py"):
        name = name[:-3]
    script = os.path.join(MINERS_DIR, name + ".py")
    if not os.path.isfile(script):
        print(f"reanything: no miner named '{argv[0]}'", file=sys.stderr)
        print("run `reanything --list` for the bundled miners.",
              file=sys.stderr)
        return 2
    return subprocess.run([sys.executable, script] + argv[1:]).returncode


if __name__ == "__main__":
    sys.exit(main())
