"""reanything-mcp: run the bundled MCP server on stdio.

Same server as `scripts/mcp-server.py` — all miners as MCP tools
over stdio JSON-RPC. Stdio passes straight through, so any MCP
client can use this as its command.
"""

import os
import subprocess
import sys

from .cli import MINERS_DIR


def main():
    server = os.path.join(MINERS_DIR, "mcp-server.py")
    if not os.path.isfile(server):
        print("reanything-mcp: MCP server not found in the install",
              file=sys.stderr)
        return 1
    return subprocess.run([sys.executable, server]).returncode


if __name__ == "__main__":
    sys.exit(main())
