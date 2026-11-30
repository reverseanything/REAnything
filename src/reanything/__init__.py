"""REAnything — reverse engineer anything (installed package).

The miners live in `reanything.miners` (generated at build time
from `scripts/` by `tools/make-pypi-layout.sh`); the CLI in
`reanything.cli` dispatches to them. See `docs/pypi.md`.
"""

try:
    from ._version import __version__
except ImportError:  # source tree without a generated layout
    __version__ = "0.0.0+unknown"

__all__ = ["__version__"]
