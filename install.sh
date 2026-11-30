#!/bin/sh
# One-command setup for REAnything.
#   sh install.sh                  # verify this checkout (run from the repo root)
#   sh install.sh DIR              # verify the checkout at DIR
#   sh install.sh --clone [DIR]    # clone from GitHub, then verify
#   sh install.sh --local SRC DEST # copy SRC to DEST, then verify
# Verifies the scripts compile and (when REA is installed) that the
# parity map is complete. Adds nothing to PATH; the last line tells you how.
# Clone URL: https://github.com/reverseanything/REAnything.git
set -e
DEST="."
if [ "$1" = "--clone" ]; then
  git clone https://github.com/reverseanything/REAnything.git "${2:-REAnything}"
  DEST="${2:-REAnything}"
elif [ "$1" = "--local" ]; then
  cp -r "$2" "${3:-REAnything}"
  DEST="${3:-REAnything}"
elif [ -n "$1" ]; then
  DEST="$1"
fi
cd "$DEST"
python3 -m py_compile scripts/*.py
echo "scripts compile OK"
python3 -c "import json; m=json.load(open('method.json')); assert all(__import__('os').path.exists(s['path']) for s in m['scripts']); print('method.json valid')"
if command -v rea >/dev/null 2>&1; then
  python3 scripts/check-parity.py
else
  echo "REA not installed — parity check skipped (install REA, then run scripts/check-parity.py)"
fi
echo ""
echo "Done. Try it in 60 seconds:"
echo "  python3 scripts/quick-mine.py /bin/ls"
echo "Or add it to PATH: export PATH=\"\$PWD/scripts:\$PATH\""
