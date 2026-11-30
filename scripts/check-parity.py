#!/usr/bin/env python3
"""Self-audit: prove docs/rea-coverage.md covers every REA command.

Reads the live `rea --help` command list, reads docs/rea-coverage.md, and
checks every command is mentioned there — exactly, or by a `prefix-*`
wildcard, or by a `a/b` slash pair (e.g. `install/uninstall-adb-package`
covers both). Prints the covered count and any missing commands.

Usage:
    python3 scripts/check-parity.py [--rea rea] [--doc docs/rea-coverage.md]

Exit 0 when nothing is missing, 1 otherwise. Run it after every REA
upgrade: any command with no row is a hole — add the row before claiming
parity again.

Prerequisites: `rea` on PATH (or pass --rea).
"""
import argparse
import os
import re
import shutil
import subprocess
import sys


def rea_commands(rea_bin):
    if '/' not in rea_bin:
        # also look in the usual per-user install dir, not just PATH
        alt = os.path.expanduser('~/.local/bin/rea')
        if shutil.which(rea_bin) is None and os.path.isfile(alt):
            rea_bin = alt
    out = subprocess.run([rea_bin, '--help'], capture_output=True,
                         text=True).stdout
    cmds = set()
    for line in out.splitlines():
        m = re.match(r'^  ([a-z][a-z0-9-]*)\b', line)
        if m:
            cmds.add(m.group(1))
    return cmds


def expand_token(tok, cmds):
    """Expand one backticked token into command names.

    Slash groups share a prefix: `inspect-android-class/method/package`
    means inspect-android-class, inspect-android-method,
    inspect-android-package. A part that is itself a command (e.g.
    `uninstall-adb-package` in `install/uninstall-adb-package`) is used
    as-is; otherwise it joins the base's prefix (base up to last `-`).
    """
    if '/' not in tok:
        return [tok]
    parts = [p.strip() for p in tok.split('/') if p.strip()]
    if not parts:
        return []
    base = parts[0]
    out = [base]
    prefix = base.rsplit('-', 1)[0] + '-' if '-' in base else ''
    for part in parts[1:]:
        joined = prefix + part if prefix else part
        if joined in cmds:
            out.append(joined)
        elif part in cmds:
            out.append(part)
        else:
            out.append(joined)
    return out


def doc_tokens(doc_path, cmds):
    with open(doc_path) as f:
        text = f.read()
    # backticked tokens only — prose must not accidentally cover a command
    raw = re.findall(r'`([^`]+)`', text)
    tokens = set()
    for tok in raw:
        for expanded in expand_token(tok, cmds):
            if expanded and re.fullmatch(r'[a-z0-9][a-z0-9\-*]*', expanded):
                tokens.add(expanded)
    return tokens


def covered(cmd, tokens):
    if cmd in tokens:
        return True
    for tok in tokens:
        if tok.endswith('*') and cmd.startswith(tok[:-1]):
            return True
    return False


def main():
    p = argparse.ArgumentParser(description='Check rea-coverage.md covers every REA command.')
    p.add_argument('--rea', default='rea', help='rea binary (default: rea on PATH)')
    p.add_argument('--doc', default='docs/rea-coverage.md', help='coverage doc to check')
    args = p.parse_args()

    try:
        cmds = rea_commands(args.rea)
    except FileNotFoundError:
        print(f'rea not found: {args.rea} — install REA or pass --rea')
        return 2
    tokens = doc_tokens(args.doc, cmds)
    missing = sorted(c for c in cmds if not covered(c, tokens))
    print(f'REA commands: {len(cmds)}; covered: {len(cmds) - len(missing)}; missing: {len(missing)}')
    for c in missing:
        print(f'  MISSING: {c}')
    return 1 if missing else 0


if __name__ == '__main__':
    sys.exit(main())
