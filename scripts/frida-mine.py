#!/usr/bin/env python3
"""frida-mine — runtime inventory with Frida.

Attaches to a process you own (spawned by this script, or --pid) and
reports what the process actually loads: modules (name + size), and
the main module's exports by type. This is the runtime layer REA
covers with `instrument-with-frida` — no code injection, no hooking,
no modification: enumerate only, through a tiny read-only JS agent.

Behaviour research only. Attach only to processes you own or are
authorized to examine.

Usage:
    python3 scripts/frida-mine.py --spawn /bin/sleep 30
    python3 scripts/frida-mine.py --pid 1234

Prerequisites: `pip install frida-tools`. Exit 0 = sheet written.
"""
import argparse
import glob
import os
import sys
from collections import Counter

# Durable install: VM replacements wipe system site-packages, so the
# deep-tier Python tools live in a venv under ~/workspace (which
# survives). Prefer a system install when present; fall back to it.
for _venv in glob.glob(os.path.expanduser(
        '~/workspace/app-venture/tools/venv/lib/python*/site-packages')):
    if _venv not in sys.path:
        sys.path.append(_venv)

try:
    import frida
    HAVE_FRIDA = True
except ImportError:
    HAVE_FRIDA = False

AGENT = """
rpc.exports = {
  modules: function () {
    return Process.enumerateModules().map(function (m) {
      return {name: m.name, base: m.base.toString(), size: m.size};
    });
  },
  exports: function (name) {
    return Process.getModuleByName(name).enumerateExports().map(function (e) {
      return {name: e.name, address: e.address.toString(), type: e.type};
    });
  }
};
"""


def main():
    p = argparse.ArgumentParser(description='Runtime inventory with Frida (enumerate only).')
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument('--spawn', nargs='+', help='command to spawn and attach to, e.g. /bin/sleep 30')
    g.add_argument('--pid', type=int, help='PID of a process you own')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not HAVE_FRIDA:
        print('frida is not installed. Run: pip install frida-tools', file=sys.stderr)
        return 2
    device = frida.get_local_device()
    pid, proc_name = None, None
    try:
        if args.spawn:
            pid = device.spawn(args.spawn)
            device.resume(pid)
            proc_name = os.path.basename(args.spawn[0])
        else:
            pid = args.pid
            proc_name = next((pr.name for pr in device.enumerate_processes()
                              if pr.pid == pid), f'pid-{pid}')
        session = device.attach(pid)
        try:
            script = session.create_script(AGENT)
            script.load()
            api = getattr(script, 'exports_sync', script.exports)
            mods = sorted(((m['name'], m['base'], m['size']) for m in api.modules()),
                          key=lambda t: -t[2])
            exports, by_type = [], Counter()
            target = None
            for m in mods:
                if m[0] == proc_name:
                    target = m[0]
                    break
            if target is None and mods:
                target = mods[0][0]
            if target:
                try:
                    exports = api.exports(target)
                except Exception:
                    exports = []
            # An executable usually exports nothing — fall back to the
            # largest loaded module (typically libc) so the section
            # shows real exports instead of a misleading zero.
            export_source = target
            if not exports and mods:
                try:
                    exports = api.exports(mods[0][0])
                    export_source = mods[0][0]
                except Exception:
                    pass
            for e in exports:
                by_type[e['type']] += 1
            funcs = sorted([e for e in exports if e['type'] == 'function'],
                           key=lambda e: e['address'])
        finally:
            session.detach()
    finally:
        if args.spawn and pid:
            try:
                device.kill(pid)
            except Exception:
                pass

    L = [f'# Frida mine — {proc_name} (pid {pid})', '']
    L.append('> Behaviour research only. Enumerate only — no injection, no')
    L.append('> hooking, no modification. Attach only to processes you own.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Process | {proc_name} |')
    L.append(f'| Modules loaded | {len(mods)} |')
    L.append(f'| Total module bytes | {sum(m[2] for m in mods):,} |')
    L.append(f'| Exports ({export_source}) | {len(exports)} (function {by_type.get("function", 0)}, variable {by_type.get("variable", 0)}) |')
    L.append('')
    L.append('## Largest loaded modules (top 10)')
    L.append('')
    L.append('| Module | Size (bytes) |')
    L.append('|---|---|')
    for name, _base, size in mods[:10]:
        L.append(f'| {name} | {size:,} |')
    L.append('')
    if funcs:
        L.append('## Exported functions (top 10 by address, [DEC-TARGET])')
        L.append('')
        L.append('| Function | Address |')
        L.append('|---|---|')
        for e in funcs[:10]:
            L.append(f'| {e["name"]} | {e["address"]} |')
        L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(mods)} modules, {len(exports)} exports)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
