#!/usr/bin/env python3
"""jeb-mine — JEB project inventory via the caller-started JEB MCP server.

JEB is commercial and REA never ships, installs, or launches it. The
bring-your-own route is the one REA documents in
docs/providers/jeb-analysis.md: start a JEB client that serves MCP and
point the tool at it with REA_JEB_MCP_URL (default
http://127.0.0.1:8425/mcp). This script probes that endpoint with a
plain JSON-RPC ``initialize`` + ``tools/list`` and reports the engine's
advertised catalog — which operations it offers (``open_project``,
``list_units``, ``decompile``) — without opening any project or
changing engine state.

If no JEB MCP server answers, the script reports the honest empty
result — "JEB not installed — bring your own license" — and exits 0.
It never fabricates units, methods, or decompilation.

Present-case invocation (your licensed JEB, headless Linux CE build):
    "$JAVA_HOME/bin/java" -jar bin/app/jeb.jar -c --mcp \\
        --interface=127.0.0.1 --port=8425 --infile=/absolute/path/to/target
    python3 scripts/jeb-mine.py

GUI: start the MCP server from the File menu (or via the VIBRE
assistant), then run this script. Complete the vendor's first-use
EULA and license-key activation when prompted.

Behaviour research only. Counts and tool names only — never
decompiled code, strings, or keys.

Usage:
    python3 scripts/jeb-mine.py [--mcp-url URL] [--timeout-ms MS] [--out FILE]

Prerequisites: Python 3.8+. Exit 0 = sheet written (reachable or not).
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_URL = 'http://127.0.0.1:8425/mcp'


def valid_loopback_url(url):
    """Mirror REA's endpoint rule: absolute http(s), literal loopback
    host, no credentials, query string, or fragment."""
    try:
        p = urllib.parse.urlparse(url)
    except ValueError:
        return False, 'unparseable URL'
    if p.scheme not in ('http', 'https'):
        return False, 'scheme must be http or https'
    if '@' in p.netloc:
        return False, 'credentials in URL are rejected'
    if p.query or p.fragment:
        return False, 'query strings and fragments are rejected'
    if p.hostname not in ('127.0.0.1', '::1'):
        return False, 'host must be literal 127.0.0.1 or [::1]'
    return True, ''


def rpc(url, method, params, timeout, req_id):
    body = json.dumps({'jsonrpc': '2.0', 'id': req_id,
                       'method': method, 'params': params}).encode()
    req = urllib.request.Request(
        url, data=body,
        headers={'Content-Type': 'application/json',
                 'Accept': 'application/json, text/event-stream'})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode('utf-8', 'replace')
    # Streamable-HTTP servers may answer as SSE; take the last data: line.
    payload = raw
    if raw.startswith('event:') or '\ndata:' in raw:
        lines = [ln[5:].strip() for ln in raw.splitlines()
                 if ln.startswith('data:')]
        if lines:
            payload = lines[-1]
    return json.loads(payload)


def probe(url, timeout_s):
    """Return (server_info dict or None, tools list, error string)."""
    info = rpc(url, 'initialize', {
        'protocolVersion': '2024-11-05',
        'capabilities': {},
        'clientInfo': {'name': 'REAnything-jeb-mine', 'version': '0.13.0'},
    }, timeout_s, 1)
    if 'error' in info:
        return None, [], 'initialize refused: %s' % info['error'].get('message')
    server = info.get('result', {}).get('serverInfo') or {}
    listed = rpc(url, 'tools/list', {}, timeout_s, 3)
    if 'error' in listed:
        return server, [], 'tools/list refused: %s' % listed['error'].get('message')
    tools = listed.get('result', {}).get('tools') or []
    return server, tools, ''


def main():
    p = argparse.ArgumentParser(description='JEB project inventory via the caller-started JEB MCP server.')
    p.add_argument('--mcp-url', default=os.environ.get('REA_JEB_MCP_URL', DEFAULT_URL),
                   help='JEB MCP endpoint (default: $REA_JEB_MCP_URL or %(default)s)')
    p.add_argument('--timeout-ms', type=int, default=5000,
                   help='per-request timeout in ms (default: 5000)')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    ok, why = valid_loopback_url(args.mcp_url)
    if not ok:
        p.error(f'invalid --mcp-url: {why}')
    if not 1 <= args.timeout_ms <= 2147483647:
        p.error('--timeout-ms must be 1..2147483647')

    import shutil
    jeb_bin = shutil.which('jeb')
    server, tools, err = (None, [], '')
    try:
        server, tools, err = probe(args.mcp_url, args.timeout_ms / 1000.0)
    except (urllib.error.URLError, OSError, ValueError, json.JSONDecodeError) as e:
        err = 'unreachable: %s' % e

    reachable = server is not None and not err.startswith('initialize refused')
    names = sorted(t.get('name', '?') for t in tools if isinstance(t, dict))
    advertised = {n for n in names}
    expected = ['open_project', 'list_units', 'decompile']
    have = [n for n in expected if n in advertised]

    L = ['# JEB mine', '']
    L.append('> Behaviour research only. Inventory of a caller-started')
    L.append('> JEB MCP server — counts and tool names only.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Endpoint | `{args.mcp_url}` |')
    L.append(f'| `jeb` on PATH | {jeb_bin or "(not found)"} |')
    if reachable:
        L.append('| Status | reachable |')
        if server:
            L.append(f'| Engine | {server.get("name", "?")} {server.get("version", "")} |')
        L.append(f'| Advertised tools | {len(names)} |')
        L.append(f'| Project ops advertised | {", ".join(have) if have else "(none of open_project/list_units/decompile)"} |')
        if names:
            L.append('')
            L.append('## Advertised MCP tools')
            L.append('')
            for n in names:
                L.append(f'- `{n}`')
        L.append('')
        L.append('To inventory a project, open it in the JEB client (or pass')
        L.append('`--infile` at headless startup) and call `list_units` on the')
        L.append('running engine; this script does not open projects itself.')
    else:
        L.append('| Status | not reachable |')
        L.append(f'| Detail | {err} |')
        L.append('')
        L.append('## JEB not installed — bring your own license')
        L.append('')
        L.append('No JEB MCP server answered at the endpoint above. JEB is')
        L.append('commercial: REA never installs it, and neither does this')
        L.append('script. If you own a licensed JEB, start its MCP server')
        L.append('(GUI: File menu / VIBRE assistant; headless: `java -jar')
        L.append('bin/app/jeb.jar -c --mcp --interface=127.0.0.1 --port=8425')
        L.append('--infile=/absolute/path/to/target`, JDK 21+) and re-run')
        L.append('with `REA_JEB_MCP_URL` set to its endpoint. No units or')
        L.append('methods are reported because none were observed.')
    L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} (reachable={reachable}, tools={len(names)})')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
