#!/usr/bin/env python3
"""rl-env-mine — validate an REA agent-environment manifest.

REA turns a recorded web session (HAR or browser-scenario capture)
into a runnable agent environment for RL training and testing
(``rea environment-build`` / ``environment-export``). The artifact
at the centre of that workflow is the environment manifest: the
projection of the capture's recorded request lines into a tool
surface, documented in REA's docs/guides/web/web-network-captures.md
("Environment manifest") and docs/agent-environments.md.

This script validates a manifest JSON against that documented shape
— it does not build or serve environments (that needs REA itself,
and the AgentEnv framework to run the bundle). Checks, all
structural, counts only:

- top level: ``name`` (kebab-case, <= 63 chars, not an IP literal),
  ``origin``, ``tools`` (non-empty list), ``records`` pointers,
  ``template_rules`` (each at most once, from the known rule set);
- each tool: deterministic ``name`` (``[a-z0-9_]``, <= 60 chars,
  unique), ``method`` (known HTTP verb), ``path_template``
  (``/api/...`` or ``/apis/...``, ``{param}`` placeholders match
  ``params``), ``statuses`` / ``content_types`` / ``record_ordinals``
  present, and every cited ordinal exists in ``records``;
- each record pointer: ``ordinal``, ``method``, ``path``, ``status``,
  ``content_type``;
- counts: tools by method, read vs write tools, excluded groups.

A manifest that passes is structurally servable; this says nothing
about whether the capture behind it recorded the writes' effects —
that is the environment-coverage question, answered by REA, not by
this validator. An invalid manifest exits 2 with the error count;
a valid one exits 0.

Behaviour research only. Validation of a manifest you produced
yourself. Counts and names only — never bodies, headers, or tokens.

Usage:
    python3 scripts/rl-env-mine.py manifest.json [--out FILE]

Prerequisites: Python 3.8+. Exit 0 = valid, 2 = invalid.
"""
import argparse
import json
import os
import re
import sys

KNOWN_RULES = {'after-uid-literal', 'opaque-token', 'sibling-variance',
               'sibling-pair-variance', 'prefix-variance'}
KNOWN_METHODS = {'GET', 'HEAD', 'OPTIONS', 'TRACE', 'POST', 'PUT',
                 'PATCH', 'DELETE'}
READ_METHODS = {'GET', 'HEAD', 'OPTIONS', 'TRACE'}
NAME_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$')
TOOL_NAME_RE = re.compile(r'^[a-z0-9_]{1,60}$')
PLACEHOLDER_RE = re.compile(r'\{([A-Za-z0-9_]+)\}')


def main():
    p = argparse.ArgumentParser(description='Validate an REA agent-environment manifest.')
    p.add_argument('manifest', help='path to the environment manifest JSON')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.manifest):
        p.error(f'not a file: {args.manifest}')
    with open(args.manifest) as f:
        try:
            m = json.load(f)
        except json.JSONDecodeError as e:
            p.error(f'not valid JSON: {e}')

    errors, warnings = [], []
    if not isinstance(m, dict):
        p.error('manifest root must be a JSON object')

    name = m.get('name')
    if not isinstance(name, str) or not NAME_RE.match(name) or len(name) > 63:
        errors.append('name: must be kebab-case, 1-63 chars')
    elif re.match(r'^\d+\.\d+\.\d+\.\d+$', name):
        errors.append('name: must not be an IP literal')
    origin = m.get('origin')
    if not isinstance(origin, str) or not origin.startswith(('http://', 'https://')):
        errors.append('origin: must be an absolute http(s) URL')

    rules = m.get('template_rules', [])
    if not isinstance(rules, list) or any(not isinstance(r, str) for r in rules):
        errors.append('template_rules: must be a list of strings')
    else:
        for r in rules:
            if r not in KNOWN_RULES:
                errors.append(f'template_rules: unknown rule {r!r}')
        if len(set(rules)) != len(rules):
            errors.append('template_rules: a rule is repeated')

    tools = m.get('tools')
    if not isinstance(tools, list) or not tools:
        errors.append('tools: must be a non-empty list')
        tools = []
    records = m.get('records')
    if not isinstance(records, list):
        errors.append('records: must be a list')
        records = []
    ordinals = set()
    for i, rec in enumerate(records):
        if not isinstance(rec, dict):
            errors.append(f'records[{i}]: must be an object')
            continue
        for field in ('ordinal', 'method', 'path', 'status', 'content_type'):
            if field not in rec:
                errors.append(f'records[{i}]: missing {field!r}')
        if isinstance(rec.get('ordinal'), int):
            ordinals.add(rec['ordinal'])
        if isinstance(rec.get('method'), str) and rec['method'] not in KNOWN_METHODS:
            errors.append(f"records[{i}]: unknown method {rec['method']!r}")

    seen_names = set()
    reads = writes = 0
    for i, t in enumerate(tools):
        tag = f'tools[{i}]'
        if not isinstance(t, dict):
            errors.append(f'{tag}: must be an object')
            continue
        tname = t.get('name')
        if not isinstance(tname, str) or not TOOL_NAME_RE.match(tname):
            errors.append(f'{tag}: name must match [a-z0-9_] and be <= 60 chars')
        elif tname in seen_names:
            errors.append(f'{tag}: duplicate tool name {tname!r}')
        else:
            seen_names.add(tname)
        method = t.get('method')
        if method not in KNOWN_METHODS:
            errors.append(f'{tag}: unknown or missing method {method!r}')
        elif method in READ_METHODS:
            reads += 1
        else:
            writes += 1
        tmpl = t.get('path_template')
        if not isinstance(tmpl, str) or not tmpl.startswith('/'):
            errors.append(f'{tag}: path_template must start with /')
            tmpl = ''
        elif not (tmpl.startswith('/api/') or tmpl.startswith('/apis/') or '{' in tmpl):
            warnings.append(f'{tag}: path_template {tmpl!r} is not under /api/ or /apis/')
        params = t.get('params', [])
        if not isinstance(params, list):
            errors.append(f'{tag}: params must be a list')
            params = []
        pnames = {pp.get('name') for pp in params if isinstance(pp, dict)}
        for ph in PLACEHOLDER_RE.findall(tmpl):
            if ph not in pnames:
                errors.append(f'{tag}: placeholder {{{ph}}} has no param entry')
        for field in ('statuses', 'content_types', 'record_ordinals'):
            if not isinstance(t.get(field), list) or not t.get(field):
                errors.append(f'{tag}: {field} must be a non-empty list')
        for o in t.get('record_ordinals', []) or []:
            if o not in ordinals:
                errors.append(f'{tag}: record_ordinal {o} has no record pointer')

    excluded = m.get('excluded', [])
    if not isinstance(excluded, list):
        errors.append('excluded: must be a list')
        excluded = []

    valid = not errors
    L = [f'# RL environment manifest — {os.path.basename(args.manifest)}', '']
    L.append('> Behaviour research only. Structural validation of an REA')
    L.append('> environment manifest — counts and names only.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Name | `{name}` |' if isinstance(name, str) else '| Name | (missing) |')
    L.append(f'| Origin | `{origin}` |' if isinstance(origin, str) else '| Origin | (missing) |')
    L.append(f'| Verdict | {"VALID" if valid else "INVALID"} |')
    L.append(f'| Tools | {len(tools)} ({reads} read, {writes} write) |')
    L.append(f'| Records cited | {len(records)} |')
    L.append(f'| Excluded groups | {len(excluded)} |')
    L.append(f'| Template rules | {", ".join(rules) if rules else "(none)"} |')
    L.append(f'| Errors | {len(errors)} |')
    L.append(f'| Warnings | {len(warnings)} |')
    L.append(f'| Size | {os.path.getsize(args.manifest):,} bytes |')
    L.append('')
    if errors:
        L.append('## Errors')
        L.append('')
        for e in errors:
            L.append(f'- {e}')
        L.append('')
    if warnings:
        L.append('## Warnings')
        L.append('')
        for w in warnings:
            L.append(f'- {w}')
        L.append('')
    if valid:
        L.append('The manifest is structurally valid: every tool name, path')
        L.append('template, parameter, and record pointer checks out. This')
        L.append('does not prove the capture behind it recorded any write')
        L.append('effect — check the environment coverage view in REA for')
        L.append('that before training against it.')
        L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} (valid={valid}, errors={len(errors)})')
    else:
        print(text, end='')
    return 0 if valid else 2


if __name__ == '__main__':
    sys.exit(main())
