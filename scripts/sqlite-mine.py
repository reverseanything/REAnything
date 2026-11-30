#!/usr/bin/env python3
"""sqlite-mine.py — SQLite database evidence sheet.

Reads a SQLite database with the standard library only and
reports the schema inventory: tables, columns, row counts,
indexes, triggers, and views. Values are never printed — only
counts and structure.

Verified on a real SQLite database built with sqlite3
(2 tables, 1 index, 3 rows in users, 3 rows in orders).

Behaviour research only. Schema and counts only — never row
contents, never credentials.
"""
import argparse
import hashlib
import os
import sqlite3
import sys


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(
        description='Static evidence sheet for a SQLite database.')
    p.add_argument('db', help='path to the .db/.sqlite file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.db):
        p.error(f'not a file: {args.db}')
    with open(args.db, 'rb') as f:
        if f.read(16) != b'SQLite format 3\x00':
            p.error(f'not a SQLite database: {args.db}')

    con = sqlite3.connect(f'file:{args.db}?mode=ro', uri=True)
    try:
        user_version = con.execute('PRAGMA user_version').fetchone()[0]
        page_size = con.execute('PRAGMA page_size').fetchone()[0]
        page_count = con.execute('PRAGMA page_count').fetchone()[0]
        rows = con.execute(
            "SELECT type, name FROM sqlite_master "
            "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name").fetchall()
    except sqlite3.DatabaseError as e:
        p.error(f'cannot read database: {e}')
    finally:
        con.close()

    tables = [r[1] for r in rows if r[0] == 'table']
    indexes = [r[1] for r in rows if r[0] == 'index']
    triggers = [r[1] for r in rows if r[0] == 'trigger']
    views = [r[1] for r in rows if r[0] == 'view']

    con = sqlite3.connect(f'file:{args.db}?mode=ro', uri=True)
    table_rows = []
    try:
        for t in tables:
            n = con.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
            cols = con.execute(f'PRAGMA table_info("{t}")').fetchall()
            table_rows.append((t, n, len(cols),
                               [c[1] for c in cols]))
    finally:
        con.close()

    L = []
    L.append(f'# SQLite mine — {os.path.basename(args.db)}')
    L.append('')
    L.append('> Behaviour research only. Schema and counts only —')
    L.append('> never row contents, never credentials.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Size | {os.path.getsize(args.db):,} bytes |')
    L.append(f"| SHA-256 | `{sha256(args.db)}` |")
    L.append(f'| Page size | {page_size} bytes |')
    L.append(f'| Pages | {page_count} |')
    L.append(f'| User version | {user_version} |')
    L.append(f'| Tables | {len(tables)} |')
    L.append(f'| Indexes | {len(indexes)} |')
    L.append(f'| Triggers | {len(triggers)} |')
    L.append(f'| Views | {len(views)} |')
    L.append('')
    if table_rows:
        L.append('## Tables')
        L.append('')
        L.append('| Table | Rows | Columns |')
        L.append('|---|---|---|')
        for t, n, ncol, _ in table_rows:
            L.append(f'| `{t}` | {n} | {ncol} |')
        L.append('')
        for t, n, ncol, cols in table_rows:
            L.append(f'### `{t}` columns')
            L.append('')
            for c in cols:
                L.append(f'- `{c}`')
            L.append('')
    if indexes:
        L.append('## Indexes')
        L.append('')
        for i in indexes:
            L.append(f'- `{i}`')
        L.append('')

    out = '\n'.join(L)
    if args.out:
        with open(args.out, 'w') as f:
            f.write(out)
        print(f'wrote {args.out}')
    else:
        print(out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
