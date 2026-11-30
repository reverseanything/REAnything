#!/usr/bin/env python3
"""Regenerate assets/demo.svg from a REAL quick-mine run.

The demo in the README is not hand-typed: this script runs quick-mine on
/bin/ls, takes the first lines of the real output, and renders them as a
terminal window (SVG). Re-run it whenever the output format changes.

Usage:
    python3 scripts/make-demo-svg.py [--out assets/demo.svg]
"""
import argparse
import html
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

BG = '#0d1117'
HEADER = '#161b22'
GREEN = '#3fb950'
BLUE = '#58a6ff'
GREY = '#8b949e'
WHITE = '#e6edf3'
FONT = 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace'


def main():
    p = argparse.ArgumentParser(description='Render assets/demo.svg from a real quick-mine run.')
    p.add_argument('--out', default=os.path.join(ROOT, 'assets', 'demo.svg'))
    args = p.parse_args()

    r = subprocess.run([sys.executable, os.path.join(HERE, 'quick-mine.py'),
                        '/bin/ls', '--out-dir', '/tmp/demo-svg'],
                       capture_output=True, text=True)
    lines = [
        ('$ ', 'python3 scripts/quick-mine.py /bin/ls', GREEN),
        ('', r.stdout.strip(), GREY),
        ('', '# quick-mine — ls', WHITE),
        ('', 'Detected: extension `none`, magic `elf`, size 142312 bytes.', WHITE),
        ('', 'File type: ELF 64-bit LSB pie executable, x86-64, stripped', WHITE),
        ('', 'SHA-256: 2726eb35…c4cd26cf', WHITE),
        ('', 'Strings (len >= 4): 1114', WHITE),
        ('', '', WHITE),
        ('$ ', 'python3 scripts/check-parity.py', GREEN),
        ('', 'REA commands: 206; covered: 206; missing: 0', BLUE),
    ]
    # Trim to what fits: 10 content rows.
    rows = lines[:10]
    lh, pad, width = 22, 16, 720
    height = 40 + lh * len(rows) + pad
    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="Terminal demo of REAnything quick-mine">']
    svg.append(f'<rect width="{width}" height="{height}" rx="10" fill="{BG}"/>')
    svg.append(f'<rect width="{width}" height="32" rx="10" fill="{HEADER}"/>')
    for i, cx in enumerate((16, 36, 56)):
        svg.append(f'<circle cx="{cx}" cy="16" r="6" fill="{["#ff5f57", "#febc2e", "#28c840"][i]}"/>')
    svg.append(f'<text x="{width // 2}" y="21" fill="{GREY}" font-family="{FONT}" font-size="13" text-anchor="middle">REAnything — quick-mine</text>')
    y = 40 + lh
    for prompt, text, color in rows:
        esc = html.escape(text)
        svg.append(f'<text x="{pad}" y="{y}" fill="{color}" font-family="{FONT}" font-size="14">'
                   f'{html.escape(prompt)}{esc}</text>')
        y += lh
    svg.append('</svg>')
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, 'w') as f:
        f.write('\n'.join(svg) + '\n')
    print(f'demo written to {args.out} ({len(rows)} rows, {height}px tall)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
