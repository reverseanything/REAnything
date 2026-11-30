#!/usr/bin/env python3
"""signal-mine — decode a recorded signal with sigrok-cli.

The answer to REA's `decode_signal_recording`: sigrok-cli (free,
libsigrokdecode) decodes a recording — here a VCD file — with a
protocol decoder stack, e.g. UART. This wrapper either decodes a VCD
you hand it, or synthesizes a real, valid VCD carrying known UART
bytes and cross-checks the decoder's output against what was put in.

Behaviour research only. Decoding of a recording you own or are
authorized to examine. Counts and byte values only.

Usage:
    python3 scripts/signal-mine.py                     # synthesize + decode + cross-check
    python3 scripts/signal-mine.py uart.vcd            # decode an existing VCD
    python3 scripts/signal-mine.py --payload HELLO --baudrate 9600

Prerequisites: sigrok-cli 0.7.2+ with libsigrokdecode on Linux, named
by absolute path (default $REA_SIGROK_COMMAND, else
/usr/bin/sigrok-cli). Exit 0 = sheet written, decoded bytes match
the expected payload (when one is known).
"""
import argparse
import os
import re
import subprocess
import sys
import tempfile

DEFAULT_SIGROK = os.environ.get('REA_SIGROK_COMMAND', '/usr/bin/sigrok-cli')
DEFAULT_PAYLOAD = 'RE-MINE'
DEFAULT_BAUDRATE = 9600


def make_vcd(payload, baudrate, rx_name, path):
    """Write a valid VCD carrying `payload` as UART 8N1 on `rx_name`.

    Timescale 1 us; one bit lasts round(1e6/baudrate) us (104 us at
    9600 baud, 0.16% off nominal — well within decoder tolerance).
    Idle high, start bit low, 8 data bits LSB first, stop bit high,
    one idle bit between frames.
    """
    bit_us = max(1, round(1_000_000 / baudrate))
    events = [(0, 1)]
    t = 5 * bit_us  # idle high before the first frame
    for byte in payload:
        events.append((t, 0))          # start bit
        t += bit_us
        for i in range(8):
            events.append((t, (byte >> i) & 1))
            t += bit_us
        events.append((t, 1))          # stop bit
        t += 2 * bit_us                # stop bit duration + one idle bit
    lines = [
        '$date',
        '  2026-11-29',
        '$end',
        '$version signal-mine fixture generator $end',
        '$timescale 1 us $end',
        '$scope module top $end',
        f'$var wire 1 ! {rx_name} $end',
        '$upscope $end',
        '$enddefinitions $end',
        '#0',
        '1!',
    ]
    for time_us, val in events:
        lines.append(f'#{time_us}')
        lines.append(f'{val}!')
    with open(path, 'w') as f:
        f.write('\n'.join(lines) + '\n')
    return bit_us


def decode(sigrok, vcd, rx_name, baudrate, annotations):
    """Run sigrok-cli's UART decoder on a VCD; return (bytes, raw, version)."""
    decoder = f'uart:rx={rx_name}:baudrate={baudrate}'
    r = subprocess.run(
        [sigrok, '-i', os.path.abspath(vcd), '-I', 'vcd',
         '-P', decoder, '-A', annotations],
        capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        print(f'sigrok-cli failed (exit {r.returncode}):\n{r.stderr[-2000:]}',
              file=sys.stderr)
        return None, r.stdout + r.stderr, None
    # Annotation lines look like "uart-1: 52" (hex byte) or
    # "1104-1938 uart-1: 52" with a sample range prefix.
    values = []
    for line in r.stdout.splitlines():
        m = re.search(r'uart-\d+:\s*([0-9A-Fa-f]{2})\s*$', line.strip())
        if m:
            values.append(int(m.group(1), 16))
    ver = subprocess.run([sigrok, '--version'], capture_output=True,
                         text=True, timeout=30)
    version = ver.stdout.splitlines()[0].strip() if ver.stdout else 'unknown'
    return values, r.stdout + r.stderr, version


def main():
    p = argparse.ArgumentParser(
        description='Decode a VCD signal recording with sigrok-cli (UART decoder).')
    p.add_argument('vcd', nargs='?',
                   help='VCD recording to decode (default: synthesize one)')
    p.add_argument('--payload', default=DEFAULT_PAYLOAD,
                   help=f'bytes to put in a synthesized VCD (default: {DEFAULT_PAYLOAD})')
    p.add_argument('--baudrate', type=int, default=DEFAULT_BAUDRATE,
                   help=f'UART baudrate (default: {DEFAULT_BAUDRATE})')
    p.add_argument('--rx', default='RX',
                   help='VCD signal name carrying UART RX (default: RX)')
    p.add_argument('--expected',
                   help='expected decoded text to cross-check against (default: --payload when synthesizing)')
    p.add_argument('--annotations', default='uart=rx-data',
                   help='annotation classes to keep (default: uart=rx-data)')
    p.add_argument('--sigrok', default=DEFAULT_SIGROK,
                   help='sigrok-cli by absolute path (default: $REA_SIGROK_COMMAND or /usr/bin/sigrok-cli)')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isabs(args.sigrok):
        p.error(f'--sigrok must name sigrok-cli by absolute path: {args.sigrok}')
    if not os.path.isfile(args.sigrok):
        p.error(f'sigrok-cli not found at {args.sigrok} — install it (apt install sigrok-cli) '
                'or pass --sigrok /absolute/path/to/sigrok-cli')

    tmp = None
    vcd = args.vcd
    expected = args.expected
    if vcd is None:
        tmp = tempfile.mkdtemp(prefix='signal-mine-')
        vcd = os.path.join(tmp, 'uart.vcd')
        make_vcd(args.payload.encode(), args.baudrate, args.rx, vcd)
        if expected is None:
            expected = args.payload
    elif not os.path.isfile(vcd):
        p.error(f'not a file: {vcd}')

    values, raw, version = decode(args.sigrok, vcd, args.rx,
                                  args.baudrate, args.annotations)
    vcd_size = os.path.getsize(vcd) if os.path.isfile(vcd) else 0
    if tmp:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)
    if values is None:
        return 1

    decoded = bytes(values)
    try:
        decoded_text = decoded.decode('ascii')
    except UnicodeDecodeError:
        decoded_text = None
    match = (expected is not None and decoded_text == expected)

    L = [f'# Signal mine — {os.path.basename(vcd)}', '']
    L.append('> Behaviour research only. sigrok-cli protocol decoding of')
    L.append('> a recording you own or are authorized to examine.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Tool | `{args.sigrok}` ({version}) |')
    L.append(f'| Decoder | `uart:rx={args.rx}:baudrate={args.baudrate}` |')
    L.append(f'| Annotations | `{args.annotations}` |')
    L.append(f'| Input format | VCD |')
    L.append(f'| Decoded bytes | {len(values)} |')
    L.append(f'| Decoded values (hex) | {" ".join(f"{b:02X}" for b in values) if values else "(none)"} |')
    if decoded_text is not None:
        L.append(f'| Decoded text | `{decoded_text}` |')
    if expected is not None:
        L.append(f'| Expected text | `{expected}` |')
        L.append(f'| Cross-check | {"MATCH" if match else "MISMATCH"} |')
    L.append(f'| Recording size | {vcd_size:,} bytes |')
    L.append('')
    if expected is not None and not match:
        L.append('> WARNING: decoded bytes do not match the expected payload.')
        L.append('> Raw sigrok output:')
        L.append('> ```')
        for line in raw.splitlines():
            L.append(f'> {line}')
        L.append('> ```')
        L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({len(values)} bytes decoded, '
              f'{"match" if match else "MISMATCH" if expected is not None else "no cross-check"})')
    else:
        print(text, end='')
    return 0 if (expected is None or match) else 1


if __name__ == '__main__':
    sys.exit(main())
