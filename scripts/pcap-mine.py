#!/usr/bin/env python3
"""pcap-mine — packet capture inventory (no tshark needed).

Reads a .pcap file with a pure-Python parser (Ethernet + IPv4 +
TCP/UDP) and reports packet count, protocols, endpoints and the
first packet. Own traffic only — never a capture you are not
authorized to examine.

QUIC long-header inventory: for UDP/443 traffic this miner also
parses QUIC long headers (RFC 9000 §17.2) — header form bit, packet
type (Initial / 0-RTT / Handshake / Retry / Version Negotiation),
version, destination/source connection IDs and their lengths, token
length and packet-number length — and inventories connection IDs and
packet types per flow. Transport-header inventory only: no
decryption, no payload, and short-header (1-RTT) packets are not
distinguished from other UDP/443 traffic.

Honest limit: HTTP/3 URI semantics are NOT covered here. REA's pcap
family is tshark-based and its HTTP URI profile covers HTTP/1 and
HTTP/2 only ("HTTP/3 URI semantics are unexamined"); REA would only
count a `quic` protocol-stack string. This miner goes one step
further — it parses the QUIC long header — but it still cannot see
HTTP/3 URIs, because those live inside the encrypted QUIC payload,
which this miner never decrypts.

Behaviour research only. Endpoints and counts only — never packet
payloads.

Usage:
    python3 scripts/pcap-mine.py capture.pcap

Prerequisites: Python 3.8+. Exit 0 = sheet written.
"""
import argparse
import hashlib
import os
import socket
import struct
import sys
from collections import Counter

QUIC_LONG_TYPES = {0: 'Initial', 1: '0-RTT', 2: 'Handshake', 3: 'Retry'}


def quic_varint(buf, off):
    """Decode an RFC 9000 §16 variable-length integer at buf[off].

    Returns (value, next_offset), or (None, off) if truncated.
    """
    if off >= len(buf):
        return None, off
    n = 1 << (buf[off] >> 6)
    if off + n > len(buf):
        return None, off
    val = buf[off] & 0x3F
    for i in range(1, n):
        val = (val << 8) | buf[off + i]
    return val, off + n


def parse_quic_long_header(buf):
    """Parse a QUIC long header (RFC 9000 §17.2) from UDP payload bytes.

    Returns a dict with type/version/dcid/scid/packet-number length,
    or None if the payload is not a QUIC long header, or
    {'malformed': True, ...} if it starts like one but is truncated
    or inconsistent. Header inventory only — the protected payload
    after the packet number is never read.
    """
    if len(buf) < 1:
        return None
    b0 = buf[0]
    if not b0 & 0x80:
        return None  # short header (1-RTT) or not QUIC at all
    if len(buf) < 6:
        return {'malformed': True, 'reason': 'truncated fixed fields'}
    if not b0 & 0x40:
        return {'malformed': True, 'reason': 'fixed bit clear'}
    ptype = (b0 >> 4) & 0x03
    pn_len = (b0 & 0x03) + 1
    version = struct.unpack('!I', buf[1:5])[0]
    off = 5
    if off >= len(buf):
        return {'malformed': True, 'reason': 'missing DCID length'}
    dcid_len = buf[off]
    off += 1
    if off + dcid_len > len(buf):
        return {'malformed': True, 'reason': 'truncated DCID'}
    dcid = bytes(buf[off:off + dcid_len])
    off += dcid_len
    if off >= len(buf):
        return {'malformed': True, 'reason': 'missing SCID length'}
    scid_len = buf[off]
    off += 1
    if off + scid_len > len(buf):
        return {'malformed': True, 'reason': 'truncated SCID'}
    scid = bytes(buf[off:off + scid_len])
    off += scid_len
    if version == 0:
        # Version Negotiation (§17.2.1): no token/length/packet number.
        return {'type': 'Version Negotiation', 'version': 0,
                'dcid': dcid, 'scid': scid, 'pn_len': 0}
    if ptype == 0:  # Initial: token length + token + length
        token_len, off = quic_varint(buf, off)
        if token_len is None:
            return {'malformed': True, 'reason': 'truncated token length'}
        if off + token_len > len(buf):
            return {'malformed': True, 'reason': 'truncated token'}
        off += token_len
        length, off = quic_varint(buf, off)
        if length is None:
            return {'malformed': True, 'reason': 'truncated length'}
    elif ptype in (1, 2):  # 0-RTT / Handshake: length only
        length, off = quic_varint(buf, off)
        if length is None:
            return {'malformed': True, 'reason': 'truncated length'}
    else:  # Retry (§17.2.5): ODCID length + ODCID, then retry token
        if off >= len(buf):
            return {'malformed': True, 'reason': 'missing ODCID length'}
        odcid_len = buf[off]
        off += 1
        if off + odcid_len > len(buf):
            return {'malformed': True, 'reason': 'truncated ODCID'}
        off += odcid_len
        return {'type': 'Retry', 'version': version,
                'dcid': dcid, 'scid': scid, 'pn_len': 0}
    if off + pn_len > len(buf):
        return {'malformed': True, 'reason': 'truncated packet number'}
    return {'type': QUIC_LONG_TYPES[ptype], 'version': version,
            'dcid': dcid, 'scid': scid, 'pn_len': pn_len}


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def ip(b):
    return socket.inet_ntoa(b)


def main():
    p = argparse.ArgumentParser(description='Packet capture inventory.')
    p.add_argument('pcap', help='path to the .pcap file')
    p.add_argument('--out', help='write the Markdown sheet here (default: stdout)')
    args = p.parse_args()

    if not os.path.isfile(args.pcap):
        p.error(f'not a file: {args.pcap}')
    with open(args.pcap, 'rb') as f:
        data = f.read()
    if len(data) < 24:
        p.error('too small to be a pcap')
    magic = data[:4]
    endian = '<' if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    if magic not in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4',
                     b'\x4d\x3c\xb2\xa1', b'\xa1\x3c\x4d\xb2'):
        p.error('not a pcap file (bad magic)')
    _ver_major, _ver_minor, _tz, _sig, _snap, network = struct.unpack(
        endian + 'HHIIII', data[4:24])
    protos, endpoints = Counter(), Counter()
    quic_types, quic_flows = Counter(), Counter()
    quic_dcids, quic_malformed = set(), 0
    udp443_nonquic = 0
    n, off, first = 0, 24, None
    while off + 16 <= len(data):
        _ts_sec, _ts_usec, incl, _orig = struct.unpack(endian + 'IIII', data[off:off + 16])
        off += 16
        pkt = data[off:off + incl]
        off += incl
        if len(pkt) < 14:
            continue
        n += 1
        ethertype = struct.unpack('!H', pkt[12:14])[0]
        payload = pkt[14:]
        if network == 0:  # loopback: 4-byte address family
            payload = pkt[4:]
            ethertype = 0x0800
        elif network in (12, 101, 228):  # raw IPv4 (DLT_RAW / DLT_IPV4)
            payload = pkt
            ethertype = 0x0800
        if ethertype != 0x0800 or len(payload) < 20:
            protos['non-IPv4'] += 1
            continue
        ihl = (payload[0] & 0x0F) * 4
        proto = payload[9]
        src, dst = ip(payload[12:16]), ip(payload[16:20])
        seg = payload[ihl:]
        if proto == 6 and len(seg) >= 4:
            sport, dport = struct.unpack('!HH', seg[:4])
            protos['TCP'] += 1
            endpoints[f'{src}:{sport} -> {dst}:{dport}'] += 1
            if first is None:
                first = f'TCP {src}:{sport} -> {dst}:{dport}'
        elif proto == 17 and len(seg) >= 4:
            sport, dport = struct.unpack('!HH', seg[:4])
            protos['UDP'] += 1
            endpoints[f'{src}:{sport} -> {dst}:{dport}'] += 1
            if first is None:
                first = f'UDP {src}:{sport} -> {dst}:{dport}'
            if sport == 443 or dport == 443:
                udp_len = struct.unpack('!H', seg[4:6])[0] if len(seg) >= 6 else 0
                pay = seg[8:8 + max(0, udp_len - 8)] if udp_len >= 8 else seg[8:]
                q = parse_quic_long_header(pay)
                if q is None:
                    udp443_nonquic += 1
                elif q.get('malformed'):
                    quic_malformed += 1
                else:
                    flow = f'{src}:{sport} -> {dst}:{dport}'
                    quic_types[q['type']] += 1
                    quic_dcids.add((flow, bytes(q['dcid'])))
                    # DCID prefix (first 4 bytes) as the flow identifier;
                    # never payload, never the full ID in the sheet.
                    prefix = bytes(q['dcid'])[:4].hex()
                    quic_flows[(flow, q['type'], len(q['dcid']),
                                len(q['scid']), prefix)] += 1
        elif proto == 1:
            protos['ICMP'] += 1
            if first is None:
                first = f'ICMP {src} -> {dst}'
        else:
            protos[f'IP proto {proto}'] += 1

    L = [f'# PCAP mine — {os.path.basename(args.pcap)}', '']
    L.append('> Behaviour research only. Endpoints and counts from your')
    L.append('> own capture — never packet payloads.')
    L.append('')
    L.append('| Field | Value |')
    L.append('|---|---|')
    L.append(f'| Packets | {n:,} |')
    if first:
        L.append(f'| First packet | {first} |')
    L.append(f'| Size | {os.path.getsize(args.pcap):,} bytes |')
    L.append(f'| SHA-256 | `{sha256(args.pcap)}` |')
    L.append('')
    if protos:
        L.append('## Protocols [DEC-TARGET]')
        L.append('')
        L.append('| Protocol | Packets |')
        L.append('|---|---|')
        for k, v in protos.most_common():
            L.append(f'| {k} | {v:,} |')
        L.append('')
    if endpoints:
        L.append('## Endpoints (top 10) [DEC-TARGET]')
        L.append('')
        L.append('| Endpoint | Packets |')
        L.append('|---|---|')
        for k, v in endpoints.most_common(10):
            L.append(f'| {k} | {v:,} |')
        L.append('')
    if quic_types or udp443_nonquic or quic_malformed:
        L.append('## QUIC long-header inventory [WEB]')
        L.append('')
        L.append('> QUIC transport-header inventory only (RFC 9000 §17.2) —')
        L.append('> no decryption, no payload. HTTP/3 URI semantics are NOT')
        L.append('> covered here: REA\'s HTTP URI profile covers HTTP/1 and')
        L.append('> HTTP/2 only, and HTTP/3 URIs live inside the encrypted')
        L.append('> QUIC payload. Short-header (1-RTT) packets are not')
        L.append('> distinguished from other UDP/443 traffic.')
        L.append('')
        L.append('| Packet type | Packets |')
        L.append('|---|---|')
        for k, v in quic_types.most_common():
            L.append(f'| {k} | {v:,} |')
        L.append(f'| Distinct DCIDs | {len(quic_dcids):,} |')
        L.append(f'| UDP/443 non-QUIC | {udp443_nonquic:,} |')
        L.append(f'| Malformed QUIC long headers | {quic_malformed:,} |')
        L.append('')
        if quic_flows:
            L.append('| Flow | Type | DCID len | SCID len | DCID prefix | Packets |')
            L.append('|---|---|---|---|---|---|')
            for (flow, typ, dlen, slen, prefix), v in quic_flows.most_common():
                L.append(f'| {flow} | {typ} | {dlen} | {slen} | `{prefix}` | {v:,} |')
            L.append('')
    text = '\n'.join(L) + '\n'
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'sheet written to {args.out} ({n} packets)')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
