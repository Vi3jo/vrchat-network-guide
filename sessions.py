#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Per-session summary of VRChat UDP flows in a pcap."""
import struct, sys, datetime
from collections import defaultdict

PATH = sys.argv[1]
data = open(PATH, 'rb').read()
off = 24
pkts = []
while off + 16 <= len(data):
    ts_s, ts_f, incl, orig = struct.unpack('<IIII', data[off:off+16])
    if off + 16 + incl > len(data): break
    pkts.append((ts_s + ts_f/1e6, data[off+16:off+16+incl]))
    off += 16 + incl

def hm(ts): return datetime.datetime.fromtimestamp(ts).strftime('%H:%M:%S.%f')[:-3]

VPORTS = set(range(27000, 27003)) | set(range(5055, 5059)) | set(range(3478, 3482)) | {5349}
sess = defaultdict(lambda: {'up': [], 'down': [], 'lastsrv': None, 'first': None, 'last': None})
for ts, f in pkts:
    if len(f) < 34 or struct.unpack('!H', f[12:14])[0] != 0x0800: continue
    if f[23] != 17: continue
    ihl = (f[14] & 0xF) * 4; l4 = 14 + ihl
    sp, dp = struct.unpack('!HH', f[l4:l4+4])
    if sp not in VPORTS and dp not in VPORTS: continue
    src = '.'.join(map(str, f[26:30])); dst = '.'.join(map(str, f[30:34]))
    ln = struct.unpack('!H', f[l4+4:l4+6])[0] - 8
    if src == '192.168.1.33':
        key = (src, sp, dst, dp)          # client -> server
        sess[key]['up'].append((ts, ln))
    else:
        key = (dst, dp, src, sp)
        sess[key]['down'].append((ts, ln))
    s = sess[key]
    s['first'] = ts if s['first'] is None else min(s['first'], ts)
    s['last'] = ts if s['last'] is None else max(s['last'], ts)
    if key in sess and sess[key] is s and src != '192.168.1.33':
        s['lastsrv'] = ts

print(f'== {PATH} ==')
print(f'{"session":44} {"up":>4} {"down":>4} {"span":>7} {"tail-silence":>12}  verdict')
rows = []
for key, s in sess.items():
    if not s['up']: continue
    cs, cp, sv, sp = key
    nup, ndn = len(s['up']), len(s['down'])
    span = s['last'] - s['first']
    # tail silence: if last packet is client's and nothing from server after
    tail = 0.0; lastsrv_gap = None
    if s['lastsrv'] is not None:
        tail = s['last'] - s['lastsrv']
        lastsrv_gap = tail
    else:
        tail = span
    verdict = 'OK' if ndn > 0 and tail < 5 else ('DEAD-AFTER-HANDSHAKE' if ndn <= 8 else 'DEAD')
    if ndn == 0: verdict = 'NO-RESPONSE-AT-ALL'
    rows.append((s['first'], key, nup, ndn, span, tail, verdict))
for first, key, nup, ndn, span, tail, verdict in sorted(rows):
    cs, cp, sv, sp = key
    name = f'{cs}:{cp} -> {sv}:{sp}'
    print(f'{name:44} {nup:>4} {ndn:>4} {span:>6.1f}s {tail:>11.1f}s  {verdict}  start={hm(first)}')