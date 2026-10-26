#!/usr/bin/env python3
"""
SHADE-Sim -- minimal pcap reader and flow assembler.

Pure standard library. No dpkt, no scapy, no pyshark.

That is a deliberate constraint, not an inconvenience: the testbed containers
have no internet access, so anything requiring `pip install` at runtime is a
liability. Classic pcap (what `tcpdump -w` writes) is a simple format and
parsing Ethernet/IPv4/TCP headers is about sixty lines. We do not parse
payloads at all -- the entire premise of the project is that payloads are
encrypted and unavailable.

Handles:
  * classic pcap, both byte orders, microsecond and nanosecond timestamps
  * Ethernet (DLT 1), Linux cooked capture (DLT 113), raw IP (DLT 101/12/14)
  * IPv4 + TCP only (the testbed is IPv4/TCP by construction)

Deliberately does NOT handle:
  * pcapng -- run tcpdump, not dumpcap. If you get a magic-number error,
    that is almost certainly what happened.
  * IP fragment reassembly -- irrelevant here, and silently wrong elsewhere,
    so we count fragments and report them rather than guessing.
"""

import socket
import struct
import sys
from collections import defaultdict

PCAP_MAGICS = {
    0xA1B2C3D4: ("<", 1e-6),   # little endian, microseconds
    0xD4C3B2A1: (">", 1e-6),
    0xA1B23C4D: ("<", 1e-9),   # little endian, nanoseconds
    0x4D3CB2A1: (">", 1e-9),
}

DLT_ETHERNET = 1
DLT_RAW_IP = (12, 14, 101)
DLT_LINUX_SLL = 113
DLT_LINUX_SLL2 = 276


class Packet:
    __slots__ = ("ts", "src", "dst", "sport", "dport", "size", "payload_len",
                 "flags", "seq")

    def __init__(self, ts, src, dst, sport, dport, size, payload_len, flags,
                 seq):
        self.ts = ts
        self.src = src
        self.dst = dst
        self.sport = sport
        self.dport = dport
        self.size = size                  # full frame length on the wire
        self.payload_len = payload_len    # TCP payload only
        self.flags = flags
        self.seq = seq


def _ip4(b):
    return "%d.%d.%d.%d" % (b[0], b[1], b[2], b[3])


def _ip6(b):
    return socket.inet_ntop(socket.AF_INET6, bytes(b))


def read_pcap(path, max_packets=None):
    """Yield Packet objects for IPv4/TCP frames. Non-TCP frames are skipped."""
    with open(path, "rb") as fh:
        hdr = fh.read(24)
        if len(hdr) < 24:
            raise ValueError(f"{path}: truncated pcap header")
        magic = struct.unpack("<I", hdr[:4])[0]
        if magic not in PCAP_MAGICS:
            magic_be = struct.unpack(">I", hdr[:4])[0]
            if magic_be == 0x0A0D0D0A:
                raise ValueError(
                    f"{path}: this is a pcapng file, not classic pcap. "
                    f"Capture with `tcpdump -w`, not dumpcap.")
            raise ValueError(f"{path}: unrecognised magic 0x{magic:08X}")

        endian, tick = PCAP_MAGICS[magic]
        _, _, _, _, _, dlt = struct.unpack(endian + "HHiIII", hdr[4:24])

        rec_fmt = endian + "IIII"
        n = 0
        while True:
            rh = fh.read(16)
            if len(rh) < 16:
                break
            ts_sec, ts_frac, incl, orig = struct.unpack(rec_fmt, rh)
            data = fh.read(incl)
            if len(data) < incl:
                break
            ts = ts_sec + ts_frac * tick

            p = _parse_frame(data, dlt, orig, ts)
            if p is not None:
                yield p
                n += 1
                if max_packets and n >= max_packets:
                    return


def _parse_frame(data, dlt, orig_len, ts):
    """Dispatches to IPv4 or IPv6 parsing based on the link-layer ethertype.

    Extended beyond the original IPv4-only design (the testbed itself is
    IPv4-only by construction) specifically for D21's realism check, which
    captures real-world traffic -- and real-world traffic to modern
    Cloudflare-fronted services is overwhelmingly IPv6 on current macOS. A
    capture that only decoded IPv4 recovered 2 flows out of 75,897 packets
    (99.99% IPv6) here; without this fix the realism check cannot run on
    real captures at all."""
    off = 0
    is_v6 = False
    if dlt == DLT_ETHERNET:
        if len(data) < 14:
            return None
        etype = struct.unpack(">H", data[12:14])[0]
        off = 14
        # unwrap a single VLAN tag if present
        if etype == 0x8100:
            if len(data) < 18:
                return None
            etype = struct.unpack(">H", data[16:18])[0]
            off = 18
        if etype == 0x86DD:
            is_v6 = True
        elif etype != 0x0800:
            return None
    elif dlt == DLT_LINUX_SLL:
        if len(data) < 16:
            return None
        etype = struct.unpack(">H", data[14:16])[0]
        if etype == 0x86DD:
            is_v6 = True
        elif etype != 0x0800:
            return None
        off = 16
    elif dlt == DLT_LINUX_SLL2:
        if len(data) < 20:
            return None
        etype = struct.unpack(">H", data[0:2])[0]
        if etype == 0x86DD:
            is_v6 = True
        elif etype != 0x0800:
            return None
        off = 20
    elif dlt in DLT_RAW_IP:
        off = 0
        if len(data) > off:
            is_v6 = (data[off] >> 4) == 6
    else:
        return None

    if is_v6:
        return _parse_ipv6(data, off, orig_len, ts)
    return _parse_ipv4(data, off, orig_len, ts)


def _parse_ipv4(data, off, orig_len, ts):
    if len(data) < off + 20:
        return None
    vihl = data[off]
    if (vihl >> 4) != 4:
        return None
    ihl = (vihl & 0x0F) * 4
    if ihl < 20 or len(data) < off + ihl:
        return None
    total_len = struct.unpack(">H", data[off + 2:off + 4])[0]
    frag = struct.unpack(">H", data[off + 6:off + 8])[0]
    if (frag & 0x1FFF) != 0:
        return None                      # non-first fragment: skip, do not guess
    proto = data[off + 9]
    if proto != 6:
        return None
    src = _ip4(data[off + 12:off + 16])
    dst = _ip4(data[off + 16:off + 20])

    t = off + ihl
    if len(data) < t + 20:
        return None
    sport, dport, seq = struct.unpack(">HHI", data[t:t + 8])
    doff = (data[t + 12] >> 4) * 4
    flags = data[t + 13]
    payload_len = max(0, total_len - ihl - doff)

    return Packet(ts, src, dst, sport, dport, orig_len, payload_len, flags, seq)


def _parse_ipv6(data, off, orig_len, ts):
    """IPv6 base header is a fixed 40 bytes (no options). Walks the handful
    of simple extension headers that share the same [next-header, length]
    layout; a genuine fragment header causes a skip, matching IPv4's policy
    of not reassembling fragments rather than guessing."""
    if len(data) < off + 40:
        return None
    if (data[off] >> 4) != 6:
        return None
    payload_len = struct.unpack(">H", data[off + 4:off + 6])[0]
    next_header = data[off + 6]
    src = _ip6(data[off + 8:off + 24])
    dst = _ip6(data[off + 24:off + 40])

    t = off + 40
    while next_header in (0, 43, 60):     # hop-by-hop, routing, dest options
        if len(data) < t + 2:
            return None
        nh2 = data[t]
        adv = (data[t + 1] + 1) * 8
        if len(data) < t + adv:
            return None
        next_header = nh2
        t += adv
    if next_header == 44:                 # fragment header: skip, do not guess
        return None
    if next_header != 6:
        return None

    if len(data) < t + 20:
        return None
    sport, dport, seq = struct.unpack(">HHI", data[t:t + 8])
    doff = (data[t + 12] >> 4) * 4
    flags = data[t + 13]
    tcp_payload_len = max(0, payload_len - (t - (off + 40)) - doff)

    return Packet(ts, src, dst, sport, dport, orig_len, tcp_payload_len, flags, seq)


def flows_from_pcap(path, max_packets=None):
    """Group packets into bidirectional TCP flows.

    Key is (client_ip, client_port, server_ip, server_port), with the client
    side determined by whichever endpoint sends the first SYN without ACK.
    If no SYN is seen -- a flow already in progress when capture started --
    the first packet's source is assumed to be the client and the flow is
    marked `saw_syn=False` so it can be excluded.
    """
    flows = defaultdict(lambda: {"pkts": [], "saw_syn": False, "key": None})
    for p in read_pcap(path, max_packets):
        syn = bool(p.flags & 0x02)
        ack = bool(p.flags & 0x10)
        a = (p.src, p.sport)
        b = (p.dst, p.dport)
        canon = (a, b) if a <= b else (b, a)
        f = flows[canon]
        if syn and not ack:
            f["key"] = (p.src, p.sport, p.dst, p.dport)
            f["saw_syn"] = True
        elif f["key"] is None:
            f["key"] = (p.src, p.sport, p.dst, p.dport)
        f["pkts"].append(p)

    out = []
    for f in flows.values():
        if not f["pkts"]:
            continue
        cip, cport, sip, sport = f["key"]
        out.append({
            "client_ip": cip, "client_port": cport,
            "server_ip": sip, "server_port": sport,
            "saw_syn": f["saw_syn"],
            "packets": sorted(f["pkts"], key=lambda x: x.ts),
        })
    return out


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: pcap_reader.py <file.pcap>")
    fl = flows_from_pcap(sys.argv[1])
    print(f"{len(fl)} TCP flows")
    for f in fl[:10]:
        print(f"  {f['client_ip']}:{f['client_port']} -> "
              f"{f['server_ip']}:{f['server_port']}  "
              f"{len(f['packets'])} pkts  syn={f['saw_syn']}")
