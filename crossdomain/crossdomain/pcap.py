"""Reads a pcap file written by tcpdump and returns, for every IPv4 packet, its outer headers and,
if it is a VXLAN packet, the headers of the packet carried inside it.

A VXLAN packet is an ordinary UDP packet to port 4789. Its payload is an 8-byte VXLAN header
followed by a complete Ethernet frame, the frame the pod sent.
"""
import struct

VXLAN_PORT = 4789


def ip_headers(frame):
    """Parses an Ethernet frame. Returns (src, dst, proto, sport, dport, ip_len, l4_payload) or None."""
    if len(frame) < 34 or frame[12:14] != b"\x08\x00":
        return None
    ip = frame[14:]
    ihl = (ip[0] & 0x0F) * 4
    ip_len = struct.unpack("!H", ip[2:4])[0]
    proto = ip[9]
    src = ".".join(map(str, ip[12:16]))
    dst = ".".join(map(str, ip[16:20]))
    l4 = ip[ihl:]
    sport = dport = 0
    payload = b""
    if proto == 17 and len(l4) >= 8:
        sport, dport = struct.unpack("!HH", l4[:4])
        payload = l4[8:]
    elif proto == 6 and len(l4) >= 20:
        sport, dport = struct.unpack("!HH", l4[:4])
        payload = l4[(l4[12] >> 4) * 4:]
    return src, dst, proto, sport, dport, ip_len, payload


def read(path):
    """Yields dicts with keys t, outer (a 5-tuple), length, and inner (a 5-tuple or None)."""
    with open(path, "rb") as f:
        magic = struct.unpack("<I", f.read(24)[:4])[0]
        e = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
        nano = magic in (0xA1B23C4D, 0x4D3CB2A1)
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                return
            sec, frac, incl, _ = struct.unpack(e + "IIII", rh)
            frame = f.read(incl)
            h = ip_headers(frame)
            if h is None:
                continue
            src, dst, proto, sport, dport, ip_len, payload = h
            inner = None
            if proto == 17 and dport == VXLAN_PORT and len(payload) > 8:
                ih = ip_headers(payload[8:])
                if ih:
                    inner = ih[:5]
            yield {"t": sec + frac / (1e9 if nano else 1e6), "outer": (src, dst, proto, sport, dport),
                   "length": ip_len, "inner": inner}
