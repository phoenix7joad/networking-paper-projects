"""Reads pcap files and turns each flow into one row of features that a programmable switch
could compute from the first few packets.

    python -m switchforest.features data/capA        # writes data/capA/flows.csv

A flow is all packets with the same protocol and the same two (address, port) endpoints, in
either direction. A flow ends after IDLE_S seconds without packets. The features are computed
over the first N packets, because a switch has to decide early and can keep only a few
counters per flow. Every feature is an integer and needs only addition, comparison, min and
max to update, which is what switch hardware can do per packet. The mean packet length needs a
division, which a switch cannot do per packet; it is included here as in iGuard and AdaFlow,
and a switch would approximate it with a shift when the packet count is a power of two.
"""
import argparse
import json
import os
import struct

import pandas as pd

N = 8
IDLE_S = 5.0
FEATURES = ["pkts", "fwd_pkts", "bwd_pkts", "bytes", "min_len", "max_len", "mean_len",
            "min_iat_us", "max_iat_us", "duration_us", "syn", "fin", "rst", "psh", "dst_port", "proto"]


def read_pcap(path):
    """Yields (timestamp in seconds, src ip, dst ip, proto, sport, dport, ip length, tcp flags)."""
    with open(path, "rb") as f:
        gh = f.read(24)
        magic = struct.unpack("<I", gh[:4])[0]
        endian = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
        nano = magic in (0xA1B23C4D, 0x4D3CB2A1)
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                return
            sec, frac, incl, _ = struct.unpack(endian + "IIII", rh)
            pkt = f.read(incl)
            ts = sec + frac / (1e9 if nano else 1e6)
            if len(pkt) < 34 or pkt[12:14] != b"\x08\x00":
                continue                                     # not IPv4
            ip = pkt[14:]
            ihl = (ip[0] & 0x0F) * 4
            iplen = struct.unpack("!H", ip[2:4])[0]
            proto = ip[9]
            src, dst = ip[12:16], ip[16:20]
            l4 = ip[ihl:]
            sport = dport = flags = 0
            if proto in (6, 17) and len(l4) >= 4:
                sport, dport = struct.unpack("!HH", l4[:4])
                if proto == 6 and len(l4) >= 14:
                    flags = l4[13]
            yield ts, src, dst, proto, sport, dport, iplen, flags


def flows_from_pcap(path, n=N, idle=IDLE_S):
    active = {}
    done = []

    def finish(key):
        st = active.pop(key)
        done.append(st)

    for ts, src, dst, proto, sport, dport, iplen, flags in read_pcap(path):
        a, b = (src, sport), (dst, dport)
        key = (proto,) + ((a, b) if a <= b else (b, a))
        st = active.get(key)
        if st is not None and ts - st["last"] > idle:
            finish(key)
            st = None
        if st is None:
            st = active[key] = {"init": a, "first": ts, "last": ts, "dst_port": dport, "proto": proto,
                                "lens": [], "times": [], "fwd": 0, "flags": [],
                                "src": ".".join(map(str, src)), "dst": ".".join(map(str, dst))}
        st["last"] = ts
        if len(st["lens"]) < n:
            st["lens"].append(iplen)
            st["times"].append(ts)
            st["flags"].append(flags)
            st["fwd"] += a == st["init"]
    for key in list(active):
        finish(key)

    rows = []
    for st in done:
        lens, times, fl = st["lens"], st["times"], st["flags"]
        iats = [int((t2 - t1) * 1e6) for t1, t2 in zip(times, times[1:])]
        rows.append({
            "pkts": len(lens), "fwd_pkts": st["fwd"], "bwd_pkts": len(lens) - st["fwd"],
            "bytes": sum(lens), "min_len": min(lens), "max_len": max(lens), "mean_len": sum(lens) // len(lens),
            "min_iat_us": min(iats) if iats else 0, "max_iat_us": max(iats) if iats else 0,
            "duration_us": int((times[-1] - times[0]) * 1e6),
            "syn": sum(bool(f & 0x02) for f in fl), "fin": sum(bool(f & 0x01) for f in fl),
            "rst": sum(bool(f & 0x04) for f in fl), "psh": sum(bool(f & 0x08) for f in fl),
            "dst_port": st["dst_port"], "proto": st["proto"],
            "t_first": st["first"], "src": st["src"], "dst": st["dst"],
        })
    return pd.DataFrame(rows)


def build(capture_dir):
    ben = flows_from_pcap(os.path.join(capture_dir, "benign.pcap"))
    ben = ben[(ben.src == "10.0.0.1") | (ben.dst == "10.0.0.1")].copy()
    ben["attack"] = "benign"
    atk = flows_from_pcap(os.path.join(capture_dir, "attack.pcap"))
    atk = atk[(atk.src != "10.0.0.1") & (atk.dst != "10.0.0.1")].copy()
    phases = json.load(open(os.path.join(capture_dir, "phases.json")))
    atk["attack"] = None
    for ph in phases:
        m = (atk.t_first >= ph["start"]) & (atk.t_first <= ph["end"] + 1)
        atk.loc[m, "attack"] = ph["attack"]
    atk = atk.dropna(subset=["attack"])
    df = pd.concat([ben, atk], ignore_index=True)
    df["label"] = (df.attack != "benign").astype(int)
    out = os.path.join(capture_dir, "flows.csv")
    df.to_csv(out, index=False)
    print(df.attack.value_counts().to_string())
    print(f"wrote {out}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("capture_dir")
    build(p.parse_args().capture_dir)


if __name__ == "__main__":
    main()
