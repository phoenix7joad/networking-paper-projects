"""Turns the two packet captures of one switchforest run into one time-ordered list of packets,
each with the class of the flow it belongs to.

    python3 -m flowphase.packets ../switchforest/data/capA      # writes data/capA.csv.gz

benign.pcap was recorded on the benign client's port of the bridge and attack.pcap on the
attacker's port, so a packet's class is known from which file it came from and, for the attack
file, from phases.json, which says when each attack ran.
"""
import argparse
import gzip
import json
import os
import struct

import pandas as pd

COLS = ["t", "src", "dst", "proto", "sport", "dport", "length", "flags", "cls"]


def read_pcap(path):
    with open(path, "rb") as f:
        magic = struct.unpack("<I", f.read(24)[:4])[0]
        e = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
        nano = magic in (0xA1B23C4D, 0x4D3CB2A1)
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                return
            sec, frac, incl, _ = struct.unpack(e + "IIII", rh)
            pkt = f.read(incl)
            if len(pkt) < 34 or pkt[12:14] != b"\x08\x00":
                continue
            ip = pkt[14:]
            ihl = (ip[0] & 0x0F) * 4
            proto = ip[9]
            l4 = ip[ihl:]
            sport = dport = flags = 0
            if proto in (6, 17) and len(l4) >= 4:
                sport, dport = struct.unpack("!HH", l4[:4])
                if proto == 6 and len(l4) >= 14:
                    flags = l4[13]
            yield (sec + frac / (1e9 if nano else 1e6), ".".join(map(str, ip[12:16])),
                   ".".join(map(str, ip[16:20])), proto, sport, dport, struct.unpack("!H", ip[2:4])[0], flags)


def build(capdir, out):
    phases = json.load(open(os.path.join(capdir, "phases.json")))
    rows = []
    for p in read_pcap(os.path.join(capdir, "benign.pcap")):
        if "10.0.0.1" in (p[1], p[2]):
            rows.append(p + ("benign",))
    for p in read_pcap(os.path.join(capdir, "attack.pcap")):
        if "10.0.0.1" in (p[1], p[2]):
            continue
        for ph in phases:
            if ph["start"] <= p[0] <= ph["end"] + 1:
                rows.append(p + (ph["attack"],))
                break
    df = pd.DataFrame(rows, columns=COLS).sort_values("t", kind="stable")
    df.to_csv(out, index=False, compression="gzip")
    print(df.cls.value_counts().to_string())
    print(f"wrote {len(df)} packets to {out}")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("capdir")
    p.add_argument("--out")
    a = p.parse_args()
    os.makedirs("data", exist_ok=True)
    build(a.capdir, a.out or os.path.join("data", os.path.basename(a.capdir.rstrip("/")) + ".csv.gz"))
