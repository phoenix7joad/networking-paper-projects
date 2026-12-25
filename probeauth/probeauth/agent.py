"""The program that runs on each router and handles path probes, in the style of HULA.

    ip netns exec s4 python3 -m probeauth.agent origin [--auth]
    ip netns exec s2 python3 -m probeauth.agent mid --name s2 [--auth]
    ip netns exec s3 python3 -m probeauth.agent mid --name s3 [--auth]
    ip netns exec s1 python3 -m probeauth.agent sink [--auth] --log probes.jsonl

Every 100 ms, s4 sends a probe up each path. A probe is a 20-byte UDP payload.

    bytes 0-1   "PP"
    byte  2     path number (2 for the path through s2, 3 for the path through s3)
    byte  3     unused
    bytes 4-7   sequence number
    bytes 8-11  utilisation of the busiest link on the path so far, in thousandths
    bytes 12-19 tag, HMAC of bytes 0-11 with the key of the link the probe just crossed

s2 and s3 measure how busy their link to s4 is, write the larger of that and the probe's value
into the probe, and pass it to s1. s1 sends traffic for 10.3.99.1 along the path with the lower
utilisation, by changing its route with `ip route replace`.

With --auth, each pair of neighbours first runs an authenticated Diffie-Hellman exchange to get a
key for their link. Every probe then carries a tag, and a probe whose tag is wrong, or whose
sequence number is not larger than the last accepted one, is dropped. Without --auth the tag is
all zeros and nobody checks it.
"""
import argparse
import json
import os
import socket
import struct
import subprocess
import time

from . import crypto

PORT = 9000
LINK_BPS = 50e6
LONG_TERM_KEY = b"installed-by-the-controller"   # a stand-in for a key provisioned at install time
NEIGHBOURS = {   # name -> list of (neighbour name, neighbour address)
    "s4": [("s2", "10.3.24.2"), ("s3", "10.3.34.3")],
    "s2": [("s4", "10.3.24.4"), ("s1", "10.3.12.1")],
    "s3": [("s4", "10.3.34.4"), ("s1", "10.3.13.1")],
    "s1": [("s2", "10.3.12.2"), ("s3", "10.3.13.3")],
}
FMT = "!2sBBII"          # magic, path, unused, seq, util


def pack(path, seq, util, key):
    body = struct.pack(FMT, b"PP", path, 0, seq, util)
    return body + (crypto.tag(key, body) if key else b"\0" * crypto.TAG_LEN)


def handshake(sock, me):
    """Runs one authenticated Diffie-Hellman exchange with each neighbour. Returns {address: key}."""
    x, pub = crypto.dh_keypair()
    hello = b"HH" + me.encode().ljust(4) + pub.to_bytes(256, "big")
    hello += crypto.tag(LONG_TERM_KEY, hello)
    keys = {}
    sock.settimeout(0.1)
    while len(keys) < len(NEIGHBOURS[me]):
        for _, addr in NEIGHBOURS[me]:
            sock.sendto(hello, (addr, PORT))
        try:
            while True:
                msg, (addr, _) = sock.recvfrom(2048)
                if msg[:2] != b"HH" or addr in keys:
                    continue
                if not crypto.check(LONG_TERM_KEY, msg[:-crypto.TAG_LEN], msg[-crypto.TAG_LEN:]):
                    print(f"{me}: rejected a key-exchange message from {addr}", flush=True)
                    continue
                theirs = int.from_bytes(msg[6:262], "big")
                keys[addr] = crypto.kdf(crypto.dh_shared(x, theirs), b"link")
        except socket.timeout:
            pass
    # Keep answering late hellos for a second, in case a neighbour missed ours.
    t_end = time.time() + 1
    while time.time() < t_end:
        for _, addr in NEIGHBOURS[me]:
            sock.sendto(hello, (addr, PORT))
        time.sleep(0.1)
    sock.settimeout(None)
    return keys


def tx_bytes(dev):
    with open(f"/sys/class/net/{dev}/statistics/tx_bytes") as f:
        return int(f.read())


def origin(sock, keys):
    nb = NEIGHBOURS["s4"]
    seq = 0
    while True:
        seq += 1
        for name, addr in nb:
            sock.sendto(pack(int(name[1]), seq, 0, keys.get(addr)), (addr, PORT))
        time.sleep(0.1)


def mid(sock, keys, name):
    (_, up_addr), (_, down_addr) = NEIGHBOURS[name]
    last_t, last_b = time.time(), tx_bytes("to_s4")
    last_seq = 0
    while True:
        msg, (addr, _) = sock.recvfrom(2048)
        if msg[:2] != b"PP" or addr != up_addr:
            continue
        body, t = msg[:12], msg[12:20]
        _, path, _, seq, util = struct.unpack(FMT, body)
        if keys and (not crypto.check(keys[addr], body, t) or seq <= last_seq):
            continue
        last_seq = seq
        now, b = time.time(), tx_bytes("to_s4")
        mine = min(1000, int((b - last_b) * 8 / (now - last_t) / LINK_BPS * 1000))
        last_t, last_b = now, b
        sock.sendto(pack(path, seq, max(util, mine), keys.get(down_addr)), (down_addr, PORT))


def sink(sock, keys, log_path, dead_s=0.5, hysteresis=100):
    via = {2: "10.3.12.2", 3: "10.3.13.3"}
    addr_path = {"10.3.12.2": 2, "10.3.13.3": 3}
    util = {2: 0, 3: 0}                # every path counts as idle and alive until probes say otherwise
    seen = {2: time.time(), 3: time.time()}
    last_seq = {2: 0, 3: 0}
    rejected = {2: 0, 3: 0}
    current = 2
    t0 = time.time()
    sock.settimeout(0.1)
    with open(log_path, "w") as log:
        while True:
            try:
                msg, (addr, _) = sock.recvfrom(2048)
            except socket.timeout:
                msg = None
            if msg and msg[:2] == b"PP" and addr in addr_path:
                p = addr_path[addr]
                body, t = msg[:12], msg[12:20]
                _, path, _, seq, u = struct.unpack(FMT, body)
                if keys and (not crypto.check(keys[addr], body, t) or seq <= last_seq[p]):
                    rejected[p] += 1
                else:
                    last_seq[p], util[p], seen[p] = seq, u, time.time()
            now = time.time()
            live = {p: u for p, u in util.items() if u is not None and now - seen[p] < dead_s}
            if live:
                best = min(live, key=live.get)
                if current not in live or live[best] + hysteresis < live[current]:
                    if best != current:
                        subprocess.run(["ip", "route", "replace", "10.3.99.1/32", "via", via[best]])
                        current = best
            log.write(json.dumps({"t": round(now - t0, 2), "util": util, "live": sorted(live),
                                  "route": current, "rejected": dict(rejected)}) + "\n")
            log.flush()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("role", choices=["origin", "mid", "sink"])
    p.add_argument("--name")
    p.add_argument("--auth", action="store_true")
    p.add_argument("--log", default="probes.jsonl")
    a = p.parse_args()
    me = {"origin": "s4", "sink": "s1"}.get(a.role, a.name)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", PORT))
    keys = handshake(sock, me) if a.auth else {}
    if a.auth:
        print(f"{me}: link keys ready with {sorted(keys)}", flush=True)
    if a.role == "origin":
        origin(sock, keys)
    elif a.role == "mid":
        mid(sock, keys, me)
    else:
        sink(sock, keys, a.log)


if __name__ == "__main__":
    main()
