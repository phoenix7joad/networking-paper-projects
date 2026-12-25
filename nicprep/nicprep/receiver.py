"""Receives frames and turns each one into a model input, in one of two ways.

    ip netns exec srv python3 -m nicprep.receiver --mode full     # the usual way, on the CPU
    ip netns exec srv python3 -m nicprep.receiver --mode stream   # the way a SmartNIC would

full    copies every packet into a 230,400-byte buffer for its frame. When the frame is complete,
        it resizes and normalises the whole frame.

stream  keeps only the rows it still needs. As soon as input rows y0 and y1 are both complete, it
        produces output row o (where y0 = Y0[o] and y1 = Y1[o]) and forgets any input row that no
        later output row needs. Packets that end in the middle of a row or a pixel leave their
        bytes in the row buffer, and the next packet continues filling it from the right offset.
        This is the boundary-aware state.

When no packet has arrived for 2 seconds, it prints one line of JSON with what it measured and exits.
"""
import argparse
import json
import socket
import time

import numpy as np

from . import frames as F
from .camera import HDR, PORT

SO_RCVBUFFORCE = 33          # Linux socket option number; Python does not name it
ROW = F.W * 3
FRAME = ROW * F.H


class FullFrame:
    def __init__(self):
        self.buf = {}         # stream -> [frame number, bytearray, bytes received]

    def packet(self, st, fi, off, data):
        cur = self.buf.get(st)
        if cur is None or cur[0] != fi:
            cur = self.buf[st] = [fi, bytearray(FRAME), 0]
        cur[1][off:off + len(data)] = data
        cur[2] += len(data)
        if cur[2] == FRAME:
            img = np.frombuffer(cur[1], dtype=np.uint8).reshape(F.H, F.W, 3)
            del self.buf[st]
            return fi, F.reference(img)
        return None

    def held_bytes(self):
        return sum(len(c[1]) for c in self.buf.values())


class Streaming:
    def __init__(self):
        self.st = {}          # stream -> state dict

    def packet(self, st, fi, off, data):
        s = self.st.get(st)
        if s is None or s["frame"] != fi:
            s = self.st[st] = {"frame": fi, "expect": 0, "rows": {}, "next_out": 0,
                               "out": np.empty((F.OH, F.OW, 3), dtype=np.uint8), "broken": False}
        if s["broken"]:
            return None
        if off != s["expect"]:                 # a packet was lost or came out of order
            s["broken"] = True
            s["rows"].clear()
            return None
        s["expect"] = off + len(data)
        pos = 0
        while pos < len(data):                 # a packet can touch two rows
            r, col = divmod(off + pos, ROW)
            row = s["rows"].setdefault(r, bytearray())
            take = min(ROW - col, len(data) - pos)
            row += data[pos:pos + take]
            pos += take
            if len(row) == ROW:
                self.row_done(s, r)
        if s["next_out"] == F.OH:
            del self.st[st]
            return fi, F.normalise(s["out"])
        return None

    def row_done(self, s, r):
        rows = s["rows"]
        while s["next_out"] < F.OH and F.Y1[s["next_out"]] <= r:
            o = s["next_out"]
            top = np.frombuffer(rows[F.Y0[o]], dtype=np.uint8).reshape(F.W, 3)
            bot = np.frombuffer(rows[F.Y1[o]], dtype=np.uint8).reshape(F.W, 3)
            s["out"][o] = F.resize_rows(top, bot, F.WY[o])
            s["next_out"] += 1
        keep_from = F.Y0[s["next_out"]] if s["next_out"] < F.OH else F.H
        for k in [k for k in rows if k < keep_from and len(rows[k]) == ROW]:
            del rows[k]

    def held_bytes(self):
        return sum(len(r) for s in self.st.values() for r in s["rows"].values())


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--mode", choices=["full", "stream"], default="stream")
    p.add_argument("--check-every", type=int, default=10)
    p.add_argument("--rcvbuf", type=int, default=8 << 20)
    a = p.parse_args()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, a.rcvbuf)   # set the size even above net.core.rmem_max (needs root)
    sock.bind(("0.0.0.0", PORT))
    sock.settimeout(2)
    proc = FullFrame() if a.mode == "full" else Streaming()
    lat, done, checks, bad, peak = [], 0, 0, 0, 0
    seen = set()
    cpu0 = None
    while True:
        try:
            pkt = sock.recv(2048)
        except socket.timeout:
            if cpu0 is not None:
                break
            continue
        if cpu0 is None:
            cpu0, wall0 = time.process_time(), time.time()
        t_arrive = time.perf_counter()
        st, fi, off, n = HDR.unpack_from(pkt)
        seen.add((st, fi))
        out = proc.packet(st, fi, off, pkt[HDR.size:HDR.size + n])
        peak = max(peak, proc.held_bytes())
        if out is None:
            continue
        lat.append((time.perf_counter() - t_arrive) * 1000)
        done += 1
        if done % a.check_every == 0:
            checks += 1
            bad += not np.array_equal(out[1], F.reference(F.frame(st, fi % 30)))
    cpu = time.process_time() - cpu0
    lat.sort()
    print(json.dumps({"mode": a.mode, "frames_seen": len(seen), "frames_done": done,
                      "after_last_packet_ms_p50": round(lat[len(lat) // 2], 2) if lat else None,
                      "cpu_ms_per_frame": round(cpu * 1000 / max(done, 1), 2),
                      "peak_held_bytes": peak, "checks": checks, "checks_failed": bad}))


if __name__ == "__main__":
    main()
