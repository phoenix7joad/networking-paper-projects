"""Sends camera frames over UDP, cut into packets.

    ip netns exec cam python3 -m nicprep.camera --to 10.4.0.2 --streams 4 --fps 30 --seconds 10

Each packet is a 12-byte header followed by at most CHUNK bytes of the frame.

    bytes 0-1   stream number
    bytes 2-5   frame number
    bytes 6-9   offset of this packet's first byte within the frame
    bytes 10-11 number of frame bytes in this packet

CHUNK is 1,400, so a packet is 1,412 bytes of UDP payload, 1,440 bytes with the IP and UDP
headers, which fits in a 1,500-byte Ethernet frame. A row of the frame is 960 bytes, so most
packets hold the end of one row and the start of the next. 1,400 is not a multiple of 3, so a
packet can also end in the middle of a pixel.
"""
import argparse
import socket
import struct
import time

from .frames import frame

CHUNK = 1400
HDR = struct.Struct("!HIIH")
PORT = 9100


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--to", default="10.4.0.2")
    p.add_argument("--streams", type=int, default=1)
    p.add_argument("--fps", type=float, default=30)
    p.add_argument("--seconds", type=float, default=10)
    a = p.parse_args()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    frames = {(st, i): frame(st, i).tobytes() for st in range(a.streams) for i in range(30)}
    n = int(a.seconds * a.fps)
    t0 = time.time()
    sent = 0
    for i in range(n):
        for st in range(a.streams):
            data = frames[(st, i % 30)]
            for off in range(0, len(data), CHUNK):
                chunk = data[off:off + CHUNK]
                s.sendto(HDR.pack(st, i, off, len(chunk)) + chunk, (a.to, PORT))
                sent += 1
        time.sleep(max(0, t0 + (i + 1) / a.fps - time.time()))
    print(f"sent {n * a.streams} frames in {sent} packets")


if __name__ == "__main__":
    main()
