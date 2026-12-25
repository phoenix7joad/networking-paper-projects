"""A small request-reply service that stands in for one microservice calling another.

    ip netns exec b2 python3 -m crossdomain.rr server --port 7000
    ip netns exec a2 python3 -m crossdomain.rr client --to 10.244.2.12:7000 --rate 200 --seconds 30 --out lat.jsonl

The client keeps one TCP connection open, sends a 64-byte request every 1/rate seconds, waits for
the 256-byte reply, and writes one line per request with the send time and the latency.
"""
import argparse
import json
import socket
import time

REQ, REP = 64, 256


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


def server(port):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("0.0.0.0", port))
    ls.listen()
    while True:
        c, _ = ls.accept()
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            while True:
                recv_exact(c, REQ)
                c.sendall(b"r" * REP)
        except ConnectionError:
            c.close()


def client(to, rate, seconds, out):
    host, port = to.split(":")
    s = socket.create_connection((host, int(port)))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    gap = 1 / rate
    t_end = time.time() + seconds
    nxt = time.time()
    with open(out, "w") as f:
        while time.time() < t_end:
            nxt += gap
            t0 = time.time()
            s.sendall(b"q" * REQ)
            recv_exact(s, REP)
            f.write(json.dumps({"t": t0, "lat_ms": (time.time() - t0) * 1000}) + "\n")
            time.sleep(max(0, nxt - time.time()))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("role", choices=["server", "client"])
    p.add_argument("--port", type=int, default=7000)
    p.add_argument("--to")
    p.add_argument("--rate", type=float, default=200)
    p.add_argument("--seconds", type=float, default=30)
    p.add_argument("--out", default="lat.jsonl")
    a = p.parse_args()
    if a.role == "server":
        server(a.port)
    else:
        client(a.to, a.rate, a.seconds, a.out)


if __name__ == "__main__":
    main()
