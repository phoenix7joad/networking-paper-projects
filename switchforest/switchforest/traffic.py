"""Generates the traffic that the detector is trained and tested on.

    python -m switchforest.traffic server            # run inside the srv namespace
    python -m switchforest.traffic benign --seconds 240   # run inside the cli namespace
    python -m switchforest.traffic slowloris --seconds 25 # helpers for attacks that have no ready-made tool

capture.py starts all of these in the right namespaces and records the packets.
"""
import argparse
import os
import random
import socket
import threading
import time
import urllib.request

SERVER = "10.0.0.2"
WWW = "/tmp/switchforest_www"
FILES = {"small.html": 1_000, "page.html": 12_000, "image.jpg": 150_000, "video.bin": 1_500_000}


# ---------------------------------------------------------------- services on the server
def serve():
    os.makedirs(WWW, exist_ok=True)
    for name, size in FILES.items():
        with open(os.path.join(WWW, name), "wb") as f:
            f.write(os.urandom(size))

    def http():
        import functools
        import http.server
        h = functools.partial(http.server.SimpleHTTPRequestHandler, directory=WWW)
        http.server.SimpleHTTPRequestHandler.log_message = lambda *a: None
        http.server.ThreadingHTTPServer(("0.0.0.0", 80), h).serve_forever()

    def rpc():
        # A request-reply service: the client sends 4 bytes giving the reply size, then a body.
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", 8080))
        s.listen(64)

        def handle(c):
            try:
                while True:
                    hdr = c.recv(4)
                    if len(hdr) < 4:
                        break
                    n = int.from_bytes(hdr, "big")
                    c.recv(65536)
                    c.sendall(b"r" * n)
            except OSError:
                pass
            c.close()
        while True:
            c, _ = s.accept()
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    def udp_echo():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("0.0.0.0", 5353))
        while True:
            data, addr = s.recvfrom(2048)
            s.sendto(data + b"x" * random.randint(20, 200), addr)

    for f in (http, rpc, udp_echo):
        threading.Thread(target=f, daemon=True).start()
    print("services up", flush=True)
    while True:
        time.sleep(3600)


# ---------------------------------------------------------------- benign client behaviour
def benign(seconds, seed=1):
    rnd = random.Random(seed)
    end = time.time() + seconds

    def web():
        names, weights = list(FILES), [0.45, 0.35, 0.17, 0.03]
        while time.time() < end:
            name = rnd.choices(names, weights)[0]
            try:
                urllib.request.urlopen(f"http://{SERVER}/{name}", timeout=5).read()
            except OSError:
                pass
            time.sleep(rnd.expovariate(1 / 0.4))

    def rpc():
        while time.time() < end:
            try:
                c = socket.create_connection((SERVER, 8080), timeout=5)
                for _ in range(rnd.randint(1, 40)):          # a connection is reused for a while
                    n = rnd.randint(64, 4000)
                    c.sendall(n.to_bytes(4, "big") + b"q" * rnd.randint(32, 1200))
                    got = 0
                    while got < n:
                        got += len(c.recv(65536))
                    time.sleep(rnd.expovariate(1 / 0.08))
                c.close()
            except OSError:
                pass

    def dns():
        while time.time() < end:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(1)
            s.sendto(b"q" * rnd.randint(30, 90), (SERVER, 5353))
            try:
                s.recvfrom(2048)
            except OSError:
                pass
            s.close()
            time.sleep(rnd.expovariate(1 / 0.15))

    def ping():
        while time.time() < end:
            os.system(f"ping -c 3 -i 0.3 -q {SERVER} >/dev/null 2>&1")
            time.sleep(rnd.uniform(3, 8))

    workers = [web, web, rpc, rpc, rpc, dns, ping]
    ts = [threading.Thread(target=w, daemon=True) for w in workers]
    for t in ts:
        t.start()
    for t in ts:
        t.join()


# ---------------------------------------------------------------- attacks without a ready-made tool
def slowloris(seconds, conns=150):
    """Opens many HTTP connections and keeps each open by sending one header line every few
    seconds, never finishing the request, so that the server's connection slots stay busy."""
    end = time.time() + seconds
    socks = []
    for _ in range(conns):
        try:
            s = socket.create_connection((SERVER, 80), timeout=2)
            s.sendall(b"GET /?%d HTTP/1.1\r\nHost: x\r\n" % random.randint(0, 10**6))
            socks.append(s)
        except OSError:
            pass
    while time.time() < end:
        for s in socks:
            try:
                s.sendall(b"X-a: %d\r\n" % random.randint(1, 5000))
            except OSError:
                pass
        time.sleep(4)


def http_flood(seconds):
    """Requests the home page over and over on new connections. Each flow looks like an ordinary
    web request, so a detector that looks at one flow at a time should not be able to see it."""
    end = time.time() + seconds

    def loop():
        while time.time() < end:
            try:
                urllib.request.urlopen(f"http://{SERVER}/small.html", timeout=2).read()
            except OSError:
                pass
    ts = [threading.Thread(target=loop) for _ in range(4)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("role", choices=["server", "benign", "slowloris", "http_flood"])
    p.add_argument("--seconds", type=float, default=60)
    p.add_argument("--seed", type=int, default=1)
    a = p.parse_args()
    if a.role == "server":
        serve()
    elif a.role == "benign":
        benign(a.seconds, a.seed)
    elif a.role == "slowloris":
        slowloris(a.seconds)
    else:
        http_flood(a.seconds)


if __name__ == "__main__":
    main()
