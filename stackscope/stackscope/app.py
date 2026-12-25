"""A small request-reply service and a load generator.

The server stands in for one microservice inside a pod. For each request it does a fixed
amount of CPU work and sends back a reply. The client stands in for the pod that calls it.
Both record CLOCK_MONOTONIC timestamps, which is the same clock that bpf_ktime_get_ns()
reads inside the kernel, so application times and eBPF hook times can be subtracted.

    python -m stackscope.app server --port 8080 --work-us 200 --log server.jsonl
    python -m stackscope.app client --host 10.0.0.2 --conns 8 --rate 2000 --seconds 30 --log client.jsonl
"""
import argparse
import json
import os
import signal
import socket
import threading
import time

REQ_BYTES = 128
CONTROL_FILE = "/run/stackscope/app_extra_us"   # the fault injector writes "<cpu_us> <wait_us>" here


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return bytes(buf)


def busy_wait_us(us):
    # Busy waiting, not sleeping, so that the work competes for the CPU like real request handling.
    end = time.monotonic_ns() + us * 1000
    while time.monotonic_ns() < end:
        pass


def run_server(args):
    extra = {"cpu_us": 0, "wait_us": 0}
    records = []
    lock = threading.Lock()
    stop = threading.Event()

    def watch_control_file():
        while not stop.is_set():
            try:
                with open(CONTROL_FILE) as f:
                    cpu_us, wait_us = (int(x) for x in f.read().split())
            except (FileNotFoundError, ValueError):
                cpu_us, wait_us = 0, 0
            extra["cpu_us"], extra["wait_us"] = cpu_us, wait_us
            time.sleep(0.02)

    def handle(conn, addr):
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        reply = b"R" * args.reply_bytes
        k = 0
        mine = []
        while True:
            req = recv_exact(conn, REQ_BYTES)
            t_recv = time.monotonic_ns()
            if req is None:
                break
            busy_wait_us(args.work_us + extra["cpu_us"])
            if extra["wait_us"]:
                # Waiting without using the CPU, as when the service calls a slow database.
                time.sleep(extra["wait_us"] / 1e6)
            t_send = time.monotonic_ns()
            conn.sendall(reply)
            mine.append({"cport": addr[1], "k": k, "t_recv": t_recv, "t_send": t_send})
            k += 1
        conn.close()
        with lock:
            records.extend(mine)

    def write_log(*_):
        stop.set()
        time.sleep(0.1)
        with lock, open(args.log, "w") as f:
            for r in records:
                f.write(json.dumps(r) + "\n")
        os._exit(0)

    signal.signal(signal.SIGTERM, write_log)
    signal.signal(signal.SIGINT, write_log)
    threading.Thread(target=watch_control_file, daemon=True).start()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", args.port))
    srv.listen(128)
    print(f"server listening on {args.port}", flush=True)
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle, args=(conn, addr), daemon=True).start()


def run_client(args):
    per_conn_gap = args.conns / args.rate if args.rate > 0 else 0.0
    deadline = time.monotonic() + args.seconds
    results = [[] for _ in range(args.conns)]

    def worker(i):
        s = socket.create_connection((args.host, args.port))
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sport = s.getsockname()[1]
        req = b"Q" * REQ_BYTES
        k = 0
        next_send = time.monotonic() + (i / args.conns) * per_conn_gap   # spread the connections out
        while time.monotonic() < deadline:
            wait = next_send - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            t0 = time.monotonic_ns()
            s.sendall(req)
            if recv_exact(s, args.reply_bytes) is None:
                break
            t9 = time.monotonic_ns()
            results[i].append({"sport": sport, "k": k, "t0": t0, "t9": t9})
            k += 1
            next_send += per_conn_gap
        s.close()

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(args.conns)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    with open(args.log, "w") as f:
        for rs in results:
            for r in rs:
                f.write(json.dumps(r) + "\n")
    n = sum(len(r) for r in results)
    print(f"client finished {n} requests in {args.seconds}s ({n / args.seconds:.0f} per second)")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("role", choices=["server", "client"])
    p.add_argument("--host", default="10.0.0.2")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--work-us", type=int, default=200, help="CPU work per request on the server")
    p.add_argument("--reply-bytes", type=int, default=512)
    p.add_argument("--conns", type=int, default=8)
    p.add_argument("--rate", type=float, default=1000, help="target requests per second over all connections")
    p.add_argument("--seconds", type=float, default=30)
    p.add_argument("--log", required=True)
    args = p.parse_args()
    run_server(args) if args.role == "server" else run_client(args)


if __name__ == "__main__":
    main()
