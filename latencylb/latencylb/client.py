"""A frontend that sends requests to three servers and chooses a server for each one with a
load-balancing policy.

    ip netns exec cl python3 -m latencylb.client --policy dl3 --rate 150 --seconds 30 --out lat.jsonl

Requests arrive at random times (a Poisson process) at --rate per second, whether or not earlier
ones have finished, as requests from users would. Each request takes an idle TCP connection to
the chosen server, or opens a new one, and writes one line with its latency when the reply comes.

The four policies are these.
  rr          round robin, servers in turn
  least_conn  the server with the fewest requests this frontend is waiting on
  least_load  the server with the smallest in-flight count it last reported
  dl3         among the healthy servers, the one with the smallest reported in-flight count.
              A server is healthy when its RTT is at most the best server's RTT plus DELTA_MS.

The RTT of a server is read from the kernel's TCP_INFO for a connection to it, the same number
that `ss -ti` prints as rtt. A heartbeat is sent to every server every HEARTBEAT_S seconds so that
the RTT and the in-flight count stay fresh even for a server that gets no requests.
"""
import argparse
import asyncio
import json
import random
import socket
import struct
import time

SERVERS = ["10.1.1.2", "10.1.2.2", "10.1.3.2"]
PORT, REQ, REP = 8000, 64, 1000
DELTA_MS = 5.0
HEARTBEAT_S = 0.02


def tcp_rtt_ms(sock):
    """tcpi_rtt is the kernel's smoothed RTT in microseconds, at byte 68 of struct tcp_info."""
    info = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
    return struct.unpack_from("I", info, 68)[0] / 1000


class Server:
    def __init__(self, ip):
        self.ip = ip
        self.idle = []              # idle (reader, writer) pairs
        self.outstanding = 0        # requests from this frontend not answered yet
        self.reported = 0           # in-flight count from the last reply
        self.rtt = 0.0
        self.hb = None              # the connection used for heartbeats

    async def conn(self):
        if self.idle:
            return self.idle.pop()
        r, w = await asyncio.open_connection(self.ip, PORT)
        w.get_extra_info("socket").setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return r, w

    async def call(self, kind=b"q"):
        r, w = await self.conn()
        w.write(kind + b"\0" * (REQ - 1))
        await w.drain()
        rep = await r.readexactly(REP)
        self.reported = struct.unpack("!I", rep[:4])[0]
        self.idle.append((r, w))


def choose(policy, servers, state):
    if policy == "rr":
        state["i"] = (state.get("i", -1) + 1) % len(servers)
        return servers[state["i"]]
    if policy == "least_conn":
        return min(servers, key=lambda s: s.outstanding)
    if policy == "least_load":
        return min(servers, key=lambda s: s.reported)
    if policy == "dl3":
        best = min(s.rtt for s in servers)
        healthy = [s for s in servers if s.rtt <= best + DELTA_MS]
        return min(healthy, key=lambda s: (s.reported, s.outstanding))
    raise ValueError(policy)


async def heartbeat(servers, log, t0):
    while True:
        for s in servers:
            if s.hb is None:
                s.hb = await s.conn()
            r, w = s.hb
            w.write(b"h" + b"\0" * (REQ - 1))
            await w.drain()
            rep = await r.readexactly(REP)
            s.reported = struct.unpack("!I", rep[:4])[0]
            s.rtt = tcp_rtt_ms(w.get_extra_info("socket"))
        log.append({"t": round(time.time() - t0, 3), "rtt": [s.rtt for s in servers],
                    "reported": [s.reported for s in servers]})
        await asyncio.sleep(HEARTBEAT_S)


async def main(policy, rate, seconds, out, seed):
    random.seed(seed)
    servers = [Server(ip) for ip in SERVERS]
    log, lat, state = [], [], {}
    t0 = time.time()
    hb = asyncio.create_task(heartbeat(servers, log, t0))
    await asyncio.sleep(0.5)

    async def one(s):
        start = time.time()
        s.outstanding += 1
        await s.call()
        s.outstanding -= 1
        lat.append({"t": round(start - t0, 4), "server": SERVERS.index(s.ip), "ms": (time.time() - start) * 1000})

    tasks = []
    t_end = time.time() + seconds
    nxt = time.time()
    while nxt < t_end:
        nxt += random.expovariate(rate)
        await asyncio.sleep(max(0, nxt - time.time()))
        tasks.append(asyncio.create_task(one(choose(policy, servers, state))))
    await asyncio.gather(*tasks)
    hb.cancel()
    with open(out, "w") as f:
        for row in lat:
            f.write(json.dumps(row) + "\n")
    with open(out.replace(".jsonl", "-monitor.jsonl"), "w") as f:
        for row in log:
            f.write(json.dumps(row) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--policy", default="dl3", choices=["rr", "least_conn", "least_load", "dl3"])
    p.add_argument("--rate", type=float, default=150)
    p.add_argument("--seconds", type=float, default=30)
    p.add_argument("--out", default="lat.jsonl")
    p.add_argument("--seed", type=int, default=1)
    a = p.parse_args()
    asyncio.run(main(a.policy, a.rate, a.seconds, a.out, a.seed))
