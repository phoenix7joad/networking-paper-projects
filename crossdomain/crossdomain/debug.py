"""Two-phase debugging of a slow connection between pods.

Phase 1 watches the round-trip time (RTT) of every TCP connection in the pods, using `ss`, which
costs very little. When a connection's RTT stays above its threshold, phase 2 starts. Phase 2 is
expensive, so it runs only then and only for a few seconds. It asks three questions.

1. Where is the delay? It pings between the two hosts on the underlay network. If the hosts
   themselves see the extra delay, it is in the network between them. If not, it is inside a host.
2. Which outer flow fills the network? It records packets on the switch and adds up bytes per
   outer flow, using only the outer headers, because that is all a datacenter switch looks at.
3. Which pod sends that outer flow? It records packets on the sending host, where each VXLAN packet
   can be opened to see the pod's own packet inside, and builds a table from outer flow to inner
   flow. This table is the mapping primitive. Joining it with step 2 names the culprit pod.
"""
import collections
import json
import os
import re
import statistics
import subprocess
import time

from . import pcap

PODS = {"10.244.1.11": "a1", "10.244.1.12": "a2", "10.244.2.11": "b1", "10.244.2.12": "b2"}
HOSTS = {"10.0.1.1": "h1", "10.0.2.1": "h2"}


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout


# ---------- phase 1 ----------

def ss_rtts(ns):
    """Returns {(local, peer): rtt_ms} for the established TCP connections in a namespace."""
    out = sh(f"ip netns exec {ns} ss -tinH state established")
    conns = {}
    key = None
    for line in out.splitlines():
        if not line.startswith((" ", "\t")):
            parts = line.split()
            key = (parts[-2], parts[-1]) if len(parts) >= 4 else None
        elif key:
            m = re.search(r"\brtt:([\d.]+)/", line)
            if m:
                conns[key] = float(m.group(1))
    return conns


class Phase1:
    """Learns a baseline RTT B for each connection during the first seconds, then flags the
    connection when its RTT is above T = B + delta for `need` polls in a row."""

    def __init__(self, pods, learn_s=5.0, delta_ms=2.0, need=3):
        self.pods, self.learn_s, self.delta, self.need = pods, learn_s, delta_ms, need
        self.t0 = time.time()
        self.samples = collections.defaultdict(list)
        self.base = {}
        self.over = collections.Counter()
        self.log = []

    def poll(self):
        now = time.time() - self.t0
        flagged = []
        for ns in self.pods:
            for conn, rtt in ss_rtts(ns).items():
                key = (ns,) + conn
                self.log.append({"t": round(now, 2), "pod": ns, "conn": f"{conn[0]} -> {conn[1]}", "rtt_ms": rtt})
                if now < self.learn_s:
                    self.samples[key].append(rtt)
                    continue
                if key not in self.base:
                    self.base[key] = statistics.median(self.samples[key] or [rtt])
                T = self.base[key] + self.delta
                self.over[key] = self.over[key] + 1 if rtt > T else 0
                if self.over[key] == self.need:
                    flagged.append({"t": round(now, 2), "pod": ns, "conn": f"{conn[0]} -> {conn[1]}",
                                    "baseline_ms": self.base[key], "threshold_ms": T, "rtt_ms": rtt})
        return flagged


# ---------- phase 2 ----------

def ping_ms(ns, dst, n=5):
    out = sh(f"ip netns exec {ns} ping -c {n} -i 0.2 -q {dst}")
    m = re.search(r"= [\d.]+/([\d.]+)/", out)
    return float(m.group(1)) if m else None


def qdisc_stats():
    out = sh("tc -n sw -s qdisc show dev s2")
    drop = re.search(r"dropped (\d+)", out)
    backlog = re.search(r"backlog (\S+)", out)
    return {"dropped": int(drop.group(1)) if drop else None, "backlog": backlog.group(1) if backlog else None}


def capture(seconds, where, outdir):
    """Records the packets leaving the given (namespace, interface) points, all at the same time."""
    procs, files = [], []
    for ns, dev in where:
        path = os.path.join(outdir, f"{ns}-{dev}.pcap")
        files.append(path)
        procs.append(subprocess.Popen(["ip", "netns", "exec", ns, "timeout", str(seconds), "tcpdump", "-i", dev,
                                       "-Q", "out", "-s", "128", "-w", path], stderr=subprocess.DEVNULL))
    for p in procs:
        p.wait()
    return files


def name(ip, port):
    return f"{PODS.get(ip) or HOSTS.get(ip) or ip}:{port}"


def investigate(flag, underlay_base_ms, outdir, seconds=2):
    rep = {"trigger": flag}
    # Question 1. Is the delay in the network or in a host?
    under = ping_ms("h1", "10.0.2.1")
    rep["underlay_rtt_ms"] = {"baseline": underlay_base_ms, "now": under}
    extra_pod = flag["rtt_ms"] - flag["baseline_ms"]
    extra_net = (under or 0) - underlay_base_ms
    rep["location"] = "network between h1 and h2" if extra_net > 0.5 * extra_pod else "inside a host"
    rep["switch_queue"] = qdisc_stats()
    # Questions 2 and 3. Record on the switch and on host h1 at the same time.
    sw_file, h1_file = capture(seconds, [("sw", "s2"), ("h1", "u1")], outdir)
    by_outer = collections.Counter()
    for p in pcap.read(sw_file):
        by_outer[p["outer"]] += p["length"]             # the switch's view: outer headers only
    total = sum(by_outer.values()) or 1
    mapping = collections.defaultdict(collections.Counter)
    for p in pcap.read(h1_file):
        if p["inner"]:
            mapping[p["outer"]][p["inner"]] += p["length"]
    rows = []
    for outer, b in by_outer.most_common(3):
        src, dst, proto, sp, dp = outer
        inner = mapping[outer].most_common(1)
        row = {"outer": f"{name(src, sp)} -> {name(dst, dp)} proto {proto}",
               "mbit_s": round(b * 8 / seconds / 1e6, 1), "share": round(b / total, 3)}
        if inner:
            isrc, idst, iproto, isp, idp = inner[0][0]
            row["inner"] = f"{name(isrc, isp)} -> {name(idst, idp)} proto {iproto}"
            row["pod"] = PODS.get(isrc, isrc)
        rows.append(row)
    rep["top_outer_flows"] = rows
    rep["capture_bytes"] = {os.path.basename(f): os.path.getsize(f) for f in (sw_file, h1_file)}
    return rep
