"""Runs one experiment. A victim pod (a2) calls a service in pod b2 200 times a second. From
second 10 to second 20, a culprit pod (a1) sends 100 Mbit/s of UDP to pod b1 with iperf3. The
link from the switch to host h2 carries only 50 Mbit/s, so the culprit's packets fill its queue,
and the victim's packets wait behind them.

    sudo python3 -m crossdomain.run --out results/run1
"""
import argparse
import json
import os
import subprocess
import time

from . import debug


def bg(ns, cmd, **kw):
    return subprocess.Popen(["ip", "netns", "exec", ns] + cmd, **kw)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", default="results/run1")
    p.add_argument("--seconds", type=float, default=30)
    p.add_argument("--fault-at", type=float, default=10)
    p.add_argument("--fault-seconds", type=float, default=10)
    p.add_argument("--culprit-rate", default="100M")
    p.add_argument("--no-fault", action="store_true")
    a = p.parse_args()
    os.makedirs(a.out, exist_ok=True)
    out = os.path.abspath(a.out)
    quiet = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    procs = [bg("b2", ["python3", "-m", "crossdomain.rr", "server"], **quiet),
             bg("b1", ["iperf3", "-s"], **quiet)]
    time.sleep(1)
    underlay_base = debug.ping_ms("h1", "10.0.2.1")
    # The "trace everything" alternative, for comparison: record every packet on h1 for the whole run.
    full = bg("h1", ["timeout", str(a.seconds), "tcpdump", "-i", "u1", "-s", "128", "-w", f"{out}/full-h1.pcap"],
              **quiet)
    client = bg("a2", ["python3", "-m", "crossdomain.rr", "client", "--to", "10.244.2.12:7000",
                       "--seconds", str(a.seconds), "--out", f"{out}/latency.jsonl"])
    mon = debug.Phase1(["a2"])
    t0 = time.time()
    culprit, reports = None, []
    while time.time() - t0 < a.seconds:
        now = time.time() - t0
        if not a.no_fault and culprit is None and now >= a.fault_at:
            culprit = bg("a1", ["iperf3", "-u", "-b", a.culprit_rate, "-l", "1350", "-c", "10.244.2.11",
                                "-t", str(a.fault_seconds)], **quiet)
            print(f"{now:5.1f}s culprit a1 starts sending {a.culprit_rate}bit/s of UDP to b1", flush=True)
        for flag in mon.poll():
            print(f"{flag['t']:5.1f}s phase 1 flags {flag['pod']} {flag['conn']}: rtt {flag['rtt_ms']} ms, "
                  f"threshold {flag['threshold_ms']:.2f} ms", flush=True)
            if not reports:
                rep = debug.investigate(flag, underlay_base, out)
                reports.append(rep)
                print(json.dumps(rep, indent=2), flush=True)
        time.sleep(0.2)
    client.wait()
    full.wait()
    for pr in procs:
        pr.terminate()
    with open(f"{out}/phase1.jsonl", "w") as f:
        for row in mon.log:
            f.write(json.dumps(row) + "\n")
    json.dump(reports, open(f"{out}/reports.json", "w"), indent=2)
    p1 = os.path.getsize(f"{out}/phase1.jsonl")
    p2 = sum(sum(r["capture_bytes"].values()) for r in reports)
    fullb = os.path.getsize(f"{out}/full-h1.pcap")
    lat = [json.loads(l) for l in open(f"{out}/latency.jsonl")]
    t_first = lat[0]["t"]
    for label, lo, hi in [("before the fault", 0, a.fault_at),
                          ("during the fault", a.fault_at, a.fault_at + a.fault_seconds),
                          ("after the fault", a.fault_at + a.fault_seconds + 2, a.seconds)]:
        xs = sorted(r["lat_ms"] for r in lat if lo <= r["t"] - t_first < hi)
        if xs:
            print(f"victim latency {label}: median {xs[len(xs)//2]:.2f} ms, p99 {xs[int(len(xs)*0.99)]:.2f} ms, "
                  f"{len(xs)} requests")
    print(f"data kept: phase 1 {p1/1e3:.0f} kB, phase 2 {p2/1e6:.1f} MB, "
          f"recording everything on h1 alone {fullb/1e6:.1f} MB")


if __name__ == "__main__":
    main()
