"""Runs every policy through the same experiment and prints a table.

    sudo python3 -m latencylb.run --out results

For each policy, two frontends in namespace cl each send --rate requests per second for
--seconds seconds. From second 10 to second 20, the neighbour sends 80 Mbit/s of UDP to s2 with
iperf3, which is more than the 50 Mbit/s that the link to s2 carries.
"""
import argparse
import json
import os
import subprocess
import time

POLICIES = ["rr", "least_conn", "least_load", "dl3"]


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))] if xs else float("nan")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", default="results")
    p.add_argument("--rate", type=float, default=150)
    p.add_argument("--seconds", type=float, default=30)
    p.add_argument("--policies", default=",".join(POLICIES))
    a = p.parse_args()
    os.makedirs(a.out, exist_ok=True)
    q = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    rows = []
    for pol in a.policies.split(","):
        srv = [subprocess.Popen(["ip", "netns", "exec", f"s{i}", "python3", "-m", "latencylb.server"], **q)
               for i in (1, 2, 3)]
        srv.append(subprocess.Popen(["ip", "netns", "exec", "s2", "iperf3", "-s"], **q))
        time.sleep(1)
        outs = [os.path.join(a.out, f"{pol}-fe{k}.jsonl") for k in (1, 2)]
        fes = [subprocess.Popen(["ip", "netns", "exec", "cl", "python3", "-m", "latencylb.client", "--policy", pol,
                                 "--rate", str(a.rate), "--seconds", str(a.seconds), "--out", o, "--seed", str(k)])
               for k, o in enumerate(outs)]
        time.sleep(10.5)
        nb = subprocess.Popen(["ip", "netns", "exec", "nb", "iperf3", "-u", "-b", "80M", "-l", "1400",
                               "-c", "10.1.2.2", "-t", "10"], **q)
        for f in fes:
            f.wait()
        nb.wait()
        for s in srv:
            s.terminate()
        lat = [json.loads(l) for o in outs for l in open(o)]
        during = [r["ms"] for r in lat if 10 <= r["t"] < 20]
        calm = [r["ms"] for r in lat if r["t"] < 10 or r["t"] >= 22]
        share = sum(1 for r in lat if 10 <= r["t"] < 20 and r["server"] == 1) / max(1, len(during))
        rows.append([pol, len(lat), pct(calm, .5), pct(calm, .99), pct(during, .5), pct(during, .99), share])
        print(f"{pol} done", flush=True)
    head = ["policy", "requests", "p50 calm", "p99 calm", "p50 congested", "p99 congested", "share to s2 congested"]
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for r in rows:
        lines.append(f"| {r[0]} | {r[1]} | {r[2]:.1f} ms | {r[3]:.1f} ms | {r[4]:.1f} ms | {r[5]:.1f} ms | {r[6]:.0%} |")
    text = "\n".join(lines)
    print(text)
    open(os.path.join(a.out, "summary.md"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
