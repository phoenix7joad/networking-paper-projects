"""Runs the attack with and without authentication and prints what happened.

    sudo python3 -m probeauth.run --out results

In each run, x sends 40 Mbit/s of UDP to s4 through s3, so the path through s3 is busy.
s1 sends 20 Mbit/s of TCP to 10.3.99.1 for 30 seconds. At second 10 the attacker attaches its
eBPF program in m, which makes every probe from s3 claim that the path through s3 is idle.
"""
import argparse
import json
import os
import subprocess
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
Q = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def ns(name, cmd, **kw):
    return subprocess.Popen(["ip", "netns", "exec", name] + cmd, **kw)


def attack(on):
    if on:
        subprocess.run(["tc", "-n", "m", "qdisc", "add", "dev", "m_s1", "clsact"], check=True)
        subprocess.run(["tc", "-n", "m", "filter", "add", "dev", "m_s1", "egress", "bpf", "da", "obj",
                        os.path.join(HERE, "bpf/tamper.bpf.o"), "sec", "tc_tamper"], check=True)
    else:
        subprocess.run(["tc", "-n", "m", "qdisc", "del", "dev", "m_s1", "clsact"], **Q)


def one_run(auth, out, seconds=30, attack_at=10):
    flag = ["--auth"] if auth else []
    attack(False)
    subprocess.run(["ip", "-n", "s1", "route", "replace", "10.3.99.1/32", "via", "10.3.12.2"])
    log = os.path.join(out, f"probes-{'auth' if auth else 'noauth'}.jsonl")
    procs = [ns("s4", ["iperf3", "-s", "-B", "10.3.99.1", "-p", "5201"], **Q), ns("s4", ["iperf3", "-s", "-B", "10.3.99.1", "-p", "5202"], **Q),
             ns("s4", ["python3", "-m", "probeauth.agent", "origin"] + flag),
             ns("s2", ["python3", "-m", "probeauth.agent", "mid", "--name", "s2"] + flag),
             ns("s3", ["python3", "-m", "probeauth.agent", "mid", "--name", "s3"] + flag),
             ns("s1", ["python3", "-m", "probeauth.agent", "sink", "--log", log] + flag)]
    time.sleep(4 if auth else 1)
    cross = ns("x", ["iperf3", "-u", "-b", "40M", "-c", "10.3.99.1", "-p", "5202", "-t", str(seconds + 4)], **Q)
    time.sleep(2)
    data = ns("s1", ["iperf3", "-c", "10.3.99.1", "-p", "5201", "-b", "20M", "-t", str(seconds), "-J"],
              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    time.sleep(attack_at)
    attack(True)
    print(f"  {attack_at}s: attacker program attached in m", flush=True)
    res = json.loads(data.communicate()[0])
    cross.wait()
    attack(False)
    for p in procs:
        p.terminate()
        p.wait()
    rates = [iv["sum"]["bits_per_second"] / 1e6 for iv in res["intervals"]]
    retr = [iv["sum"].get("retransmits", 0) for iv in res["intervals"]]
    probes = [json.loads(l) for l in open(log)]
    routes = {}
    for r in probes:
        routes[int(r["t"])] = r["route"]
    return rates, retr, probes[-1]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", default="results")
    a = p.parse_args()
    os.makedirs(a.out, exist_ok=True)
    lines = []
    for auth in (False, True):
        print(f"run with auth={'on' if auth else 'off'}", flush=True)
        rates, retr, last = one_run(auth, a.out)
        before = sum(rates[2:10]) / 8
        after = sum(rates[14:30]) / 16
        lines.append(f"| {'on' if auth else 'off'} | {before:.1f} Mbit/s | {after:.1f} Mbit/s | "
                     f"{sum(retr[14:30])} | path {last['route']} | {last['rejected']['3']} |")
        json.dump({"mbit_s": rates, "retransmits": retr}, open(os.path.join(
            a.out, f"iperf-{'auth' if auth else 'noauth'}.json"), "w"))
    text = ("| Authentication | Data rate, seconds 2-10 | Data rate, seconds 14-30 | TCP retransmissions, seconds 14-30 "
            "| Route at the end | Probes from s3 rejected |\n|---|---|---|---|---|---|\n" + "\n".join(lines))
    print(text)
    open(os.path.join(a.out, "summary.md"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
