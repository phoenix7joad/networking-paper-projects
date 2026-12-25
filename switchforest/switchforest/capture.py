"""Runs benign traffic for the whole capture and the attacks one after another, and records
the packets on the client's and the attacker's side of the bridge.

    sudo python -m switchforest.capture --out data/run1 --seconds 260 --seed 1

Writes benign.pcap (recorded on c0h), attack.pcap (recorded on a0h) and phases.json, which
says when each attack ran.
"""
import argparse
import json
import os
import subprocess
import time

ATTACKS = [
    # name, command run inside the attacker namespace
    ("syn_flood", "hping3 -S -p 80 -i u4000 --rand-source 10.0.0.2"),
    ("syn_scan", "nmap -sS -Pn -T4 -p 1-4000 10.0.0.2"),
    ("connect_scan", "nmap -sT -Pn -T3 -p 1-4000 10.0.0.2"),
    ("udp_flood", "hping3 --udp -p 5353 -d 1200 -i u4000 10.0.0.2"),
    ("icmp_flood", "hping3 --icmp -d 1000 -i u4000 --rand-source 10.0.0.2"),
    ("slowloris", "python3 -m switchforest.traffic slowloris --seconds {dur}"),
    ("http_flood", "python3 -m switchforest.traffic http_flood --seconds {dur}"),
]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", required=True)
    p.add_argument("--seconds", type=float, default=260)
    p.add_argument("--attack-seconds", type=float, default=25)
    p.add_argument("--gap", type=float, default=5)
    p.add_argument("--first-attack", type=float, default=20)
    p.add_argument("--seed", type=int, default=1)
    a = p.parse_args()
    os.makedirs(a.out, exist_ok=True)

    procs = []
    srv = subprocess.Popen(["ip", "netns", "exec", "srv", "python3", "-m", "switchforest.traffic", "server"])
    time.sleep(1.5)
    dumps = [subprocess.Popen(["tcpdump", "-i", dev, "-s", "128", "-w", os.path.join(a.out, f), "-q"],
                              stderr=subprocess.DEVNULL)
             for dev, f in [("c0h", "benign.pcap"), ("a0h", "attack.pcap")]]
    time.sleep(1)
    t0 = time.time()
    procs.append(subprocess.Popen(["ip", "netns", "exec", "cli", "python3", "-m", "switchforest.traffic",
                                   "benign", "--seconds", str(a.seconds), "--seed", str(a.seed)]))
    phases = []
    t = t0 + a.first_attack
    for name, cmd in ATTACKS:
        time.sleep(max(0, t - time.time()))
        start = time.time()
        pr = subprocess.Popen(["ip", "netns", "exec", "atk", "timeout", str(a.attack_seconds), "bash", "-c",
                               cmd.format(dur=a.attack_seconds)],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        pr.wait()
        phases.append({"attack": name, "start": start, "end": time.time()})
        print(f"{name} done", flush=True)
        t = time.time() + a.gap
    for pr in procs:
        pr.wait()
    time.sleep(1)
    for d in dumps:
        d.terminate()
        d.wait()
    srv.terminate()
    subprocess.run(["pkill", "-f", "switchforest.traffic server"])
    with open(os.path.join(a.out, "phases.json"), "w") as f:
        json.dump(phases, f, indent=2)
    print(f"capture finished after {time.time() - t0:.0f} s")


if __name__ == "__main__":
    main()
