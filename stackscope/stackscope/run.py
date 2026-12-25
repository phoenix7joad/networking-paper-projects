"""Runs one experiment on the testbed and saves the raw measurements.

    sudo python -m stackscope.run --name baseline --seconds 20
    sudo python -m stackscope.run --name srv-vnic --fault srv-vnic --seconds 30
    sudo python -m stackscope.run --name nobpf --no-bpf --seconds 20

Each run writes results/<name>/ with client.jsonl, server.jsonl, stamps.csv (the eBPF map),
faults.jsonl (when each fault was switched on and off) and meta.json.
"""
import argparse
import glob
import json
import os
import shutil
import subprocess
import threading
import time

from . import faults as F

PIN = "/sys/fs/bpf/tc/globals/stamps"


def bpftool():
    if os.environ.get("BPFTOOL"):
        return os.environ["BPFTOOL"]
    found = sorted(glob.glob("/usr/lib/linux-tools/*/bpftool"))
    if found:
        return found[-1]
    return shutil.which("bpftool") or "bpftool"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--name", required=True)
    p.add_argument("--seconds", type=float, default=30)
    p.add_argument("--rate", type=float, default=1000)
    p.add_argument("--conns", type=int, default=8)
    p.add_argument("--work-us", type=int, default=200)
    p.add_argument("--fault", choices=F.NAMES)
    p.add_argument("--fault-windows", default="10-15,20-25",
                   help="seconds after the start when the fault is on, as start-end pairs")
    p.add_argument("--no-bpf", action="store_true", help="run without the eBPF hooks, to measure their overhead")
    p.add_argument("--server-cpu", type=int, default=2)
    p.add_argument("--client-cpus", default="0,1")
    p.add_argument("--out", default="results")
    a = p.parse_args()

    out = os.path.join(a.out, a.name)
    os.makedirs(out, exist_ok=True)
    subprocess.run(["./testbed.sh", "detach"], check=True, stdout=subprocess.DEVNULL)
    if not a.no_bpf:
        subprocess.run(["./testbed.sh", "attach"], check=True, stdout=subprocess.DEVNULL)
    F._app_extra(0)

    server = subprocess.Popen(
        ["ip", "netns", "exec", "srv", "taskset", "-c", str(a.server_cpu), "python3", "-m", "stackscope.app",
         "server", "--work-us", str(a.work_us), "--log", os.path.join(out, "server.jsonl")])
    time.sleep(1.0)

    fault_log = []
    stop = threading.Event()

    def run_faults(t_start):
        fault = F.make(a.fault, a.server_cpu)
        for w in a.fault_windows.split(","):
            s, e = (float(x) for x in w.split("-"))
            if stop.wait(max(0, t_start + s - time.monotonic())):
                return
            fault.on()
            fault_log.append({"event": "on", "t": time.monotonic_ns()})
            if stop.wait(max(0, t_start + e - time.monotonic())):
                fault.off()
                return
            fault.off()
            fault_log.append({"event": "off", "t": time.monotonic_ns()})

    t_start = time.monotonic()
    ft = None
    if a.fault:
        ft = threading.Thread(target=run_faults, args=(t_start,))
        ft.start()
    subprocess.run(
        ["ip", "netns", "exec", "cli", "taskset", "-c", a.client_cpus, "python3", "-m", "stackscope.app", "client",
         "--conns", str(a.conns), "--rate", str(a.rate), "--seconds", str(a.seconds),
         "--log", os.path.join(out, "client.jsonl")], check=True)
    stop.set()
    if ft:
        ft.join()
    server.terminate()
    server.wait()

    if not a.no_bpf:
        dump = subprocess.run([bpftool(), "map", "dump", "pinned", PIN, "-j"],
                              capture_output=True, text=True, check=True).stdout
        with open(os.path.join(out, "stamps.csv"), "w") as f:
            f.write("point,saddr,daddr,sport,dport,seq,t\n")
            for e in json.loads(dump):
                k = e["formatted"]["key"]
                f.write(f"{k['point']},{k['saddr']},{k['daddr']},{k['sport']},{k['dport']},{k['seq']},{e['formatted']['value']}\n")
        subprocess.run(["./testbed.sh", "detach"], check=True, stdout=subprocess.DEVNULL)
    with open(os.path.join(out, "faults.jsonl"), "w") as f:
        for e in fault_log:
            f.write(json.dumps(e) + "\n")
    meta = vars(a) | {"expected": F.make(a.fault).expected if a.fault else None,
                      "fault_description": F.make(a.fault).describe if a.fault else None}
    with open(os.path.join(out, "meta.json"), "w") as f:
        json.dump(meta, f, indent=2)
    print(f"saved {out}")


if __name__ == "__main__":
    main()
