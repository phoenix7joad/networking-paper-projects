"""Sends 1 to 6 camera streams at 30 frames per second for 8 seconds to each receiver mode, and
records how many frames were finished and how many packets the server's kernel threw away.

    sudo python3 -m nicprep.run --out results

The kernel's count of UDP packets dropped because a socket's receive buffer was full is read
with `nstat` in the server's namespace before and after each run.
"""
import argparse
import json
import os
import re
import subprocess
import time


def rcvbuf_errors():
    out = subprocess.run(["ip", "netns", "exec", "srv", "nstat", "-az", "UdpRcvbufErrors"],
                         capture_output=True, text=True).stdout
    m = re.search(r"UdpRcvbufErrors\s+(\d+)", out)
    return int(m.group(1)) if m else 0


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", default="results")
    p.add_argument("--streams", default="1,2,3,4,6")
    p.add_argument("--seconds", type=float, default=8)
    a = p.parse_args()
    os.makedirs(a.out, exist_ok=True)
    rows = []
    for mode in ("full", "stream"):
        for n in map(int, a.streams.split(",")):
            before = rcvbuf_errors()
            rx = subprocess.Popen(["ip", "netns", "exec", "srv", "python3", "-m", "nicprep.receiver", "--mode", mode,
                                   "--rcvbuf", str(1 << 20)], stdout=subprocess.PIPE, text=True)
            time.sleep(0.5)
            subprocess.run(["ip", "netns", "exec", "cam", "python3", "-m", "nicprep.camera", "--streams", str(n),
                            "--seconds", str(a.seconds)], stdout=subprocess.DEVNULL)
            r = json.loads(rx.communicate()[0])
            r["streams"] = n
            r["frames_sent"] = int(n * a.seconds * 30)
            r["udp_rcvbuf_errors"] = rcvbuf_errors() - before
            rows.append(r)
            print(json.dumps(r), flush=True)
    with open(os.path.join(a.out, "runs.jsonl"), "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    lines = ["| Mode | Streams | Frames sent | Frames finished | Packets dropped by the kernel | CPU per frame | "
             "Wait after last packet (median) | Most bytes held | Checks passed |", "|" + "---|" * 9]
    for r in rows:
        lines.append(f"| {r['mode']} | {r['streams']} | {r['frames_sent']} | {r['frames_done']} | "
                     f"{r['udp_rcvbuf_errors']} | {r['cpu_ms_per_frame']} ms | {r['after_last_packet_ms_p50']} ms | "
                     f"{r['peak_held_bytes']:,} | {r['checks'] - r['checks_failed']} of {r['checks']} |")
    text = "\n".join(lines)
    print(text)
    open(os.path.join(a.out, "summary.md"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
