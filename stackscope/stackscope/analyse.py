"""Turns the raw timestamps of a run into per-request segment times, finds slow requests and
names the segment that made each one slow.

    python -m stackscope.analyse baseline results/baseline        # learn normal segment times
    python -m stackscope.analyse localise results/srv-vnic          # find slow requests and blame a segment
    python -m stackscope.analyse overhead results/baseline-max results/nobpf-max
    python -m stackscope.analyse summary results                    # one table over all fault runs
"""
import argparse
import json
import os
import sys

import numpy as np
import pandas as pd

# Hook point id = interface index * 2 + direction (0 ingress, 1 egress); see bpf/stamp.bpf.c and testbed.sh.
POINTS = {
    "p1_cli_out": 101 * 2 + 1,   # request leaves the client pod's network stack (c0 egress)
    "p2_host_in": 102 * 2 + 0,   # request arrives in the host (c0h ingress)
    "p3_host_out": 202 * 2 + 1,  # host hands the request to the server pod's veth (s0h egress)
    "p4_srv_in": 201 * 2 + 0,    # request enters the server pod (s0 ingress)
    "p5_srv_out": 201 * 2 + 1,   # reply leaves the server pod's network stack (s0 egress)
    "p6_host_in": 202 * 2 + 0,   # reply arrives in the host (s0h ingress)
    "p7_host_out": 102 * 2 + 1,  # host hands the reply to the client pod's veth (c0h egress)
    "p8_cli_in": 101 * 2 + 0,    # reply enters the client pod (c0 ingress)
}
REQ_POINTS = ["p1_cli_out", "p2_host_in", "p3_host_out", "p4_srv_in"]
RESP_POINTS = ["p5_srv_out", "p6_host_in", "p7_host_out", "p8_cli_in"]

# Each segment is the time between two consecutive timestamps on the request's path.
# The eleven segments add up exactly to the round-trip time the client sees.
SEGMENTS = [
    ("cli_stack_tx", "t0", "p1_cli_out"),     # client app send() until the packet leaves the client pod's stack
    ("cli_vnic_tx", "p1_cli_out", "p2_host_in"),   # client pod interface queue and veth crossing
    ("host_req", "p2_host_in", "p3_host_out"),     # host bridge forwarding, request direction
    ("srv_vnic_rx", "p3_host_out", "p4_srv_in"),   # host-side queue towards the server pod and veth crossing
    ("srv_stack_rx", "p4_srv_in", "t_recv"),       # server kernel TCP receive and waking the server thread
    ("srv_app", "t_recv", "t_send"),               # server application work
    ("srv_stack_tx", "t_send", "p5_srv_out"),      # server send() until the reply leaves the server pod's stack
    ("srv_vnic_tx", "p5_srv_out", "p6_host_in"),   # server pod interface queue and veth crossing
    ("host_resp", "p6_host_in", "p7_host_out"),    # host bridge forwarding, reply direction
    ("cli_vnic_rx", "p7_host_out", "p8_cli_in"),   # host-side queue towards the client pod and veth crossing
    ("cli_stack_rx", "p8_cli_in", "t9"),           # client kernel receive and waking the client thread
]
SEG_NAMES = [s[0] for s in SEGMENTS]
PORT = 8080


def read_jsonl(path):
    with open(path) as f:
        return pd.DataFrame([json.loads(line) for line in f if line.strip()])


def _index_segments(st, direction_mask, port_col):
    """Numbers the data segments of each connection in sequence order: 0, 1, 2, ...

    Each request and each reply fits in one TCP segment, so the k-th data segment in a direction
    belongs to the k-th request. Sequence numbers start at a random value and can wrap past 2^32,
    so they are first made relative to the first segment seen on that connection.
    """
    d = st[direction_mask].copy()
    d["conn"] = d[port_col]
    first = d.sort_values("t").groupby("conn")["seq"].first()
    d["rel"] = (d["seq"] - d["conn"].map(first)) % (1 << 32)
    d["k"] = d.groupby("conn")["rel"].rank(method="dense").astype(int) - 1
    wide = d.pivot_table(index=["conn", "k"], columns="point", values="t", aggfunc="min")
    inv = {v: n for n, v in POINTS.items()}
    return wide.rename(columns=inv)


def load_requests(run_dir):
    """Returns one row per request with every timestamp (ns) and every segment time (microseconds)."""
    cli = read_jsonl(os.path.join(run_dir, "client.jsonl"))
    srv = read_jsonl(os.path.join(run_dir, "server.jsonl")).rename(columns={"cport": "sport"})
    st = pd.read_csv(os.path.join(run_dir, "stamps.csv"))
    req = _index_segments(st, st["dport"] == PORT, "sport")
    resp = _index_segments(st, st["sport"] == PORT, "dport")
    df = cli.merge(srv, on=["sport", "k"], how="inner")
    df = df.merge(req, left_on=["sport", "k"], right_index=True, how="inner")
    df = df.merge(resp, left_on=["sport", "k"], right_index=True, how="inner")
    df = df.dropna(subset=list(POINTS)).copy()
    for name, a, b in SEGMENTS:
        df[name] = (df[b] - df[a]) / 1000.0
    df["rtt"] = (df["t9"] - df["t0"]) / 1000.0
    df = df.sort_values("t0").reset_index(drop=True)
    lost = len(cli) - len(df)
    if lost:
        print(f"note: {lost} of {len(cli)} requests could not be matched to all eight hook points and were dropped",
              file=sys.stderr)
    bad = (df[SEG_NAMES] < 0).any(axis=1).sum()
    if bad:
        print(f"warning: {bad} requests have a negative segment, which means the matching went wrong", file=sys.stderr)
    return df


def cmd_baseline(a):
    df = load_requests(a.run)
    stats = {c: {"p50": float(df[c].quantile(0.5)), "p99": float(df[c].quantile(0.99))} for c in SEG_NAMES + ["rtt"]}
    out = os.path.join(a.run, "baseline.json")
    with open(out, "w") as f:
        json.dump(stats, f, indent=2)
    print(f"{len(df)} requests; segment times in microseconds")
    print(pd.DataFrame(stats).T.round(1).to_string())
    print(f"wrote {out}")


def localise(df, base, x):
    """Flags slow requests and blames one segment for each, following PerfMon's rule.

    A request is slow when its round-trip time is more than x times the baseline p99.
    For each segment i, the excess D_i is its time minus its own baseline p99. The segment
    with the largest excess is blamed. PerfMon divides each D_i by the round-trip excess
    before comparing, which does not change which segment is largest.
    """
    thr = {c: base[c]["p99"] for c in SEG_NAMES}
    excess = pd.DataFrame({c: df[c] - thr[c] for c in SEG_NAMES})
    df = df.copy()
    df["slow"] = df["rtt"] > x * base["rtt"]["p99"]
    df["blame"] = excess.idxmax(axis=1).where(df["slow"])
    return df


def fault_windows(run_dir):
    ev = read_jsonl(os.path.join(run_dir, "faults.jsonl")) if os.path.getsize(os.path.join(run_dir, "faults.jsonl")) else None
    if ev is None:
        return []
    ons = ev[ev.event == "on"]["t"].tolist()
    offs = ev[ev.event == "off"]["t"].tolist()
    return list(zip(ons, offs))


def evaluate(df, windows, expected, settle_ns=500_000_000):
    """Compares the blame with the known fault.

    Requests that start while the fault is on are 'during'. Requests that start more than
    settle_ns after it is switched off, or before it is switched on, are 'outside'. The gap
    lets queues built up by the fault drain before requests count as normal again.
    """
    during = np.zeros(len(df), bool)
    near = np.zeros(len(df), bool)
    for on, off in windows:
        during |= (df.t0 >= on) & (df.t0 < off)
        near |= (df.t0 >= off) & (df.t0 < off + settle_ns)
    outside = ~during & ~near
    d = df[during]
    slow = d[d.slow]
    return {
        "requests_during_fault": int(during.sum()),
        "detected": float(d.slow.mean()) if len(d) else float("nan"),
        "correct_blame": float(slow.blame.isin(expected).mean()) if len(slow) else float("nan"),
        "blame_counts": slow.blame.value_counts().to_dict(),
        "false_alarm_outside": float(df[outside].slow.mean()),
        "median_rtt_during_us": float(d.rtt.median()) if len(d) else float("nan"),
        "median_rtt_outside_us": float(df[outside].rtt.median()),
    }


def plot_timeline(df, windows, path, bin_ms=100):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    t_start = df.t0.min()
    b = ((df.t0 - t_start) // (bin_ms * 1_000_000)).astype(int)
    groups = {
        "client pod stack": ["cli_stack_tx", "cli_stack_rx"],
        "client pod interface": ["cli_vnic_tx", "cli_vnic_rx"],
        "host bridge": ["host_req", "host_resp"],
        "server pod interface": ["srv_vnic_rx", "srv_vnic_tx"],
        "server pod stack": ["srv_stack_rx", "srv_stack_tx"],
        "server application": ["srv_app"],
    }
    m = pd.DataFrame({g: df[cols].sum(axis=1) for g, cols in groups.items()}).groupby(b).mean() / 1000.0
    x = m.index * bin_ms / 1000.0
    fig, ax = plt.subplots(figsize=(10, 4))
    ax.stackplot(x, m.T.values, labels=m.columns)
    for on, off in windows:
        ax.axvspan((on - t_start) / 1e9, (off - t_start) / 1e9, color="grey", alpha=0.2)
    ax.set_xlabel("seconds since start of run (grey bands are when the fault was on)")
    ax.set_ylabel(f"mean time per request in each {bin_ms} ms bin (ms)")
    ax.legend(loc="upper left", fontsize=8)
    fig.tight_layout()
    fig.savefig(path, dpi=120)
    plt.close(fig)


def cmd_localise(a):
    meta = json.load(open(os.path.join(a.run, "meta.json")))
    base = json.load(open(a.baseline))
    df = localise(load_requests(a.run), base, a.x)
    windows = fault_windows(a.run)
    expected = meta["expected"]
    res = evaluate(df, windows, expected) | {"fault": meta.get("fault"), "expected": expected, "x": a.x}
    with open(os.path.join(a.run, "localise.json"), "w") as f:
        json.dump(res, f, indent=2)
    plot_timeline(df, windows, os.path.join(a.run, "timeline.png"))
    print(json.dumps(res, indent=2))


def latency_stats(run_dir):
    cli = read_jsonl(os.path.join(run_dir, "client.jsonl"))
    meta = json.load(open(os.path.join(run_dir, "meta.json")))
    rtt = (cli.t9 - cli.t0) / 1000.0
    return {"requests_per_s": len(cli) / meta["seconds"], "p50_us": rtt.quantile(0.5),
            "p99_us": rtt.quantile(0.99), "p999_us": rtt.quantile(0.999)}


def cmd_overhead(a):
    w, wo = latency_stats(a.with_bpf), latency_stats(a.without_bpf)
    t = pd.DataFrame({"with eBPF": w, "without eBPF": wo})
    t["change %"] = (t["with eBPF"] / t["without eBPF"] - 1) * 100
    print(t.round(1).to_string())


def cmd_summary(a):
    rows = []
    for name in sorted(os.listdir(a.results)):
        p = os.path.join(a.results, name, "localise.json")
        if os.path.exists(p):
            r = json.load(open(p))
            rows.append({"run": name, "fault": r["fault"], "expected segment": " or ".join(r["expected"]),
                         "requests during fault": r["requests_during_fault"],
                         "flagged slow during fault": f"{r['detected']:.0%}",
                         "blamed correctly": f"{r['correct_blame']:.0%}",
                         "flagged slow outside fault": f"{r['false_alarm_outside']:.1%}",
                         "median RTT outside (us)": round(r["median_rtt_outside_us"]),
                         "median RTT during (us)": round(r["median_rtt_during_us"])})
    t = pd.DataFrame(rows)
    print(t.to_markdown(index=False))


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("baseline"); b.add_argument("run")
    l = sub.add_parser("localise"); l.add_argument("run")
    l.add_argument("--baseline", default="results/baseline/baseline.json")
    l.add_argument("--x", type=float, default=3.0, help="slow means RTT above x times the baseline p99")
    o = sub.add_parser("overhead"); o.add_argument("with_bpf"); o.add_argument("without_bpf")
    s = sub.add_parser("summary"); s.add_argument("results")
    a = p.parse_args()
    {"baseline": cmd_baseline, "localise": cmd_localise, "overhead": cmd_overhead, "summary": cmd_summary}[a.cmd](a)


if __name__ == "__main__":
    main()
