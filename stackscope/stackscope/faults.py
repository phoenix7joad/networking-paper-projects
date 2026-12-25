"""Faults that slow down one component of the request path, so that the tool can be checked
against a known answer.

Each fault has an `on` and an `off` command and names the segments of the path that it should
slow down. The segment names are defined in analyse.py.
"""
import os
import subprocess

CONTROL_FILE = "/run/stackscope/app_extra_us"


def sh(cmd):
    subprocess.run(cmd, shell=True, check=True)


def ns(name, cmd):
    return f"nsenter --net=/var/run/netns/{name} {cmd}"


class Fault:
    def __init__(self, name, expected, on, off, describe):
        self.name, self.expected = name, expected
        self._on, self._off, self.describe = on, off, describe

    def on(self):
        self._on()

    def off(self):
        self._off()


def _app_extra(cpu_us, wait_us=0):
    os.makedirs(os.path.dirname(CONTROL_FILE), exist_ok=True)
    with open(CONTROL_FILE, "w") as f:
        f.write(f"{cpu_us} {wait_us}")


_hogs = []


def _cpu_hog_on(n, cpu):
    # Busy loops pinned to the server's CPU. They take CPU time away from both the server's
    # kernel network processing and its application threads.
    for _ in range(n):
        _hogs.append(subprocess.Popen(["taskset", "-c", str(cpu), "python3", "-c", "while True: pass"]))


def _cpu_hog_off():
    while _hogs:
        p = _hogs.pop()
        p.terminate()
        p.wait()


def _bpftool():
    from .run import bpftool
    return bpftool()


def _drop_on(netns, dev, direction, per_10k):
    # pref 50000 puts the drop filter after the stamp filter, which tc gave pref 49152.
    cmd = f"tc filter add dev {dev} {direction} pref 50000 bpf da obj bpf/drop.bpf.o sec tc_drop"
    sh(ns(netns, cmd) if netns else cmd)
    sh(f"{_bpftool()} map update pinned /sys/fs/bpf/tc/globals/drop_cfg key 0 0 0 0 "
       f"value {' '.join(str(b) for b in per_10k.to_bytes(4, 'little'))}")


def _drop_off(netns, dev, direction):
    cmd = f"tc filter del dev {dev} {direction} pref 50000"
    sh(ns(netns, cmd) if netns else cmd)


def make(name, server_cpu=2, loss_per_10k=200):
    loss = f"{loss_per_10k / 100:g}%"
    faults = {
        # Packet loss on a virtual interface, for example from a full queue or a faulty
        # network plugin. Each lost segment waits for TCP to retransmit it.
        "cli-vnic-loss": Fault(
            "cli-vnic-loss", ["cli_vnic_tx"],
            lambda: _drop_on("cli", "c0", "egress", loss_per_10k),
            lambda: _drop_off("cli", "c0", "egress"),
            f"{loss} of data segments dropped as they leave the client pod (c0 egress)"),
        "host-loss": Fault(
            "host-loss", ["host_req"],
            lambda: _drop_on(None, "c0h", "ingress", loss_per_10k),
            lambda: _drop_off(None, "c0h", "ingress"),
            f"{loss} of data segments dropped as they enter the host from the client pod (c0h ingress)"),
        "srv-vnic-loss": Fault(
            "srv-vnic-loss", ["srv_vnic_rx"],
            lambda: _drop_on(None, "s0h", "egress", loss_per_10k),
            lambda: _drop_off(None, "s0h", "egress"),
            f"{loss} of data segments dropped on the host side of the server pod's veth (s0h egress)"),
        # A fixed extra delay. These need a kernel built with CONFIG_NET_SCH_NETEM, which the
        # kernel this project was tested on does not have.
        "srv-vnic-netem": Fault(
            "srv-vnic-netem", ["srv_vnic_rx"],
            lambda: sh("tc qdisc replace dev s0h root netem delay 2ms"),
            lambda: sh("tc qdisc del dev s0h root"),
            "2 ms fixed delay on s0h egress (needs netem)"),
        "cli-vnic-netem": Fault(
            "cli-vnic-netem", ["cli_vnic_tx"],
            lambda: sh(ns("cli", "tc qdisc replace dev c0 root netem delay 2ms")),
            lambda: sh(ns("cli", "tc qdisc del dev c0 root")),
            "2 ms fixed delay on c0 egress (needs netem)"),
        "srv-app-wait": Fault(
            "srv-app-wait", ["srv_app"],
            lambda: _app_extra(0, 5000),
            lambda: _app_extra(0),
            "each request waits 5 ms longer inside the server application, as if a database it calls had slowed down"),
        "srv-app-cpu": Fault(
            "srv-app-cpu", ["srv_app"],
            lambda: _app_extra(600),
            lambda: _app_extra(0),
            "600 us of extra CPU work per request inside the server application"),
        # CPU contention on the server's core slows both the server's kernel work and its
        # application threads, so any server-side segment counts as a correct answer.
        "srv-cpu": Fault(
            "srv-cpu", ["srv_stack_rx", "srv_app", "srv_stack_tx"],
            lambda: _cpu_hog_on(2, server_cpu),
            _cpu_hog_off,
            "two busy loops pinned to the server's CPU"),
    }
    return faults[name]


NAMES = ["cli-vnic-loss", "host-loss", "srv-vnic-loss", "srv-vnic-netem", "cli-vnic-netem", "srv-app-wait", "srv-app-cpu", "srv-cpu"]
