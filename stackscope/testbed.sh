#!/usr/bin/env bash
# Builds a small "two pods on one node" network inside this machine, or removes it.
#
#   client pod (netns cli)              host (root netns)              server pod (netns srv)
#   c0 10.0.0.1 [ifindex 101] <-veth-> c0h [102] -- br0 -- s0h [202] <-veth-> s0 10.0.0.2 [201]
#
# Kubernetes CNI plugins such as flannel and the default bridge plugin connect pods to a node
# in this way: each pod gets one end of a veth pair and the other end is plugged into a bridge.
# Fixed interface indexes let the eBPF program tell the eight hook points apart, because an
# interface index is only unique inside one network namespace.
set -euo pipefail
cmd=${1:-}
OBJ=${OBJ:-bpf/stamp.bpf.o}

up() {
    mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
    ip netns add cli
    ip netns add srv
    ip link add br0 type bridge
    ip link add c0 index 101 type veth peer name c0h index 102
    ip link add s0 index 201 type veth peer name s0h index 202
    ip link set c0 netns cli
    ip link set s0 netns srv
    ip link set c0h master br0
    ip link set s0h master br0
    for d in br0 c0h s0h; do ip link set "$d" up; done
    ip netns exec cli ip addr add 10.0.0.1/24 dev c0
    ip netns exec srv ip addr add 10.0.0.2/24 dev s0
    ip netns exec cli ip link set c0 up
    ip netns exec cli ip link set lo up
    ip netns exec srv ip link set s0 up
    ip netns exec srv ip link set lo up
    # Turn off segmentation offloads so that every TCP segment the hooks see is one the
    # application wrote, and so that sequence numbers line up across hook points.
    for d in c0h s0h; do ethtool -K "$d" tso off gso off gro off >/dev/null 2>&1 || true; done
    ip netns exec cli ethtool -K c0 tso off gso off gro off >/dev/null 2>&1 || true
    ip netns exec srv ethtool -K s0 tso off gso off gro off >/dev/null 2>&1 || true
    ip netns exec cli ping -c 1 -W 1 10.0.0.2 >/dev/null && echo "testbed up"
}

down() {
    detach || true
    ip netns del cli 2>/dev/null || true
    ip netns del srv 2>/dev/null || true
    ip link del br0 2>/dev/null || true
    for d in c0 c0h s0 s0h; do ip link del "$d" 2>/dev/null || true; done
    echo "testbed down"
}

# Runs a command on device $2 in namespace $1 ("-" means the root namespace).
# nsenter is used instead of "ip netns exec" because the latter remounts /sys, which would
# hide the pinned map in /sys/fs/bpf and give each namespace its own copy of the map.
in_ns() { local ns=$1; shift; if [ "$ns" = "-" ]; then "$@"; else nsenter --net=/var/run/netns/"$ns" "$@"; fi; }

HOOKS=("cli c0" "- c0h" "- s0h" "srv s0")

attach() {
    rm -f /sys/fs/bpf/tc/globals/stamps
    for h in "${HOOKS[@]}"; do
        set -- $h
        in_ns "$1" tc qdisc replace dev "$2" clsact
        in_ns "$1" tc filter add dev "$2" ingress bpf da obj "$OBJ" sec tc_ingress
        in_ns "$1" tc filter add dev "$2" egress bpf da obj "$OBJ" sec tc_egress
    done
    echo "eBPF stamps attached at 8 hook points"
}

detach() {
    for h in "${HOOKS[@]}"; do
        set -- $h
        in_ns "$1" tc qdisc del dev "$2" clsact 2>/dev/null || true
    done
    rm -f /sys/fs/bpf/tc/globals/stamps /sys/fs/bpf/tc/globals/drop_cfg
}

case "$cmd" in
    up) up ;;
    down) down ;;
    attach) attach ;;
    detach) detach; echo "eBPF stamps detached" ;;
    *) echo "usage: $0 up|down|attach|detach"; exit 1 ;;
esac
