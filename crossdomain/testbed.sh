#!/usr/bin/env bash
# Two hosts, each with two pods, joined by a VXLAN overlay that runs across one switch.
#
#   pod a1 10.244.1.11 --+                                                       +-- pod b1 10.244.2.11
#                        +- cbr0 + vx0 [host h1] u1 10.0.1.1 == sw == 10.0.2.1 u2 [host h2] vx0 + cbr0 -+
#   pod a2 10.244.1.12 --+                    (the datacenter network)                                +-- pod b2 10.244.2.12
#
# Each pod and each host is a network namespace. Pods talk to each other as if they were on one
# LAN (10.244.0.0/16). The hosts carry that LAN inside VXLAN packets (UDP port 4789) over the
# underlay network 10.0.0.0/16, which goes through the router namespace sw. The link from sw to h2
# is limited to 50 Mbit/s with a token bucket filter (tbf), so it is the place where traffic queues.
set -euo pipefail
RATE=${RATE:-50mbit}
case "${1:-}" in
up)
    for ns in h1 h2 sw a1 a2 b1 b2; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
    # underlay: h1 <-> sw <-> h2
    ip link add u1 netns h1 type veth peer name s1 netns sw
    ip link add u2 netns h2 type veth peer name s2 netns sw
    ip -n h1 addr add 10.0.1.1/24 dev u1; ip -n sw addr add 10.0.1.254/24 dev s1
    ip -n h2 addr add 10.0.2.1/24 dev u2; ip -n sw addr add 10.0.2.254/24 dev s2
    for l in "h1 u1" "h2 u2" "sw s1" "sw s2"; do set -- $l; ip -n "$1" link set "$2" up; done
    ip -n h1 route add 10.0.0.0/16 via 10.0.1.254
    ip -n h2 route add 10.0.0.0/16 via 10.0.2.254
    ip netns exec sw sysctl -qw net.ipv4.ip_forward=1
    tc -n sw qdisc add dev s2 root tbf rate "$RATE" burst 32kb latency 100ms
    # overlay: a bridge in each host, with a VXLAN device that sends to the other host
    for h in "h1 10.0.1.1 10.0.2.1 u1" "h2 10.0.2.1 10.0.1.1 u2"; do
        set -- $h
        ip -n "$1" link add cbr0 type bridge
        ip -n "$1" link add vx0 type vxlan id 42 local "$2" remote "$3" dstport 4789 dev "$4"
        ip -n "$1" link set vx0 master cbr0
        ip -n "$1" link set vx0 up; ip -n "$1" link set cbr0 up
    done
    # pods: a veth pair from the pod into its host's bridge. MTU 1450 leaves room for the
    # 50 bytes that VXLAN adds, so an encapsulated packet still fits in a 1500-byte underlay frame.
    for p in "a1 h1 10.244.1.11" "a2 h1 10.244.1.12" "b1 h2 10.244.2.11" "b2 h2 10.244.2.12"; do
        set -- $p
        ip link add eth0 netns "$1" type veth peer name "v$1" netns "$2"
        ip -n "$2" link set "v$1" master cbr0 up
        ip -n "$1" link set eth0 mtu 1450
        ip -n "$1" addr add "$3/16" dev eth0
        ip -n "$1" link set eth0 up
    done
    ip netns exec a2 ping -c1 -W2 10.244.2.12 >/dev/null && echo "testbed up" ;;
down)
    for ns in h1 h2 sw a1 a2 b1 b2; do ip netns del "$ns" 2>/dev/null || true; done
    echo "testbed down" ;;
*) echo "usage: $0 up|down"; exit 1 ;;
esac
