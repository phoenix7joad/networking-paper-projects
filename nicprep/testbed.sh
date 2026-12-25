#!/usr/bin/env bash
# A camera and an inference server, each in its own network namespace, joined by a veth pair.
#
#   camera (netns cam) 10.4.0.1 eth0 <----veth----> eth0 10.4.0.2 server (netns srv)
set -euo pipefail
case "${1:-}" in
up)
    ip netns add cam; ip netns add srv
    ip link add eth0 netns cam type veth peer name eth0 netns srv
    ip -n cam addr add 10.4.0.1/24 dev eth0; ip -n srv addr add 10.4.0.2/24 dev eth0
    for ns in cam srv; do ip -n "$ns" link set eth0 up; ip -n "$ns" link set lo up; done
    ip netns exec cam ping -c1 -W1 10.4.0.2 >/dev/null && echo "testbed up" ;;
down)
    ip netns del cam 2>/dev/null || true; ip netns del srv 2>/dev/null || true
    echo "testbed down" ;;
*) echo "usage: $0 up|down"; exit 1 ;;
esac
