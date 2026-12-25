#!/usr/bin/env bash
# A client, a server and an attacker, each in its own network namespace, joined by a bridge.
#
#   benign client (netns cli) 10.0.0.1  c0 <-> c0h --+
#   server        (netns srv) 10.0.0.2  s0 <-> s0h --+-- br0 (root namespace)
#   attacker      (netns atk) 10.0.0.3  a0 <-> a0h --+
#
# Traffic is recorded on c0h and a0h separately, so every flow's label (benign or attack)
# is known from which file it was recorded in.
set -euo pipefail
case "${1:-}" in
up)
    ip link add br0 type bridge
    for n in cli:c0:10.0.0.1 srv:s0:10.0.0.2 atk:a0:10.0.0.3; do
        IFS=: read ns dev ip <<< "$n"
        ip netns add "$ns"
        ip link add "$dev" type veth peer name "${dev}h"
        ip link set "$dev" netns "$ns"
        ip link set "${dev}h" master br0 up
        ip netns exec "$ns" ip addr add "$ip/16" dev "$dev"
        ip netns exec "$ns" ip link set "$dev" up
        ip netns exec "$ns" ip link set lo up
    done
    ip link set br0 up
    ip netns exec cli ping -c1 -W1 10.0.0.2 >/dev/null && echo "testbed up" ;;
down)
    for ns in cli srv atk; do ip netns del "$ns" 2>/dev/null || true; done
    ip link del br0 2>/dev/null || true
    echo "testbed down" ;;
*) echo "usage: $0 up|down"; exit 1 ;;
esac
