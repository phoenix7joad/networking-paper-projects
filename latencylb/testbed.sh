#!/usr/bin/env bash
# Two frontends share one client namespace and call three servers through a router.
#
#   client (netns cl) 10.1.0.1 --- sw --- 10.1.1.2 server s1
#                                  |  --- 10.1.2.2 server s2
#   neighbour (netns nb) 10.1.9.1  |  --- 10.1.3.2 server s3
#
# Every link from sw to a server is limited to 50 Mbit/s by a token bucket filter (tbf). The
# neighbour namespace stands for another tenant whose traffic shares the link to s2. When it sends
# more than 50 Mbit/s there, packets queue in sw and everything going to s2 is delayed.
set -euo pipefail
RATE=${RATE:-50mbit}
case "${1:-}" in
up)
    for ns in sw cl nb s1 s2 s3; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
    ip netns exec sw sysctl -qw net.ipv4.ip_forward=1
    link() {  # link <ns> <dev in ns> <ip/24> <dev in sw> <sw ip/24>
        ip link add "$2" netns "$1" type veth peer name "$4" netns sw
        ip -n "$1" addr add "$3" dev "$2"; ip -n "$1" link set "$2" up
        ip -n sw addr add "$5" dev "$4"; ip -n sw link set "$4" up
        ip -n "$1" route add 10.1.0.0/16 via "${5%/*}"
    }
    link cl eth0 10.1.0.1/24 tocl 10.1.0.254/24
    link nb eth0 10.1.9.1/24 tonb 10.1.9.254/24
    for i in 1 2 3; do
        link "s$i" eth0 "10.1.$i.2/24" "tos$i" "10.1.$i.254/24"
        tc -n sw qdisc add dev "tos$i" root tbf rate "$RATE" burst 32kb latency 60ms
    done
    ip netns exec cl ping -c1 -W1 10.1.2.2 >/dev/null && echo "testbed up" ;;
down)
    for ns in sw cl nb s1 s2 s3; do ip netns del "$ns" 2>/dev/null || true; done
    echo "testbed down" ;;
*) echo "usage: $0 up|down"; exit 1 ;;
esac
