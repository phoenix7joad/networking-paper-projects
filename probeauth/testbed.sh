#!/usr/bin/env bash
# Four routers in namespaces, with two paths from s1 to the destination 10.3.99.1 on s4.
#
#            10.3.12.1   10.3.12.2      10.3.24.2   10.3.24.4
#       +---- s1 ------------------ s2 ------------------ s4 (10.3.99.1)
#       |    10.3.13.1                                     | 10.3.34.4
#       +------------- m ------------- s3 -----------------+
#                 (bridge, where the     10.3.13.3 | 10.3.34.3
#                  attacker sits)                  |
#                                        x 10.3.35.1 (another customer)
#
# The links from s2 and s3 to s4 carry 50 Mbit/s each (tbf). m is a plain bridge, a box on the
# cable between s1 and s3 that the attacker controls. x sends its own traffic to s4 through s3,
# which keeps the path through s3 busy.
set -euo pipefail
case "${1:-}" in
up)
    for ns in s1 s2 s3 s4 m x; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
    for ns in s2 s3; do ip netns exec "$ns" sysctl -qw net.ipv4.ip_forward=1; done
    veth() { ip link add "$2" netns "$1" type veth peer name "$4" netns "$3"
             ip -n "$1" link set "$2" up; ip -n "$3" link set "$4" up; }
    veth s1 to_s2 s2 to_s1;  ip -n s1 addr add 10.3.12.1/24 dev to_s2; ip -n s2 addr add 10.3.12.2/24 dev to_s1
    veth s2 to_s4 s4 to_s2;  ip -n s2 addr add 10.3.24.2/24 dev to_s4; ip -n s4 addr add 10.3.24.4/24 dev to_s2
    veth s3 to_s4 s4 to_s3;  ip -n s3 addr add 10.3.34.3/24 dev to_s4; ip -n s4 addr add 10.3.34.4/24 dev to_s3
    veth s1 to_s3 m m_s1;    veth s3 to_s1 m m_s3
    ip -n m link add br0 type bridge; ip -n m link set m_s1 master br0; ip -n m link set m_s3 master br0
    ip -n m link set br0 up
    ip -n s1 addr add 10.3.13.1/24 dev to_s3; ip -n s3 addr add 10.3.13.3/24 dev to_s1
    veth x eth0 s3 to_x;     ip -n x addr add 10.3.35.1/24 dev eth0; ip -n s3 addr add 10.3.35.3/24 dev to_x
    ip -n x route add default via 10.3.35.3
    ip -n s4 route add 10.3.35.0/24 via 10.3.34.3
    ip -n s4 addr add 10.3.99.1/32 dev lo
    ip -n s1 route add 10.3.99.1/32 via 10.3.12.2
    ip -n s2 route add 10.3.99.1/32 via 10.3.24.4
    ip -n s3 route add 10.3.99.1/32 via 10.3.34.4
    ip -n s4 route add 10.3.12.0/24 via 10.3.24.2
    ip -n s4 route add 10.3.13.0/24 via 10.3.34.3
    for ns in s2 s3; do tc -n "$ns" qdisc add dev to_s4 root tbf rate 50mbit burst 32kb latency 50ms; done
    ip netns exec s1 ping -c1 -W1 10.3.99.1 >/dev/null && echo "testbed up" ;;
down)
    for ns in s1 s2 s3 s4 m x; do ip netns del "$ns" 2>/dev/null || true; done
    echo "testbed down" ;;
*) echo "usage: $0 up|down"; exit 1 ;;
esac
