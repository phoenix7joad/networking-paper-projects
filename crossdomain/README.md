# crossdomain

This project finds which pod slowed down another pod's connection, and on which link, by joining what the pods see with what the network sees. It is a small version of "A Case for Cross-Domain Observability to Debug Performance Issues in Microservices", from the group of Praveen Tammana at IIT Hyderabad.

## The testbed

`testbed.sh up` builds two hosts with two pods each, joined by a VXLAN overlay, the way the Flannel network plugin joins Kubernetes nodes. Every box is a network namespace.

```
pod a1 10.244.1.11 --+                                                       +-- pod b1 10.244.2.11
                     +- cbr0 + vx0 [host h1] u1 10.0.1.1 == sw == 10.0.2.1 u2 [host h2] vx0 + cbr0 -+
pod a2 10.244.1.12 --+                    (the datacenter network)                                +-- pod b2 10.244.2.12
```

The link from sw to h2 carries 50 Mbit/s (a tbf queue), so it is where traffic queues.

## How it works

1. The victim, pod a2, calls a service in pod b2 200 times a second over one TCP connection (`crossdomain/rr.py`).
2. Phase 1 reads the kernel's RTT for every TCP connection in the pods with `ss -tin`, every 200 ms. A connection's baseline B is the median of its first 5 seconds, and it is flagged when its RTT is above B + 2 ms in 3 polls in a row.
3. When a connection is flagged, phase 2 runs once. It pings host to host to decide whether the delay is in the network or inside a host, reads the switch queue's counters with `tc -s qdisc`, records 2 seconds of packets on the switch (outer headers only) and on the sending host, and joins the two recordings through a table from outer VXLAN flow to inner pod flow. That table is the mapping primitive.
4. From second 10 to second 20, the culprit, pod a1, sends 100 Mbit/s of UDP to b1 with iperf3.

## Results

From one run of `sudo python3 -m crossdomain.run --out results/fault` on a 4-core Linux 6.18 machine. The full report is in `results/fault.txt`.

| | Value |
|---|---|
| Victim's median latency before, during and after the flood | 0.16 ms, 104.85 ms, 0.19 ms |
| Time from the flood starting to phase 1 flagging the victim | 0.65 s |
| Hosts' own RTT, before and during | 0.121 ms, 104.7 ms, so the delay is in the network |
| Top outer flow on the switch | h1:38380 to h2:4789, 45.1 Mbit/s, 99.9% of bytes |
| That flow after mapping | pod a1 to pod b1 port 5201, UDP |
| Data kept by phase 1, by phase 2, and by recording everything on h1 alone | 12 kB, 3.7 MB, 15.0 MB |

In a run with no flood (`results/nofault.txt`), phase 1 flagged nothing and phase 2 never ran.

## Limitations

1. All namespaces share one machine's CPUs, so a fault inside one host (a busy CPU, for example) cannot be made without slowing every "host". Only the network fault is tested.
2. The mapping is built by unwrapping packets recorded on the sending host. The paper proposes doing it inside the host's network stack as packets are wrapped, which costs much less.
3. There is one victim and one culprit, so the top outer flow is the culprit. With many flows on a link, deciding which one is to blame needs a rule, for example the flow whose rate rose when the victim's RTT rose.

## Running it

It needs Linux with root (on Windows, an Ubuntu distribution in WSL2), iproute2, tcpdump, iperf3 and Python 3. On Ubuntu, `sudo apt install iproute2 tcpdump iperf3 iputils-ping`. Copy the folder into the Linux file system (for example `~/crossdomain`) first, because files under `/mnt/c` lose their execute permission.

```
sudo ./testbed.sh up
sudo python3 -m crossdomain.run --out results/fault         # 30 seconds
sudo python3 -m crossdomain.run --no-fault --out results/nofault
sudo ./testbed.sh down
```

The packet recordings (`*.pcap`) are not kept in this copy because they are large. The run writes them again.
