# stackscope

This project measures where the time of each request goes on its way between two pods, and names the part of the path that made a slow request slow. It is a small version of PerfMon (Ranjitha K. et al., ACM SoCC 2025), from the group of Praveen Tammana at IIT Hyderabad.

## The problem

In a Kubernetes cluster an application is split into services that run in separate pods and call each other over the network. A pod has its own network namespace, which is a private copy of the kernel's network stack with its own interfaces and IP address. The pod is joined to its server by a veth pair, which is two virtual network interfaces connected like the two ends of a cable. One end is inside the pod and the other end is plugged into a bridge on the server.

When one service calls another, the request passes through the calling pod's network stack, its veth pair, the bridge, the called pod's veth pair and the called pod's network stack, and the reply goes back the same way. If requests become slow, the application only sees a larger round-trip time. It cannot tell whether the time went into its own code, a queue on a virtual interface, the bridge, or packets that were lost and sent again. PerfMon's answer is to timestamp packets at several points in the kernel and compare each part of the path against its normal time.

## The testbed

`testbed.sh up` builds two pods on one machine in the same way as a Kubernetes bridge network plugin.

```
client pod (netns cli)              host (root netns)                 server pod (netns srv)
c0 10.0.0.1 [ifindex 101] <-veth-> c0h [102] -- br0 -- s0h [202] <-veth-> s0 10.0.0.2 [201]
```

The server in `stackscope/app.py` stands in for a service. For each 128-byte request it spends 200 microseconds of CPU time and sends a 512-byte reply. The client keeps 8 TCP connections open and sends 1,000 requests per second in total. Both programs record the time just before sending and just after receiving, using `time.monotonic_ns()`.

## How the timestamps are taken

The eBPF program in `bpf/stamp.bpf.c` is attached at the traffic-control (tc) hook on both directions of all four interfaces, which gives eight hook points. The tc hook runs for every packet that enters or leaves an interface. For every TCP packet that carries data, the program stores the current time in a hash map that is shared by all eight attachments. The key is the connection's addresses and ports, the TCP sequence number of the packet's first byte, and the hook point. The hook point is the interface index times two, plus one for the egress direction, so the interfaces are given fixed indexes when they are created. The program keeps only the first time it sees a key, so a packet that is lost and sent again keeps the time of its first attempt.

The kernel function `bpf_ktime_get_ns()` reads the same clock as `time.monotonic_ns()` in Python, so a time taken inside the kernel and a time taken by the application can be subtracted.

At the end of a run `run.py` copies the map out with `bpftool` and saves it as `stamps.csv`. `analyse.py` then matches packets to requests. On each connection the client sends request 0, waits for its reply, then sends request 1, and each request and each reply fits in one TCP packet. So the k-th data packet from the client on a connection belongs to request k, and the k-th data packet from the server is its reply.

## The eleven segments

With two application times at each end and eight hook times, each request is cut into eleven segments that add up exactly to the round-trip time the client measures.

| Segment | Starts when | Ends when |
|---|---|---|
| cli_stack_tx | the client calls send | the request leaves the client pod's stack (c0 egress) |
| cli_vnic_tx | c0 egress | the request reaches the host (c0h ingress) |
| host_req | c0h ingress | the host hands the request to the server's veth (s0h egress) |
| srv_vnic_rx | s0h egress | the request enters the server pod (s0 ingress) |
| srv_stack_rx | s0 ingress | the server's recv call returns |
| srv_app | recv returns | the server calls send |
| srv_stack_tx | the server calls send | the reply leaves the server pod's stack (s0 egress) |
| srv_vnic_tx | s0 egress | the reply reaches the host (s0h ingress) |
| host_resp | s0h ingress | the host hands the reply to the client's veth (c0h egress) |
| cli_vnic_rx | c0h egress | the reply enters the client pod (c0 ingress) |
| cli_stack_rx | c0 ingress | the client's recv call returns |

A queue (qdisc) on an interface runs after that interface's tc egress hook. So a queue on c0 shows up in cli_vnic_tx, and a queue on s0h shows up in srv_vnic_rx.

## How a segment is blamed

A 20-second run with no fault gives the baseline. For each segment, and for the round-trip time, it records the 99th percentile (p99), the time that 99 out of 100 requests stay under. In the baseline run the round-trip p99 was 790 microseconds, and the median was 292 microseconds.

In a later run, a request counts as slow when its round-trip time is more than 3 times the baseline round-trip p99, which is about 2.4 ms here. For each segment of a slow request, the excess is the segment's time minus that segment's baseline p99, and the segment with the largest excess is blamed. This is PerfMon's rule. PerfMon also divides each excess by the round-trip excess, but that does not change which segment has the largest value, and it uses the same factor of 3.

## The faults

Each fault run lasts 30 seconds, and the fault is switched on from 10 to 15 seconds and from 20 to 25 seconds. Six faults were tested.

1. `cli-vnic-loss` drops 2% of data packets as they leave the client pod (c0 egress), so they should be blamed on cli_vnic_tx.
2. `host-loss` drops 2% of data packets as they enter the host from the client pod (c0h ingress), so they should be blamed on host_req.
3. `srv-vnic-loss` drops 2% of data packets on the host side of the server's veth (s0h egress), so they should be blamed on srv_vnic_rx.
4. `srv-app-wait` makes the server wait 5 ms per request without using the CPU, as if a database it calls had slowed down. It should be blamed on srv_app.
5. `srv-app-cpu` adds 600 microseconds of CPU work per request. It should be blamed on srv_app.
6. `srv-cpu` runs two busy loops on the server's CPU core. Since that slows both the server's kernel work and its own code, any of srv_stack_rx, srv_app and srv_stack_tx counts as correct.

The drops are made by a second eBPF program, `bpf/drop.bpf.c`, attached after the stamping program on the same hook. A dropped packet has already been stamped at that hook, and TCP sends it again after its retransmission timeout, which is at least 200 ms on Linux. The second copy is the first one seen at the next hook, so the 200 ms appear in the segment between the two hooks.

PerfMon added fixed delays with `tc netem` instead. The kernel of the machine these results came from was built without netem, so drops were used. The code also has `srv-vnic-netem` and `cli-vnic-netem` faults, which add 2 ms with netem, for a kernel that has it. They have not been run.

## Results

These are from one run of `run_all.sh` on a 4-core cloud machine with Linux 6.18.

| Fault | Correct segment | Requests during fault | Flagged slow during fault | Of those, blamed correctly | Flagged slow outside fault | Median RTT during fault |
|---|---|---|---|---|---|---|
| cli-vnic-loss | cli_vnic_tx | 9,725 | 2% | 98% | 0.2% | 291 µs |
| host-loss | host_req | 9,666 | 2% | 97% | 0.2% | 312 µs |
| srv-vnic-loss | srv_vnic_rx | 9,621 | 2% | 97% | 0.1% | 296 µs |
| srv-app-wait | srv_app | 9,999 | 100% | 100% | 0.2% | 5,413 µs |
| srv-app-cpu | srv_app | 10,001 | 4% | 5% | 0.2% | 967 µs |
| srv-cpu | any server segment | 10,004 | 13% | 100% | 0.1% | 286 µs |

With 2% packet loss, only about 2% of requests are slow, but those wait about 200 ms (the median slow round-trip time in the srv-vnic-loss run was 206 ms). They are blamed on the right segment 97 to 98% of the time. The median round-trip time hardly moves, so a dashboard of medians would show nothing wrong, and the problem only shows up when each request is measured separately.

The 5 ms wait in the application is found in every request and blamed correctly every time. `results/fault-srv-app-wait/timeline.png` shows the mean time per request in 100 ms bins, split into parts of the path, and the server application's share jumps from about 0.2 ms to 5.4 ms while the fault is on.

The 600 µs of extra CPU work is the failure case. It triples the median round-trip time, but few requests cross the 2.4 ms threshold, and those that do are blamed on srv_stack_rx, the time between the request entering the server pod and the server reading it. The server now needs about 0.8 ms of CPU per request at 1,000 requests per second, so its single core is busy about 80% of the time, and requests wait in the socket for a thread to read them. The extra work causes the delay, but the waiting happens in the queue in front of the work, and the largest-excess rule blames the queue. The CPU contention fault is blamed on srv_stack_rx for the same reason, which is counted as correct only because that fault's list allows it.

Outside the fault windows, between 0.1% and 0.2% of requests are flagged slow. These are the requests that are slow anyway on a shared machine.

To measure the cost of the eBPF programs, the client sent requests as fast as it could for 15 seconds, once with the programs attached and once without, and this was done twice.

| Pair | Throughput change | Median latency change | p99 latency change |
|---|---|---|---|
| 1 | −3.1% | +1.5% | +8.1% |
| 2 | −1.3% | +1.3% | +2.1% |

Throughput dropped by 1 to 3%, which is close to PerfMon's 3%. The p99 change differs a lot between the two pairs, so two pairs are not enough to measure it.

## Limitations

1. Everything runs on one machine, so there is no physical network and no second node, while PerfMon measured across servers.
2. Matching packets to requests assumes that each request and each reply is one TCP packet and that requests on a connection do not overlap. An HTTP service with larger replies would need matching by byte ranges.
3. The map is read once at the end of the run, so the tool cannot raise alerts while the run is going. PerfMon reports to a central controller as it goes.
4. The client and server are Python programs, so part of the stack segments is Python's own scheduling of threads.

## Running it

It needs Linux with root, clang, libbpf-dev, iproute2 (`tc`), bpftool, ethtool, Python 3 with numpy, pandas, matplotlib and tabulate. On Ubuntu 24.04 the packages are `clang libbpf-dev iproute2 linux-tools-generic ethtool`. It has not been tried in WSL2 on Windows.

```
make                          # compiles the two eBPF programs
sudo ./testbed.sh up
sudo ./run_all.sh             # about six minutes; rebuilds everything in results/
sudo ./testbed.sh down
```

The raw files of each run (client.jsonl, server.jsonl, stamps.csv) are not kept in this copy because they take about 200 MB. `run_all.sh` writes them again.
