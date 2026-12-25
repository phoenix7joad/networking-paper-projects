# probeauth

This project shows how a forged path probe can move a network's traffic, and how a tag computed with a shared key stops it. It is a small version of P4Auth (securing in-network traffic control systems), from the group of Praveen Tammana at IIT Hyderabad, applied to a HULA-style system, one of the two systems the paper protects.

## The testbed

`testbed.sh up` builds six network namespaces.

```
           10.3.12.1   10.3.12.2      10.3.24.2   10.3.24.4
      +---- s1 ------------------ s2 ------------------ s4 (10.3.99.1)
      |    10.3.13.1                                     | 10.3.34.4
      +------------- m ------------- s3 -----------------+
                (bridge, where the     10.3.13.3 | 10.3.34.3
                 attacker sits)                  |
                                       x 10.3.35.1 (another customer)
```

The links from s2 and s3 to s4 carry 50 Mbit/s each. x sends 40 Mbit/s through s3, so the path through s3 is busy.

## How it works

1. Every 100 ms, s4 sends a 20-byte probe up each path (`probeauth/agent.py`). s2 and s3 write the utilisation of their link to s4 into it, read from the interface's byte counter, and pass it to s1.
2. s1 points its route for 10.3.99.1 at the path with the lower utilisation, with `ip route replace`, and switches only when the other path is better by at least 100 thousandths.
3. The attacker is an eBPF program (`bpf/tamper.bpf.c`) attached with `tc` to the bridge port in m that leads to s1. It sets the utilisation in every probe from s3 to 0 and clears the UDP checksum.
4. With `--auth`, neighbours first run a Diffie-Hellman key exchange whose messages are tagged with a long-term key, derive a key per link, and then tag every probe with 8 bytes of HMAC-SHA256 and a sequence number. A probe with a wrong tag or an old sequence number is dropped.

## Results

s1 sent 20 Mbit/s of TCP to 10.3.99.1 for 30 seconds, and the attacker's program was attached after 10 seconds. From one run of `sudo python3 -m probeauth.run` on a 4-core Linux 6.18 machine.

| Authentication | Data rate, seconds 2 to 10 | Data rate, seconds 14 to 30 | TCP retransmits, seconds 14 to 30 | Route at the end | Probes from s3 rejected |
|---|---|---|---|---|---|
| off | 19.9 Mbit/s | 8.8 Mbit/s | 28 | path 3 | 0 |
| on | 19.9 Mbit/s | 20.0 Mbit/s | 0 | path 2 | 219 |

Without authentication, s1 moved its traffic onto the busy path within 0.1 s of the first forged probe, and the transfer lost more than half its rate. With authentication, every forged probe was rejected, the path through s3 was treated as dead, and the traffic stayed where it was.

## Limitations

1. The tags are computed in Python with SHA-256 on a CPU. A Tofino switch cannot run SHA-256, and building a tag function from the few operations its pipeline allows is a large part of the paper. This project does not measure that cost.
2. The long-term key is a constant in the code. In P4Auth, keys are set up so that the switch's own control-plane software is not trusted with them.
3. Real HULA chooses a path per flowlet (a burst of packets of one flow) inside the switch. Here the whole route to one address changes, which is coarser.

## Running it

It needs Linux with root (on Windows, an Ubuntu distribution in WSL2), iproute2, iperf3, tcpdump, clang, libbpf-dev and Python 3. On Ubuntu, `sudo apt install iproute2 iperf3 tcpdump clang libbpf-dev`. Copy the folder into the Linux file system (for example `~/probeauth`) first, because files under `/mnt/c` lose their execute permission.

```
make                                     # compiles bpf/tamper.bpf.o
sudo ./testbed.sh up
sudo python3 -m probeauth.run --out results    # about 1.5 minutes
sudo ./testbed.sh down
```
