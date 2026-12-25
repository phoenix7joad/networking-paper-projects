# latencylb

This project compares four ways for a frontend to choose one of three servers, when the network path to one server becomes congested. One of them follows D_L³ (adaptive load balancing for latency-critical edge cloud applications), from the group of Praveen Tammana at IIT Hyderabad, which combines the load each server reports with the network delay each client measures.

## The testbed

`testbed.sh up` builds six network namespaces.

```
client (netns cl) 10.1.0.1 --- sw --- 10.1.1.2 server s1
                               |  --- 10.1.2.2 server s2
neighbour (netns nb) 10.1.9.1  |  --- 10.1.3.2 server s3
```

Each link from the router sw to a server carries 50 Mbit/s (a tbf queue that holds at most 60 ms of traffic). Each server (`latencylb/server.py`) works on 2 requests at a time for 10 ms each and puts its in-flight count, over all clients, at the start of every reply. Two frontends (`latencylb/client.py`) in cl each send 150 requests per second at random times, and read each server's smoothed RTT from the kernel with the TCP_INFO socket option, refreshed by a heartbeat every 20 ms.

## The four rules

1. Round robin.
2. Least connections, using only this frontend's own waiting requests.
3. Least load, using the in-flight count the server last reported.
4. D_L³-style. A server is healthy if its RTT is at most the best server's RTT plus 5 ms, and among healthy servers the one with the smallest reported in-flight count wins.

## Results

Each rule ran for 30 seconds, and from second 10 to 20 the neighbour sent 80 Mbit/s of UDP to s2, which built a 65 ms queue on that link. From one run of `sudo python3 -m latencylb.run` on a 4-core Linux 6.18 machine.

| Rule | p50 calm | p99 calm | p50 congested | p99 congested | Share sent to s2 while congested |
|---|---|---|---|---|---|
| Round robin | 10.9 ms | 17.6 ms | 11.3 ms | 140.9 ms | 33% |
| Least connections | 11.0 ms | 20.1 ms | 11.3 ms | 76.3 ms | 14% |
| Least load | 11.2 ms | 34.6 ms | 17.2 ms | 140.2 ms | 35% |
| D_L³-style | 11.1 ms | 27.7 ms | 14.0 ms | 38.3 ms | 2% |

While the link was congested, the D_L³-style rule halved the p99 of least connections. Least load did no better than round robin, because requests delayed on the way to s2 do not count in s2's load. In calm periods, both rules that use reported counts had a worse p99 than round robin, because between updates every request goes to the same server.

## Limitations

1. Everything runs on one machine, so the servers share its CPUs. A 10 ms sleep stands in for the model's work.
2. Each rule was run once. The p99 values come from about 3,000 requests each and would move by a few milliseconds between runs.
3. The health margin of 5 ms and the heartbeat every 20 ms were chosen for this project and are not the paper's values.

## Running it

It needs Linux with root (on Windows, an Ubuntu distribution in WSL2), iproute2, iperf3 and Python 3. On Ubuntu, `sudo apt install iproute2 iperf3 iputils-ping`. Copy the folder into the Linux file system (for example `~/latencylb`) first, because files under `/mnt/c` lose their execute permission.

```
sudo ./testbed.sh up
sudo python3 -m latencylb.run --out results        # about 2.5 minutes
sudo ./testbed.sh down
```
