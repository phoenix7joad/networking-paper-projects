# Networking paper projects

This repository holds seven small projects. Each one rebuilds the main idea of a computer networking research paper on one Linux machine and measures it. The papers cover finding the cause of slow requests, detecting attacks inside switches, protecting routing messages, balancing load and preparing data on a network card.

Five of the projects build their networks from Linux network namespaces, which are private copies of the kernel's network stack that act like separate machines. `switchforest` uses the same kind of network to record traffic, and `flowphase` reuses those recordings.

| Folder | Question | Based on | Main result |
|---|---|---|---|
| [stackscope](stackscope) | Which part of the path between two pods made a request slow? | PerfMon | With 2% packet loss, the correct part was named for 97% to 98% of slow requests |
| [crossdomain](crossdomain) | Which pod slowed down another pod, and on which link? | A Case for Cross-Domain Observability | The slowdown was flagged 0.65 s after it began and traced to the pod that caused it |
| [switchforest](switchforest) | Can an attack detector fit in the tables of a network switch? | iGuard | Macro F1 was 0.918, against 0.895 for a plain isolation forest |
| [flowphase](flowphase) | How few packets are needed to classify a flow? | AdaFlow | Macro F1 was 0.984 after 2.4 packets per flow on average |
| [probeauth](probeauth) | Can a forged routing message move traffic, and can a keyed tag prevent it? | P4Auth | Forged messages cut a transfer from 19.9 to 8.8 Mbit/s, and with tags it stayed at 20 Mbit/s |
| [latencylb](latencylb) | How should a load balancer react to a congested path? | D_L³ | The slowest 1% of requests took at least 38 ms, against 76 ms with least connections |
| [nicprep](nicprep) | Can camera frames be prepared while their packets arrive? | GLENFINNAN | Memory per frame fell from 230,400 bytes to under 2,000 |

Macro F1 is the average F1 score over the classes, where 1 is a perfect score. Each folder's README gives the method, the full results, what failed and the limits of the experiment. All traffic is generated on the test networks, so the scores of the two classifiers would be lower on real traffic.

## Running the projects

The projects that build a network need Linux with root. On Ubuntu 24.04, install these packages.

```
sudo apt install iproute2 iperf3 tcpdump ethtool iputils-ping hping3 nmap clang make libbpf-dev linux-tools-generic
pip install -r requirements.txt
```

`switchforest` and `flowphase` include their recorded data, so their evaluations run without root. For example, this command trains and compares the four detectors in about 40 seconds.

```
cd switchforest
python3 -m switchforest.evaluate --out results
```

The other folders follow the same steps. `testbed.sh up` builds the network, the command in the folder's README runs the experiment, and `testbed.sh down` removes the network.
