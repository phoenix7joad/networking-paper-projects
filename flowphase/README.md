# flowphase

This project classifies traffic from the first few packets of each flow, with one decision tree that uses packet-level facts first and flow-level counters later, and models the small flow table of a programmable switch in which flows collide. It is a small version of AdaFlow (efficient in-network traffic classification using programmable switches), from the group of Praveen Tammana at IIT Hyderabad.

## The traffic

The packets were recorded with the switchforest project's testbed and capture script (`switchforest/capture.py`), twice, with different random seeds for the benign traffic. Each recording has a benign client (web downloads, request-reply calls, UDP queries and pings) and an attacker running seven attacks for 25 seconds each (SYN flood, SYN scan, connect scan, UDP flood, ICMP flood, Slowloris and HTTP flood). `flowphase/packets.py` turns each recording into one labelled, time-ordered list of packets, in `data/capA.csv.gz` (training, 437,948 packets) and `data/capB.csv.gz` (test, 435,520 packets in 54,645 flows).

## How it works

1. Each packet gives 5 packet-level (PL) features (length, protocol, TCP flags, service port, direction). Each flow that holds a slot in the flow table gets 11 flow-level (FL) counters.
2. One decision tree is trained on phase-1 rows (packets 1 to K−1, FL features set to −1) and phase-2 rows (packet K, with the counters of the first K packets).
3. In phase 1, a flow whose packet lands in a leaf with confidence at least τ is decided at once and frees its slot. Otherwise it is decided at packet K.
4. The flow table has S slots, chosen by CRC-32 of the flow key. On a collision, one of three policies applies (overwrite, keep, or priority, where the flow that looks more like an attack keeps the slot).
5. A profiler tries 108 combinations of K, τ, S and policy and keeps the most accurate one within 64 kB.

## Results

From `python3 -m flowphase.evaluate --out results` (about 5 minutes). The score is the macro F1 over the 8 classes.

| Model | Macro F1 | Mean packets before deciding |
|---|---|---|
| PL only, decide on packet 1 | 0.921 | 1 |
| FL at packet 8, unlimited memory, no early decisions | 0.968 | 4.68 |
| Two phases, K = 4, τ = 0.9, 1,024 slots of 56 bytes (the profiler's choice) | 0.984 | 2.43 |

With early decisions turned off and K = 8, the collision policy matters.

| Slots | Keep | Overwrite | Priority |
|---|---|---|---|
| 16 | 0.850 | 0.935 | 0.936 |
| 64 | 0.897 | 0.967 | 0.968 |
| 256 | 0.938 | 0.971 | 0.972 |
| 1,024 | 0.958 | 0.968 | 0.969 |

The two-phase model beat both single-phase models and decided after 2.4 packets on average. Keeping old flows in their slots was clearly worst, because SYN flood flows from fake addresses filled the table. The priority policy was only 0.001 better than overwrite, because in this traffic the attack flows rarely need counters. With early decisions on, even 16 slots reached 0.970, because decided flows free their slots at once. Every remaining mistake on benign flows was a download of the same small page that the HTTP flood fetches.

## Limitations

1. The traffic is generated, and most attacks are easy to recognise from a single packet. A public dataset with real applications would need the flow counters far more.
2. The priority policy is a simplified version of PrioritySketch, not the paper's algorithm.
3. The tree runs in Python. The tables a switch would need for it are not generated here, although switchforest's `rules.py` shows how a tree becomes match-action tables.
4. Packets are recorded on virtual interfaces, where Linux passes TCP segments of up to 64 kB before splitting them, so some recorded lengths are larger than any packet on a real wire.

## Running it

It needs Python 3 with numpy, pandas, scikit-learn and tabulate. The labelled packets are included, so the recording step is only needed for new traffic. Recording needs Linux with root and the tools listed in the switchforest README.

```
# optional, to record new traffic (inside the switchforest folder, about 9 minutes)
sudo ./testbed.sh up
sudo python3 -m switchforest.capture --out data/capA --seed 1
sudo python3 -m switchforest.capture --out data/capB --seed 2
sudo ./testbed.sh down
# then, inside this folder
python3 -m flowphase.packets ../switchforest/data/capA
python3 -m flowphase.packets ../switchforest/data/capB

python3 -m flowphase.evaluate --out results
```
