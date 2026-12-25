# switchforest

This project trains a detector of attack traffic that is small enough to run inside a programmable network switch, and converts it into the switch's match-action tables. It is a simplified version of iGuard (Mittal et al., ACM CoNEXT 2024), from the group of Praveen Tammana at IIT Hyderabad.

## The problem

A network switch forwards packets between machines. A programmable switch, such as one built on Intel's Tofino chip, lets you write its packet handling in the P4 language. It processes every packet at the full speed of its links, so it can stop attack traffic before it reaches any server. The price is that it has only a few megabytes of table memory, it cannot loop, and per packet it can only add, compare, and look values up in tables. A neural network does not fit. A decision tree does, because each split is one comparison, and a whole tree can be written as table entries.

An isolation forest is a set of random trees used to find anomalies. Each tree keeps splitting the training data on a randomly chosen feature at a random value. A point that ends up alone after only a few splits is unusual, so a short path means a likely anomaly. It is trained on normal traffic only, which matters because nobody has labelled examples of tomorrow's attack.

iGuard found that with real traffic, attack flows and normal flows often end up in the same leaves of an isolation forest, so path length alone does not separate them. An autoencoder is a neural network trained to compress its input and rebuild it. Trained only on normal traffic, it rebuilds normal flows well and attack flows badly, so a large rebuild error marks an attack. Autoencoders separate the two classes better but cannot run on a switch. iGuard's idea is to use the autoencoders to shape and label an isolation forest, and then put only the forest on the switch.

## The traffic

Public datasets were not reachable from the machine this was built on, so the traffic was generated on a test network inside one Linux machine.

```
benign client (netns cli) 10.0.0.1  c0 <-> c0h --+
server        (netns srv) 10.0.0.2  s0 <-> s0h --+-- br0 (bridge)
attacker      (netns atk) 10.0.0.3  a0 <-> a0h --+
```

The server runs a web server on port 80 with four files from 1 KB to 1.5 MB, a request-reply service on port 8080, and a UDP echo service on port 5353. The benign client mixes web downloads, request-reply calls on reused connections, small UDP queries and pings, with random waiting times between them. Packets are recorded on c0h for benign traffic and on a0h for attack traffic, so every flow's label is known from which file it came from.

While the benign traffic runs, the attacker runs seven attacks one after the other, each for 25 seconds.

1. A SYN flood sends TCP connection requests (SYN packets) to port 80 from random fake source addresses, using hping3.
2. A SYN scan tries ports 1 to 4000 with half-open connections, using nmap.
3. A connect scan tries ports 1 to 4000 with full connections, using nmap.
4. A UDP flood sends 1,200-byte UDP packets to port 5353, using hping3.
5. An ICMP flood sends 1,000-byte pings from random fake source addresses, using hping3.
6. Slowloris opens 150 web connections and keeps each one open by sending one more header line every 4 seconds, without ever finishing the request.
7. An HTTP flood downloads the small web page again and again on new connections. Each of its flows looks exactly like a benign web download, so a detector that looks at one flow at a time should not catch it. It is included to show that limit.

The whole thing was recorded twice with different random seeds for the benign traffic. Capture A is used for training and for choosing thresholds, and capture B only for the test scores.

## The features

`features.py` groups packets into flows. A flow is all packets with the same protocol and the same two address-and-port endpoints, in either direction, and it ends after 5 seconds with no packets. A switch has to decide early and can keep only a few counters per flow, so the features are computed over the first 8 packets.

The 16 features are the number of packets, packets from the side that opened the flow, packets from the other side, total bytes, smallest, largest and mean packet length, smallest and largest gap between packets, duration, counts of the TCP flags SYN, FIN, RST and PSH, the destination port, and the protocol number. All are integers, and all except the mean can be updated per packet with addition, comparison, minimum and maximum. The mean needs a division, which a switch cannot do per packet. iGuard and AdaFlow (another paper from the same group, on classifying traffic in switches) use it too, and with 8 packets it is a shift by 3 bits.

## The four detectors

All four are trained on benign flows only, on z = log(1 + x) of each feature, because counts and times vary over several orders of magnitude.

1. IForest is scikit-learn's isolation forest with 50 trees. A flow is an attack if its anomaly score is above a threshold.
2. Autoencoders is an ensemble of 5 small autoencoders (16 inputs, hidden layers of 12, 4 and 12 units), each trained on a different bootstrap sample of the training flows. Each autoencoder's threshold is a percentile of its own rebuild error on the training flows, and a flow is an attack if more than half of the autoencoders say so. This is the model that does not fit on a switch.
3. "Forest, random splits, AE labels" has 20 ordinary isolation trees with random splits and the usual height limit, and each leaf is labelled benign or attack by the autoencoders.
4. "Forest, AE-guided splits, AE labels" also has 20 trees, but at each node it tries 10 random splits and keeps the one that best separates what the autoencoders call benign from what they call attack. A node stops splitting when 99% of it has the same autoencoder label, or at depth 14.

The leaf labelling in the last two works like this. Each node of a tree covers a box, which is a lower and an upper bound on every feature. The autoencoders are asked about two groups of points in the box. One group is the training flows that fall in it. The other is 64 points drawn uniformly at random inside the box, which stand in for the empty parts of the box where no training flow lies. Each group gets half the weight. A box that holds a few benign flows but is mostly empty is therefore labelled attack, and only boxes that fit tightly around benign traffic are labelled benign.

For each forest, a flow is flagged when at least k of the 20 trees vote attack. The threshold for each detector (the score threshold, the percentile, or k) is the one with the best macro F1 on the validation flows. Macro F1 is the average of the F1 score of the benign class and the F1 score of the attack class. F1 combines precision (the share of flagged flows that really were attacks) and recall (the share of attacks that were flagged).

This is not iGuard's exact algorithm. iGuard picks its splits and leaf labels from the autoencoders' expected rebuild error and merges neighbouring boxes with the same label, and those details are simplified here.

## Turning a forest into switch tables

`rules.py` writes a forest as two stages of tables, the layout used by earlier in-network ML systems, for example NetBeacon (USENIX Security 2023).

1. For each feature, a feature table maps the raw value to a code, the number of the interval between the forest's split points on that feature that the value falls into. A split "z < t" becomes "x < c" on the raw integer, with c = ceil(e^t − 1).
2. For each tree, a model table matches the codes of all 16 features. Only the benign leaves are stored, as a whitelist, and a flow that matches no entry gets an attack vote. This whitelist idea is from iGuard.

A switch matches ranges either with a range match kind, where the hardware has one, or with ternary entries in TCAM memory, where each entry is a bit pattern with "don't care" bits. A range has to be split into such patterns. For example, the values 1 to 6 in 3 bits need four entries, 001, 01*, 10* and 110. A leaf covers one range per feature, so with binary codes the number of entries for a leaf is the product over all 16 features, which explodes. With thermometer codes, interval k is written as k ones followed by zeros, and any run of consecutive intervals is then a single pattern, so each leaf is exactly one entry, at the cost of a key with one bit per split point.

`SwitchTables.votes` classifies flows using only these integer tables. On every test flow and every seed it gave the same answer as the trained forest, so the conversion loses nothing.

## Results

Each detector was trained 5 times with different random seeds. The test set is all 3,433 benign flows of capture B plus at most 300 flows of each attack (slowloris has 269). The numbers are mean ± standard deviation over the seeds.

| Detector | Macro F1 | Share of benign flows flagged |
|---|---|---|
| IForest | 0.895 ± 0.014 | 10.5% ± 2.5% |
| Autoencoders | 0.939 ± 0.000 | 0.2% ± 0.1% |
| Forest, random splits, AE labels | 0.915 ± 0.029 | 1.8% ± 2.2% |
| Forest, AE-guided splits, AE labels | 0.918 ± 0.026 | 1.5% ± 1.6% |

The share of each attack's flows that was flagged, averaged over the seeds, was as follows.

| Attack | IForest | Autoencoders | Random splits | AE-guided splits |
|---|---|---|---|---|
| SYN flood | 100% | 100% | 100% | 100% |
| SYN scan | 100% | 100% | 100% | 100% |
| Connect scan | 100% | 100% | 100% | 100% |
| ICMP flood | 100% | 100% | 100% | 100% |
| Slowloris | 100% | 99.3% | 99.6% | 100% |
| UDP flood | 98.3% | 100% | 80% | 80% |
| HTTP flood | 38.3% | 0% | 0% | 1.8% |

The size of the switch tables, averaged over the seeds, was as follows.

| | Random splits | AE-guided splits |
|---|---|---|
| Leaves in all 20 trees | 837 | 730 |
| Feature table entries, range match | 507 | 173 |
| Feature table entries, TCAM with 32-bit values | 2,733 | 1,077 |
| Model table entries (benign leaves) | 371 | 73 |
| Model table TCAM entries with binary codes | 7.3 billion | 1.5 million |
| Model table key with thermometer codes | 491 bits | 157 bits |

Labelling the forest's leaves with the autoencoders brings the forest close to the autoencoders, and it cuts the share of benign flows flagged from about 10% for the plain isolation forest to under 2%. This agrees with iGuard's main claim.

Guiding the splits with the autoencoders did not improve accuracy in this data, since 0.918 and 0.915 are well within one standard deviation of each other. What it changed was the size. The guided forest needs 5 times fewer whitelist entries and 3 times fewer feature-table entries, because its splits are placed where they separate the classes instead of at random.

The forests miss 20% of the UDP flood's flows, which the autoencoders catch. The HTTP flood is missed by everything except the plain isolation forest, which catches 38% of it only because it also flags about 10% of benign flows. This is the expected result, since each HTTP flood flow is a copy of a benign download.

## Limitations

1. The traffic is generated, and most of the attacks are easy to tell apart from benign traffic. A SYN flood flow is one 40-byte packet, which no benign flow looks like. Results on a public dataset such as CIC-IDS2017 would be lower and more useful.
2. Thresholds are chosen on validation flows that include the same kinds of attack as the test. A real deployment would meet attacks it had never seen.
3. The tables are checked in a Python model of a switch, not on BMv2 (the P4 software switch) or on Tofino hardware.
4. On a real switch, the flow counters live in register arrays indexed by a hash of the flow's addresses, and two flows can collide in the same slot. This is not modelled here, and AdaFlow is about exactly that problem.

## Running it

It needs Linux with root, Python 3 with numpy, pandas, scikit-learn and tabulate, and the tools hping3, nmap, tcpdump and iproute2.

```
sudo ./testbed.sh up
sudo python3 -m switchforest.capture --out data/capA --seed 1     # about 4.5 minutes
sudo python3 -m switchforest.capture --out data/capB --seed 2
sudo ./testbed.sh down
python3 -m switchforest.features data/capA
python3 -m switchforest.features data/capB
python3 -m switchforest.evaluate --out results                    # about 40 seconds
```

The packet captures (about 50 MB each) are not kept in this copy. The flow tables made from them are in `data/capA/flows.csv` and `data/capB/flows.csv`, so the last step can be run without capturing again.
