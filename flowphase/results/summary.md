training packets 437,948, test packets 435,520
packet-level only (decide on packet 1): macro F1 0.921, flows 54,645
flow-level at packet 8, unlimited memory: macro F1 0.968, mean packets to decide 4.68

macro F1 by flow-table size and policy (best K, depth and tau for each):
|   slots |   keep |   overwrite |   priority |
|--------:|-------:|------------:|-----------:|
|      16 |  0.97  |       0.964 |      0.965 |
|      64 |  0.981 |       0.979 |      0.979 |
|     256 |  0.984 |       0.983 |      0.983 |
|    1024 |  0.984 |       0.984 |      0.984 |

macro F1 by flow-table size and policy, K=8 and no early decisions (tau above 1):
|   slots |   keep |   overwrite |   priority |
|--------:|-------:|------------:|-----------:|
|      16 |  0.85  |       0.935 |      0.936 |
|      64 |  0.897 |       0.967 |      0.968 |
|     256 |  0.938 |       0.971 |      0.972 |
|    1024 |  0.958 |       0.968 |      0.969 |

flows refused a slot or pushed out of one, same settings:
|   slots |   keep |   overwrite |   priority |
|--------:|-------:|------------:|-----------:|
|      16 |  44583 |       31890 |      32289 |
|      64 |  35528 |       28507 |      28119 |
|     256 |  26521 |       26600 |      24169 |
|    1024 |  17054 |       18556 |      16539 |

macro F1 and mean packets to decide by K and tau, with 64 slots and the priority policy:
|           |   macro_f1 |   mean_pkts |
|:----------|-----------:|------------:|
| (2, 0.9)  |      0.877 |       1.475 |
| (2, 0.99) |      0.877 |       1.475 |
| (2, 1.01) |      0.873 |       1.776 |
| (4, 0.9)  |      0.979 |       2.426 |
| (4, 0.99) |      0.979 |       2.428 |
| (4, 1.01) |      0.92  |       2.749 |
| (8, 0.9)  |      0.968 |       4.272 |
| (8, 0.99) |      0.968 |       4.272 |
| (8, 1.01) |      0.968 |       4.685 |

profiler's choice within 64 kB: K=4, depth=10, slots=1024, policy=keep, tau=0.9, memory 56 kB, macro F1 0.984, mean packets to decide 2.43

share of each class's flows classified correctly with that choice:
| class        |   flows |   correct |
|:-------------|--------:|----------:|
| benign       |    3451 |     0.932 |
| connect_scan |    4000 |     1     |
| http_flood   |   24598 |     0.98  |
| icmp_flood   |    6107 |     1     |
| slowloris    |     268 |     1     |
| syn_flood    |    6127 |     1     |
| syn_scan     |    4000 |     1     |
| udp_flood    |    6094 |     1     |
