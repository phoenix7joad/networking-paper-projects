Mean ± standard deviation over 5 training seeds. Train: 2440 benign flows from capture A. Test: capture B, at most 300 flows per attack.

## Test flows

| attack       |   flows |
|:-------------|--------:|
| benign       |    3433 |
| connect_scan |     300 |
| http_flood   |     300 |
| icmp_flood   |     300 |
| syn_flood    |     300 |
| syn_scan     |     300 |
| udp_flood    |     300 |
| slowloris    |     269 |

## Overall

| model                               | macro_f1      | false_positive_rate   |
|:------------------------------------|:--------------|:----------------------|
| IForest                             | 0.895 ± 0.014 | 0.105 ± 0.025         |
| Autoencoders                        | 0.939 ± 0.000 | 0.002 ± 0.001         |
| Forest, random splits, AE labels    | 0.915 ± 0.029 | 0.018 ± 0.022         |
| Forest, AE-guided splits, AE labels | 0.918 ± 0.026 | 0.015 ± 0.016         |

## Macro F1 per attack (benign test flows plus that attack), mean over seeds

| attack       |   IForest |   Autoencoders |   Forest, random splits, AE labels |   Forest, AE-guided splits, AE labels |
|:-------------|----------:|---------------:|-----------------------------------:|--------------------------------------:|
| connect_scan |     0.787 |          0.995 |                              0.952 |                                 0.959 |
| http_flood   |     0.604 |          0.479 |                              0.474 |                                 0.488 |
| icmp_flood   |     0.787 |          0.995 |                              0.952 |                                 0.959 |
| slowloris    |     0.774 |          0.993 |                              0.947 |                                 0.955 |
| syn_flood    |     0.787 |          0.995 |                              0.952 |                                 0.959 |
| syn_scan     |     0.787 |          0.995 |                              0.952 |                                 0.959 |
| udp_flood    |     0.783 |          0.995 |                              0.853 |                                 0.856 |

## Recall per attack (share of that attack's flows flagged), mean over seeds

| attack       |   IForest |   Autoencoders |   Forest, random splits, AE labels |   Forest, AE-guided splits, AE labels |
|:-------------|----------:|---------------:|-----------------------------------:|--------------------------------------:|
| connect_scan |     1     |          1     |                              1     |                                 1     |
| http_flood   |     0.383 |          0     |                              0     |                                 0.018 |
| icmp_flood   |     1     |          1     |                              1     |                                 1     |
| slowloris    |     1     |          0.993 |                              0.996 |                                 1     |
| syn_flood    |     1     |          1     |                              1     |                                 1     |
| syn_scan     |     1     |          1     |                              1     |                                 1     |
| udp_flood    |     0.983 |          1     |                              0.8   |                                 0.8   |

## Forests as switch tables, mean over seeds

|                                  |   Forest, random splits, AE labels |   Forest, AE-guided splits, AE labels |
|:---------------------------------|-----------------------------------:|--------------------------------------:|
| leaves                           |                         837        |                             729.8     |
| vote_threshold                   |                           0.11     |                               0.2     |
| switch_agrees_with_model         |                           1        |                               1       |
| feature_table_entries_range      |                         506.6      |                             173.2     |
| feature_table_entries_tcam       |                        2733        |                            1077       |
| model_table_entries              |                         370.8      |                              72.8     |
| model_table_tcam_binary_codes    |                           7.32e+09 |                               1.5e+06 |
| model_key_bits_binary_codes      |                          80.8      |                              56.6     |
| model_key_bits_thermometer_codes |                         490.6      |                             157.2     |
