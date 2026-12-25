"""Trains on capture A, replays capture B through the switch model, and runs a small profiler
that tries several settings and keeps the best one that fits a memory budget.

    python3 -m flowphase.evaluate --out results
"""
import argparse
import itertools
import os

import numpy as np
import pandas as pd
from sklearn.metrics import f1_score, recall_score

from . import model as M


def score(pred, true):
    return f1_score(true, pred, average="macro")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--train", default="data/capA.csv.gz")
    p.add_argument("--test", default="data/capB.csv.gz")
    p.add_argument("--out", default="results")
    p.add_argument("--budget-kb", type=float, default=64)
    a = p.parse_args()
    os.makedirs(a.out, exist_ok=True)
    tr, te = pd.read_csv(a.train), pd.read_csv(a.test)
    lines = []

    def log(s=""):
        print(s, flush=True)
        lines.append(s)

    log(f"training packets {len(tr):,}, test packets {len(te):,}")
    trees = {}
    rows = []
    for K, depth in itertools.product([2, 4, 8], [10]):
        trees[K, depth] = M.train(tr, K, depth)
    # 1. The two single-phase extremes, with unlimited memory.
    big = 1 << 22
    pr, tt, at, lost = M.replay(te, trees[8, 10], 8, big, "keep", tau=0.0)
    log(f"packet-level only (decide on packet 1): macro F1 {score(pr, tt):.3f}, flows {len(tt):,}")
    pr, tt, at, lost = M.replay(te, trees[8, 10], 8, big, "keep", tau=1.01)
    log(f"flow-level at packet 8, unlimited memory: macro F1 {score(pr, tt):.3f}, mean packets to decide {at.mean():.2f}")
    # 2. The profiler's grid.
    for (K, depth), slots, policy, tau in itertools.product(trees, [16, 64, 256, 1024], ["overwrite", "keep", "priority"],
                                                            [0.9, 0.99, 1.01]):
        pr, tt, at, lost = M.replay(te, trees[K, depth], K, slots, policy, tau)
        rows.append({"K": K, "depth": depth, "slots": slots, "policy": policy, "tau": tau,
                     "memory_kb": slots * M.SLOT_BITS / 8 / 1024, "macro_f1": score(pr, tt),
                     "mean_pkts": at.mean(), "flows_lost_counters": lost,
                     "leaves": trees[K, depth].get_n_leaves()})
    g = pd.DataFrame(rows)
    g.to_csv(os.path.join(a.out, "grid.csv"), index=False)
    log("\nmacro F1 by flow-table size and policy (best K, depth and tau for each):")
    t = g.groupby(["slots", "policy"]).macro_f1.max().unstack().round(3)
    log(t.to_markdown())
    log("\nmacro F1 by flow-table size and policy, K=8 and no early decisions (tau above 1):")
    t = g[(g.K == 8) & (g.tau > 1)].set_index(["slots", "policy"]).macro_f1.unstack().round(3)
    log(t.to_markdown())
    log("\nflows refused a slot or pushed out of one, same settings:")
    t = g[(g.K == 8) & (g.tau > 1)].set_index(["slots", "policy"]).flows_lost_counters.unstack()
    log(t.to_markdown())
    log("\nmacro F1 and mean packets to decide by K and tau, with 64 slots and the priority policy:")
    t = g[(g.slots == 64) & (g.policy == "priority")].set_index(["K", "tau"])[["macro_f1", "mean_pkts"]].round(3)
    log(t.to_markdown())
    fit = g[g.memory_kb <= a.budget_kb].sort_values(["macro_f1", "memory_kb"], ascending=[False, True])
    best = fit.iloc[0]
    log(f"\nprofiler's choice within {a.budget_kb:g} kB: K={best.K}, depth={best.depth}, slots={best.slots}, "
        f"policy={best.policy}, tau={best.tau}, memory {best.memory_kb:.0f} kB, macro F1 {best.macro_f1:.3f}, "
        f"mean packets to decide {best.mean_pkts:.2f}")
    pr, tt, at, lost = M.replay(te, trees[int(best.K), int(best.depth)], int(best.K), int(best.slots), best.policy, best.tau)
    classes = sorted(set(tt))
    rec = recall_score(tt, pr, labels=classes, average=None)
    log("\nshare of each class's flows classified correctly with that choice:")
    log(pd.DataFrame({"class": classes, "flows": [int((tt == c).sum()) for c in classes],
                      "correct": np.round(rec, 3)}).to_markdown(index=False))
    open(os.path.join(a.out, "summary.md"), "w").write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
