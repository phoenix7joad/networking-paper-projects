"""Trains every detector, picks thresholds, scores them on a separate capture, and converts the
labelled forests into switch tables.

    python -m switchforest.evaluate --train data/capA --test data/capB --out results

Capture A gives the training flows (the first 70% of its benign flows, in time order) and the
validation flows (the remaining benign flows and all of its attacks). Thresholds are chosen on
validation. Capture B is recorded separately, with a different random seed for the benign
traffic, and is used only for the test scores.
"""
import argparse
import json
import os
import time

import numpy as np
import pandas as pd
from sklearn.metrics import f1_score

from .features import FEATURES
from .models import AEEnsemble, IForest, LabelledForest, to_z
from .rules import build

CAP_PER_ATTACK = 300


def load(capture_dir):
    return pd.read_csv(os.path.join(capture_dir, "flows.csv"))


def cap_attacks(df, n, seed):
    parts = [g.sample(min(len(g), n), random_state=seed) for _, g in df[df.label == 1].groupby("attack")]
    return pd.concat([df[df.label == 0]] + parts, ignore_index=True)


def macro_f1(y, pred):
    return f1_score(y, pred, average="macro")


def best_threshold(y, score, candidates):
    """Threshold from `candidates` with the highest macro F1; score >= threshold means attack."""
    f1s = [macro_f1(y, (score >= c).astype(int)) for c in candidates]
    i = int(np.argmax(f1s))
    return candidates[i], f1s[i]


def run_once(train, val, test, trees, seed):
    Ztr, Zva, Zte = (to_z(d[FEATURES].values) for d in (train, val, test))
    yva = val.label.values
    preds, info = {}, {}

    t = time.time()
    ifo = IForest(n_trees=50, seed=seed).fit(Ztr)
    s_va = ifo.score(Zva)
    thr, f = best_threshold(yva, s_va, list(np.quantile(s_va, np.linspace(0.3, 0.995, 120))))
    preds["IForest"] = (ifo.score(Zte) >= thr).astype(int)
    info["IForest"] = {"val_macro_f1": f, "train_seconds": time.time() - t}

    t = time.time()
    ae = AEEnsemble(seed=seed).fit(Ztr)
    best = None
    for pct in [90, 95, 97, 98, 99, 99.5, 99.9]:
        ae.set_percentile(pct)
        f = macro_f1(yva, ae.label(Zva))
        if best is None or f > best[1]:
            best = (pct, f)
    ae.set_percentile(best[0])
    preds["Autoencoders"] = ae.label(Zte)
    info["Autoencoders"] = {"val_macro_f1": best[1], "percentile": best[0], "train_seconds": time.time() - t}

    for name, guided in [(RANDOM, False), (GUIDED, True)]:
        t = time.time()
        lf = LabelledForest(ae, n_trees=trees, guided=guided, seed=seed).fit(Ztr)
        cands = [k / trees for k in range(1, trees + 1)]
        thr, f = best_threshold(yva, lf.votes(Zva), cands)
        v_te = lf.votes(Zte)
        preds[name] = (v_te >= thr).astype(int)
        st = build(lf, FEATURES)
        sw = st.votes(test[FEATURES].values)
        info[name] = {"val_macro_f1": f, "vote_threshold": thr, "train_seconds": time.time() - t,
                      "leaves": sum(1 for _ in lf.leaves()),
                      "switch_agrees_with_model": float(((sw >= thr) == (v_te >= thr)).mean()),
                      **st.cost()}
    return preds, info


RANDOM = "Forest, random splits, AE labels"
GUIDED = "Forest, AE-guided splits, AE labels"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--train", default="data/capA")
    p.add_argument("--test", default="data/capB")
    p.add_argument("--out", default="results")
    p.add_argument("--trees", type=int, default=20)
    p.add_argument("--seeds", type=int, default=5, help="each model is trained this many times with different seeds")
    a = p.parse_args()
    os.makedirs(a.out, exist_ok=True)

    A = load(a.train)
    ben = A[A.label == 0].sort_values("t_first")
    n_tr = int(0.7 * len(ben))
    train = ben.iloc[:n_tr]
    val = cap_attacks(pd.concat([ben.iloc[n_tr:], A[A.label == 1]]), CAP_PER_ATTACK, 0)
    test = cap_attacks(load(a.test), CAP_PER_ATTACK, 0)
    yte = test.label.values
    print(f"train {len(train)} benign flows; validation {len(val)} flows; test {len(test)} flows")

    overall, per, infos = [], [], []
    ben_te = yte == 0
    for seed in range(a.seeds):
        preds, info = run_once(train, val, test, a.trees, seed)
        for name, pred in preds.items():
            overall.append({"seed": seed, "model": name, "macro_f1": macro_f1(yte, pred),
                            "false_positive_rate": pred[ben_te].mean()})
            for atk in sorted(test[test.label == 1].attack.unique()):
                m = ben_te | (test.attack.values == atk)
                # As in iGuard, each attack is also scored on its own: benign test flows plus that attack.
                per.append({"seed": seed, "attack": atk, "model": name,
                            "recall": pred[test.attack.values == atk].mean(), "macro_f1": macro_f1(yte[m], pred[m])})
        for name, d in info.items():
            infos.append({"seed": seed, "model": name, **d})
        print(f"seed {seed} done")
    overall, per, infos = pd.DataFrame(overall), pd.DataFrame(per), pd.DataFrame(infos)
    overall.to_csv(os.path.join(a.out, "overall_by_seed.csv"), index=False)
    per.to_csv(os.path.join(a.out, "per_attack_by_seed.csv"), index=False)
    infos.to_csv(os.path.join(a.out, "models_by_seed.csv"), index=False)

    def ms(x):
        return f"{x.mean():.3f} ± {x.std():.3f}"

    order = ["IForest", "Autoencoders", RANDOM, GUIDED]
    o = overall.groupby("model").agg(macro_f1=("macro_f1", ms), false_positive_rate=("false_positive_rate", ms)).loc[order]
    pf = per.groupby(["attack", "model"]).macro_f1.mean().unstack()[order]
    pr = per.groupby(["attack", "model"]).recall.mean().unstack()[order]
    cols = ["leaves", "vote_threshold", "switch_agrees_with_model", "feature_table_entries_range",
            "feature_table_entries_tcam", "model_table_entries", "model_table_tcam_binary_codes",
            "model_key_bits_binary_codes", "model_key_bits_thermometer_codes"]
    sw = infos[infos.model.isin([RANDOM, GUIDED])].groupby("model")[cols].mean().T[[RANDOM, GUIDED]]
    with open(os.path.join(a.out, "summary.md"), "w") as f:
        f.write(f"Mean ± standard deviation over {a.seeds} training seeds. Train: {len(train)} benign flows "
                f"from capture A. Test: capture B, at most {CAP_PER_ATTACK} flows per attack.\n\n")
        f.write("## Test flows\n\n" + test.attack.value_counts().rename("flows").to_frame().to_markdown() + "\n\n")
        f.write("## Overall\n\n" + o.to_markdown() + "\n\n")
        f.write("## Macro F1 per attack (benign test flows plus that attack), mean over seeds\n\n" + pf.round(3).to_markdown() + "\n\n")
        f.write("## Recall per attack (share of that attack's flows flagged), mean over seeds\n\n" + pr.round(3).to_markdown() + "\n\n")
        f.write("## Forests as switch tables, mean over seeds\n\n" + sw.to_markdown(floatfmt=".4g") + "\n")
    print(open(os.path.join(a.out, "summary.md")).read())


if __name__ == "__main__":
    main()
