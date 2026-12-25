"""The anomaly detectors compared in this project.

All of them are trained on benign flows only, because in practice nobody has labelled examples
of tomorrow's attack. Attack flows are used only to choose a threshold (validation) and to
score the result (test).

1. IForest: scikit-learn's isolation forest. A flow is an attack if its anomaly score is high.
2. AEEnsemble: several small autoencoders. A flow is an attack if most of them rebuild it badly.
   This is the accurate but slow model that cannot run on a switch.
3. LabelledForest: isolation trees whose leaves are labelled by the autoencoder ensemble.
   With guided=False the tree shapes are ordinary random isolation trees. With guided=True each
   node keeps splitting, choosing among random candidate splits the one that best separates
   points the autoencoders call benign from points they call attacks. This is our simplified
   version of iGuard's idea of letting the autoencoders shape the forest.

All models work on z = log(1 + x) of the integer features, because packet counts, byte counts
and times vary over several orders of magnitude.
"""
import math

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler


def to_z(X):
    return np.log1p(np.asarray(X, dtype=float))


class IForest:
    def __init__(self, n_trees=50, max_samples=256, seed=0):
        self.m = IsolationForest(n_estimators=n_trees, max_samples=max_samples, random_state=seed)

    def fit(self, Z):
        self.m.fit(Z)
        return self

    def score(self, Z):
        return -self.m.score_samples(Z)          # higher means more anomalous


class AEEnsemble:
    def __init__(self, n_models=5, hidden=(12, 4, 12), seed=0):
        self.n_models, self.hidden, self.seed = n_models, hidden, seed

    def fit(self, Z):
        self.scaler = StandardScaler().fit(Z)
        S = self.scaler.transform(Z)
        rng = np.random.default_rng(self.seed)
        self.models = []
        for i in range(self.n_models):
            idx = rng.choice(len(S), len(S), replace=True)       # each one sees a bootstrap sample
            m = MLPRegressor(hidden_layer_sizes=self.hidden, max_iter=400, random_state=self.seed + i)
            m.fit(S[idx], S[idx])
            self.models.append(m)
        self.train_err = self.errors(Z)
        return self

    def errors(self, Z):
        S = self.scaler.transform(Z)
        return np.stack([np.sqrt(((m.predict(S) - S) ** 2).mean(axis=1)) for m in self.models], axis=1)

    def set_percentile(self, pct):
        # Each autoencoder's threshold is this percentile of its own error on the training flows.
        self.thr = np.percentile(self.train_err, pct, axis=0)

    def votes(self, Z):
        return (self.errors(Z) > self.thr).mean(axis=1)      # share of autoencoders that say "attack"

    def label(self, Z):
        return (self.votes(Z) > 0.5).astype(int)


class Node:
    __slots__ = ("feat", "thr", "left", "right", "label", "lo", "hi")

    def __init__(self, lo, hi):
        self.feat = self.thr = self.left = self.right = self.label = None
        self.lo, self.hi = lo, hi


class LabelledForest:
    """Isolation trees whose leaves carry a benign (0) or attack (1) label.

    Every node has a box: a lower and upper bound on each feature. To label a node, the
    autoencoders are asked about two groups of points: the training flows that fall in the box,
    and `n_samples` points drawn uniformly inside the box. Uniform points cover the parts of
    the box where no training flow lies. Each group gets half of the weight, so a box that
    holds a few benign flows inside a mostly empty region is not called benign as a whole.
    """

    def __init__(self, ae, n_trees=20, max_samples=256, guided=True, max_depth=14, n_samples=64,
                 n_candidates=10, tau=0.01, seed=0):
        self.ae, self.n_trees, self.psi = ae, n_trees, max_samples
        self.guided, self.max_depth, self.n_samples = guided, max_depth, n_samples
        self.n_candidates, self.tau = n_candidates, tau
        self.rng = np.random.default_rng(seed)

    # -- helpers
    def _weighted(self, pts_lab, smp_lab):
        """Weighted share of attack labels, with each group counting for half."""
        parts = [g.mean() for g in (pts_lab, smp_lab) if len(g)]
        return float(np.mean(parts)) if parts else 1.0

    def _gini(self, p):
        return 2 * p * (1 - p)

    def fit(self, Z):
        self.lo0 = np.zeros(Z.shape[1])
        self.hi0 = Z.max(axis=0) * 1.5 + 1.0       # the box of the root node, in z units
        self.trees = []
        for _ in range(self.n_trees):
            idx = self.rng.choice(len(Z), min(self.psi, len(Z)), replace=False)
            self.trees.append(self._grow(Z[idx], self.lo0.copy(), self.hi0.copy(), 0))
        return self

    def _grow(self, P, lo, hi, depth):
        node = Node(lo, hi)
        S = self.rng.uniform(lo, hi, size=(self.n_samples, len(lo)))
        pl = self.ae.label(P) if len(P) else np.zeros(0)
        sl = self.ae.label(S)
        p_attack = self._weighted(pl, sl)
        limit = self.max_depth if self.guided else math.ceil(math.log2(max(self.psi, 2)))
        pure = min(p_attack, 1 - p_attack) < self.tau
        if depth >= limit or (self.guided and pure) or (not self.guided and len(P) <= 1):
            node.label = int(p_attack > 0.5)
            return node
        node.feat, node.thr = self._choose_split(P, pl, S, sl, lo, hi)
        if node.feat is None:
            node.label = int(p_attack > 0.5)
            return node
        f, t = node.feat, node.thr
        hl, lh = hi.copy(), lo.copy()
        hl[f], lh[f] = t, t
        node.left = self._grow(P[P[:, f] < t], lo, hl, depth + 1)
        node.right = self._grow(P[P[:, f] >= t], lh, hi, depth + 1)
        return node

    def _random_split(self, P, lo, hi):
        f = self.rng.integers(len(lo))
        a, b = (P[:, f].min(), P[:, f].max()) if len(P) >= 2 and P[:, f].min() < P[:, f].max() else (lo[f], hi[f])
        if b - a < 1e-6:
            return None, None
        return f, self.rng.uniform(a, b)

    def _choose_split(self, P, pl, S, sl, lo, hi):
        if not self.guided:
            return self._random_split(P, lo, hi)
        best, best_cost = (None, None), None
        for _ in range(self.n_candidates):
            f, t = self._random_split(P, lo, hi)
            if f is None:
                continue
            cost = 0.0
            lp, ls = P[:, f] < t, S[:, f] < t
            for mp, ms in ((lp, ls), (~lp, ~ls)):
                w = 0.5 * (mp.mean() if len(P) else 0) + 0.5 * ms.mean()
                cost += w * self._gini(self._weighted(pl[mp], sl[ms]))
            if best_cost is None or cost < best_cost:
                best, best_cost = (f, t), cost
        return best

    # -- prediction
    def _leaf_labels(self, node, Z, out, idx):
        if node.label is not None:
            out[idx] = node.label
            return
        m = Z[idx, node.feat] < node.thr
        self._leaf_labels(node.left, Z, out, idx[m])
        self._leaf_labels(node.right, Z, out, idx[~m])

    def votes(self, Z):
        v = np.zeros(len(Z))
        for t in self.trees:
            out = np.zeros(len(Z))
            self._leaf_labels(t, Z, out, np.arange(len(Z)))
            v += out
        return v / len(self.trees)          # share of trees that say "attack"

    def leaves(self, node=None):
        """Yields (lo, hi, label) for every leaf of every tree, as boxes in z units."""
        stack = [(t, i) for i, t in enumerate(self.trees)] if node is None else [(node, 0)]
        while stack:
            n, i = stack.pop()
            if n.label is not None:
                yield i, n.lo, n.hi, n.label
            else:
                stack += [(n.left, i), (n.right, i)]
