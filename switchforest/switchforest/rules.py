"""Turns a LabelledForest into match-action tables of the kind a programmable switch holds, and
runs those tables on integer features to check that they give the same answers as the model.

The layout follows the "feature table plus model table" design used by in-network ML systems
such as NetBeacon. It has two stages.

1. One feature table per feature maps the raw integer value to a small code, the number of
   the interval between the forest's split points that the value falls into.
2. One model table per tree matches the codes of all features and gives that tree's vote.
   Only benign leaves are stored (a whitelist), and a flow that matches none of them gets an
   attack vote, which is iGuard's whitelist idea.

The switch adds up the votes and flags the flow when at least k trees vote attack.

How the codes are written decides how many TCAM entries the model table needs. With binary
codes (interval 5 written as 101), a leaf that covers codes 1 to 6 of one feature needs four
prefix entries, and a leaf's entries multiply across features, so the count can explode.
With thermometer codes, interval k is written as k ones followed by zeros (with 4 intervals,
interval 2 is 110). Any run of consecutive intervals a..b is then one ternary pattern: bits
before a must be 1, bits from b on must be 0, the rest are "don't care". Each leaf becomes
exactly one TCAM entry, and the price is a wider key, one bit per split point instead of
log2 of the number of intervals.

A switch matches ranges either with a range match kind, where the hardware supports it, or with
ternary (TCAM) entries. A range has to be split into prefixes for TCAM, for example the
range 1 to 6 in 3 bits is 001, 01*, 10*, 110, which is four entries, so both counts are reported.
"""
import math

import numpy as np


def prefixes_for_range(a, b, width):
    """Number of ternary prefix entries needed to cover the integers a..b in `width` bits."""
    count = 0
    while a <= b:
        size = a & -a if a else 1 << width      # largest aligned block starting at a
        while size > b - a + 1:
            size >>= 1
        count += 1
        a += size
    return count


def z_cut_to_int(t):
    """A split 'z < t' with z = log(1 + x) is the same as 'x < c' for integer x, with c = ceil(e^t - 1)."""
    return int(math.ceil(math.expm1(t)))


class SwitchTables:
    def __init__(self, forest, feature_names, width=32):
        self.names, self.width = feature_names, width
        nf = len(feature_names)
        cuts = [set() for _ in range(nf)]
        for t in forest.trees:
            stack = [t]
            while stack:
                n = stack.pop()
                if n.label is None:
                    cuts[n.feat].add(z_cut_to_int(n.thr))
                    stack += [n.left, n.right]
        self.cuts = [np.array(sorted(c), dtype=np.int64) for c in cuts]
        self.n_codes = [len(c) + 1 for c in self.cuts]
        # Each benign leaf becomes one whitelist entry: an inclusive code range per feature.
        self.n_trees = len(forest.trees)
        self.white = [[] for _ in range(self.n_trees)]
        for ti, lo, hi, label in forest.leaves():
            if label == 1:
                continue
            box = []
            for f in range(nf):
                lo_c = self.code_of_cut(f, lo[f], is_low=True)
                hi_c = self.code_of_cut(f, hi[f], is_low=False)
                box.append((lo_c, hi_c))
            self.white[ti].append(box)

    def code_of_cut(self, f, z_bound, is_low):
        """Code range covered by a leaf bound. The root box edges map to the first or last code."""
        c = self.cuts[f]
        if is_low:
            if z_bound <= 0:
                return 0
            return int(np.searchsorted(c, z_cut_to_int(z_bound), side="right"))
        if z_bound >= self._root_hi(f):
            return self.n_codes[f] - 1
        return int(np.searchsorted(c, z_cut_to_int(z_bound), side="right")) - 1

    def _root_hi(self, f):
        return getattr(self, "_hi0", None)[f]

    def codes(self, X):
        X = np.asarray(X, dtype=np.int64)
        return np.stack([np.searchsorted(self.cuts[f], X[:, f], side="right") for f in range(X.shape[1])], axis=1)

    def votes(self, X):
        C = self.codes(X)
        v = np.zeros(len(X))
        for boxes in self.white:
            benign = np.zeros(len(X), bool)
            for box in boxes:
                m = np.ones(len(X), bool)
                for f, (a, b) in enumerate(box):
                    m &= (C[:, f] >= a) & (C[:, f] <= b)
                benign |= m
            v += ~benign
        return v / self.n_trees

    def cost(self):
        feat_range = sum(self.n_codes)
        feat_tcam = 0
        for f, c in enumerate(self.cuts):
            edges = [0] + list(c) + [(1 << self.width)]
            feat_tcam += sum(prefixes_for_range(max(a, 0), min(b, (1 << self.width)) - 1, self.width)
                             for a, b in zip(edges, edges[1:]) if b > a)
        model_entries = sum(len(w) for w in self.white)
        model_tcam = 0
        for boxes in self.white:
            for box in boxes:
                e = 1
                for f, (a, b) in enumerate(box):
                    w = max(1, math.ceil(math.log2(self.n_codes[f])))
                    e *= prefixes_for_range(a, b, w)
                model_tcam += e
        return {"feature_table_entries_range": feat_range, "feature_table_entries_tcam": feat_tcam,
                "model_table_entries": model_entries,
                "model_table_tcam_binary_codes": model_tcam,
                "model_key_bits_binary_codes": sum(max(1, math.ceil(math.log2(n))) for n in self.n_codes),
                "model_key_bits_thermometer_codes": sum(n - 1 for n in self.n_codes)}


def build(forest, feature_names, width=32):
    st = SwitchTables.__new__(SwitchTables)
    st._hi0 = forest.hi0
    SwitchTables.__init__(st, forest, feature_names, width)
    return st
