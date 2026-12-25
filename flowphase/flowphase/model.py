"""A small version of AdaFlow: one decision tree that classifies a flow from its first packets,
and a model of the switch's flow table, where flows can collide.

Packet-level (PL) features are read from the packet in hand. Flow-level (FL) features are counters
the switch keeps for each flow, updated with every packet, so they need a slot in the flow table.

The model works in two phases.
  Phase 1, packets 1 to K-1 of a flow: only PL features, and the FL features are set to -1.
  Phase 2, packet K: PL features and the FL features of the first K packets.
One tree is trained on rows of both kinds, with the phase as a feature, so the switch needs one
set of tables. If, in phase 1, the tree's leaf for a packet is at least TAU pure, the flow is
decided right there and its slot (if it has one) is freed. Otherwise the switch waits for packet K.

The flow table has S slots. A flow's slot is hash(flow key) mod S. When a new flow's slot is held
by another flow that has not been decided, a policy says what happens.
  overwrite  the new flow takes the slot and the old flow's counters are lost
  keep       the old flow keeps the slot and the new flow gets no counters
  priority   the flow that looks more like an attack keeps the slot. A flow's priority is the
             phase-1 tree's probability that it is not benign, from its first packet.
A flow must be decided by its K-th packet. A flow that never gets counters, loses them, or ends
before packet K is decided by its most confident phase-1 prediction.
A slot whose flow has been idle for IDLE_S seconds counts as free.
"""
import zlib

import numpy as np
from sklearn.tree import DecisionTreeClassifier

PL = ["length", "proto", "flags", "port", "dir"]
FL = ["n", "bytes", "min_len", "max_len", "min_iat_us", "max_iat_us", "syn", "fin", "rst", "psh", "fwd"]
IDLE_S = 5.0
SLOT_BITS = 32 + 32 + 32 + 11 * 32       # flow fingerprint, last-seen time, priority, 11 counters


def flow_keys(df):
    """A flow is the same protocol and the same two (address, port) ends, in either direction.
    Returns the key of each packet, whether the packet goes in the flow's first direction, and the
    port of the side that did not start the flow (usually the service port)."""
    a = df.src + ":" + df.sport.astype(str)
    b = df.dst + ":" + df.dport.astype(str)
    lo = np.where(a < b, a, b)
    hi = np.where(a < b, b, a)
    key = df.proto.astype(str) + "|" + lo + "|" + hi
    first = {}
    fwd = np.empty(len(df), dtype=np.int64)
    port = np.empty(len(df), dtype=np.int64)
    for i, (k, s, sp, dp) in enumerate(zip(key, a, df.sport, df.dport)):
        if k not in first:
            first[k] = (s, dp)
        fwd[i] = s == first[k][0]
        port[i] = first[k][1]
    return key.to_numpy(), fwd, port


def pl_matrix(df, fwd, port):
    return np.column_stack([df.length, df.proto, df["flags"], port, fwd]).astype(np.int64)


class Counters:
    __slots__ = ("n", "bytes", "min_len", "max_len", "min_iat", "max_iat", "syn", "fin", "rst", "psh", "fwd", "last")

    def __init__(self):
        self.n = self.bytes = self.max_len = self.max_iat = self.syn = self.fin = self.rst = self.psh = self.fwd = 0
        self.min_len = self.min_iat = 1 << 30
        self.last = None

    def add(self, t, length, flags, fwd):
        if self.last is not None:
            iat = int((t - self.last) * 1e6)
            self.min_iat, self.max_iat = min(self.min_iat, iat), max(self.max_iat, iat)
        self.last = t
        self.n += 1
        self.bytes += length
        self.min_len, self.max_len = min(self.min_len, length), max(self.max_len, length)
        self.syn += bool(flags & 2); self.fin += bool(flags & 1); self.rst += bool(flags & 4); self.psh += bool(flags & 8)
        self.fwd += fwd

    def vector(self):
        mi = self.min_iat if self.n > 1 else 0
        return [self.n, self.bytes, self.min_len, self.max_len, mi, self.max_iat, self.syn, self.fin, self.rst,
                self.psh, self.fwd]


def training_rows(df, K):
    """Rows for the tree, from flows with unlimited memory: one phase-1 row per packet before K,
    and one phase-2 row at packet K."""
    key, fwd, port = flow_keys(df)
    plm = pl_matrix(df, fwd, port)
    cnt, X, y = {}, [], []
    for i, (k, t, ln, fl, fw, c) in enumerate(zip(key, df.t, df.length, df["flags"], fwd, df.cls)):
        st = cnt.setdefault(k, Counters())
        if st.last is not None and t - st.last > IDLE_S:
            st = cnt[k] = Counters()
        st.add(t, ln, fl, fw)
        if st.n < K:
            X.append([1] + list(plm[i]) + [-1] * len(FL)); y.append(c)
        elif st.n == K:
            X.append([2] + list(plm[i]) + st.vector()); y.append(c)
    return np.array(X), np.array(y)


def train(df, K, depth, seed=0):
    X, y = training_rows(df, K)
    return DecisionTreeClassifier(max_depth=depth, min_samples_leaf=5, class_weight="balanced",
                                  random_state=seed).fit(X, y)


def replay(df, tree, K, slots, policy, tau):
    """Replays the packets in time order through the switch model. Returns the decided class of each
    flow, the flow's true class, and at which packet it was decided."""
    key, fwd, port = flow_keys(df)
    plm = pl_matrix(df, fwd, port)
    classes = list(tree.classes_)
    benign = classes.index("benign")
    # Phase-1 predictions depend only on the packet, so they are computed for all packets at once.
    p1 = tree.predict_proba(np.column_stack([np.ones(len(df), dtype=np.int64), plm,
                                             -np.ones((len(df), len(FL)), dtype=np.int64)]))
    p1_cls, p1_conf, p1_bad = p1.argmax(1), p1.max(1), 1 - p1[:, benign]
    table = [None] * slots            # each entry: [flow id, Counters, priority]
    inst, last_seen, truth, seen_n = {}, {}, {}, {}
    decided, at, guess = {}, {}, {}   # final class, packet number when decided, best phase-1 guess so far
    lost = set()                      # flows that were refused a slot or pushed out of one
    pending_rows, pending_ids = [], []
    for i, (k, t, ln, fl, fw, c) in enumerate(zip(key, df.t, df.length, df["flags"], fwd, df.cls)):
        if k in last_seen and t - last_seen[k] > IDLE_S:      # the old flow ended, a new one begins
            inst[k] = inst.get(k, 0) + 1
        last_seen[k] = t
        f = (k, inst.get(k, 0))
        truth.setdefault(f, c)
        seen_n[f] = seen_n.get(f, 0) + 1
        if f in decided:
            continue
        if f not in guess or p1_conf[i] > guess[f][1]:
            guess[f] = (classes[p1_cls[i]], p1_conf[i])
        s = zlib.crc32(k.encode()) % slots
        e = table[s]
        if e is not None and e[0] != f and (e[0] in decided or t - e[1].last > IDLE_S):
            e = table[s] = None                               # the slot's flow is decided or idle
        if e is None:
            e = table[s] = [f, Counters(), p1_bad[i]]
        elif e[0] != f:
            if policy == "overwrite" or (policy == "priority" and p1_bad[i] > e[2]):
                lost.add(e[0])
                e = table[s] = [f, Counters(), p1_bad[i]]
            else:
                lost.add(f)
                e = None                                      # no counters for this flow
        if e is not None:
            e[1].add(t, ln, fl, fw)
        if e is not None and e[1].n == K:                     # phase 2
            pending_rows.append([2] + list(plm[i]) + e[1].vector())
            pending_ids.append(f)
            decided[f], at[f] = None, seen_n[f]
            table[s] = None
        elif p1_conf[i] >= tau or seen_n[f] >= K:             # confident early, or no counters to wait for
            decided[f], at[f] = guess[f][0], seen_n[f]
            if e is not None:
                table[s] = None
    if pending_rows:
        for f, cl in zip(pending_ids, tree.predict(np.array(pending_rows))):
            decided[f] = cl
    out_pred, out_true, out_at = [], [], []
    for f in truth:
        out_pred.append(decided.get(f) or guess[f][0])
        out_true.append(truth[f])
        out_at.append(at.get(f, seen_n[f]))
    return np.array(out_pred), np.array(out_true), np.array(out_at), len(lost)
