"""Federation study V2: multi-organisation synthetic simulation.

Question: when does pooling event counts across organisations detect a cross-organisation campaign
better than each organisation alone, what does secret sharing add or cost, and how do dropout,
replay and malicious inputs change the picture?

Everything here is SYNTHETIC. Event types, rates and campaigns are generated; nothing is a real
deployment. Arm C runs the real CyberShield code (app.federation.sharing / node.NodeState,
imported read-only from D:\\CyberSC); the transport is in-process.

Arms (thresholds tuned per event type on tune seeds, evaluated once on disjoint test seeds):
  A    each organisation alone (mean over organisations)
  A_or organisations share only a 1-bit alert per type; ecosystem alert if any org alerts
       (cheap collaboration baseline: shares far less than counts)
  B    plaintext central sum of counts
  C    the same sum computed by additive secret sharing over Z_q (n-of-n)
Truth: a campaign on event type t is active in window w (ecosystem level).
"""
from __future__ import annotations

import json
import math
import random
import secrets
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

CYBERSC_BACKEND = Path(r"D:\CyberSC\backend")
if str(CYBERSC_BACKEND) not in sys.path:
    sys.path.insert(0, str(CYBERSC_BACKEND))
from app.federation.node import NodeError, NodeState  # type: ignore  # noqa: E402
from app.federation.sharing import Q, reconstruct_vector, share, share_vector  # type: ignore  # noqa: E402

EVENT_TYPES = ["fraud_domain", "suspicious_url", "prompt_injection", "pii_secret", "api_anomaly", "software_vuln"]
BASE_RATE = {"fraud_domain": 1.5, "suspicious_url": 3.0, "prompt_injection": 0.6, "pii_secret": 1.0,
             "api_anomaly": 2.0, "software_vuln": 0.8}
BOUND = 10_000
M_NODES = 3


def _poisson(rng: random.Random, lam: float) -> int:
    if lam <= 0:
        return 0
    if lam > 30:
        return max(0, int(round(rng.gauss(lam, math.sqrt(lam)))))
    l, k, p = math.exp(-lam), 0, 1.0
    while True:
        k += 1
        p *= rng.random()
        if p <= l:
            return k - 1


def gen(seed: int, n_orgs: int, n_windows: int, strength: float, spread: float = 0.6,
        p_campaign: float = 0.25) -> List[Dict[str, Any]]:
    """Each window: counts[org][type], campaign type (or None). Org sizes differ (log-normal)."""
    rng = random.Random(seed * 1000 + n_orgs)
    size = [math.exp(rng.gauss(0, 0.5)) for _ in range(n_orgs)]
    out = []
    for _ in range(n_windows):
        ctype = rng.choice(EVENT_TYPES) if rng.random() < p_campaign else None
        hit = {o for o in range(n_orgs) if rng.random() < spread} if ctype else set()
        counts = []
        for o in range(n_orgs):
            row = []
            for t in EVENT_TYPES:
                lam = BASE_RATE[t] * size[o] + (strength if (t == ctype and o in hit) else 0.0)
                row.append(_poisson(rng, lam))
            counts.append(row)
        out.append({"counts": counts, "campaign": ctype})
    return out


def _f1(pred: List[bool], truth: List[bool]) -> Dict[str, float]:
    tp = sum(p and t for p, t in zip(pred, truth))
    fp = sum(p and not t for p, t in zip(pred, truth))
    fn = sum((not p) and t for p, t in zip(pred, truth))
    tn = len(truth) - tp - fp - fn
    pr = tp / (tp + fp) if tp + fp else 0.0
    rc = tp / (tp + fn) if tp + fn else 0.0
    return {"precision": round(pr, 4), "recall": round(rc, 4), "f1": round(2 * pr * rc / (pr + rc), 4) if pr + rc else 0.0,
            "fpr": round(fp / (fp + tn), 4) if fp + tn else 0.0}


def _tune(values: List[float], truth: List[bool]) -> float:
    best, best_f = math.inf, -1.0
    for th in sorted(set(values)):
        f = _f1([v >= th for v in values], truth)["f1"]
        if f > best_f:
            best, best_f = th, f
    return best


class SharedSum:
    """Arm C: one aggregation round per window through real NodeState instances."""

    def __init__(self, n_orgs: int):
        self.orgs = [f"org{i}" for i in range(n_orgs)]
        self.nodes = [NodeState(f"n{j}") for j in range(M_NODES)]
        self.bytes = 0
        self.seconds = 0.0
        self.replays_attempted = self.replays_rejected = 0

    def round(self, rid: str, vectors: Dict[str, List[int]], malicious_raw: Optional[Dict[str, List[int]]] = None,
              replay_from: Optional[str] = None) -> Optional[List[int]]:
        t0 = time.perf_counter()
        for n in self.nodes:
            n.open_round(rid, self.orgs, len(EVENT_TYPES), Q)
        last = {}
        for org, vec in vectors.items():
            if malicious_raw and org in malicious_raw:
                # A malicious client skips the honest range check and shares any value it likes;
                # each share is uniform in Z_q, so the nodes cannot tell.
                parts = [share(v % Q, M_NODES, Q) for v in malicious_raw[org]]
                svs = [[parts[d][j] for d in range(len(parts))] for j in range(M_NODES)]
            else:
                svs = share_vector(vec, M_NODES, BOUND, Q)
            nonce = secrets.token_hex(16)
            for n, sv in zip(self.nodes, svs):
                n.submit(rid, org, nonce, sv)
                self.bytes += len(json.dumps({"participant": org, "nonce": nonce, "vector": sv}))
            last[org] = (nonce, svs)
        if replay_from and replay_from in last:
            nonce, svs = last[replay_from]
            for n, sv in zip(self.nodes, svs):
                self.replays_attempted += 1
                try:
                    n.submit(rid, replay_from, nonce, sv)
                except NodeError:
                    self.replays_rejected += 1
        try:
            total = reconstruct_vector([n.local_sum(rid) for n in self.nodes], Q)
        except NodeError:
            total = None  # n-of-n: a missing participant aborts the round
        for n in self.nodes:
            n.close(rid)
        self.seconds += time.perf_counter() - t0
        return total


def evaluate(n_orgs: int, strength: float, tune_seeds=range(0, 10), test_seeds=range(100, 110),
             n_windows: int = 48, dropout: float = 0.0, malicious_inflate: int = 0, replay: bool = False,
             run_c: bool = True) -> Dict[str, Any]:
    tune = [w for s in tune_seeds for w in gen(s, n_orgs, n_windows, strength)]
    test = [w for s in test_seeds for w in gen(s, n_orgs, n_windows, strength)]
    rng = random.Random(4242 + n_orgs)
    res: Dict[str, Any] = {"n_orgs": n_orgs, "strength": strength, "dropout": dropout,
                           "malicious_inflate": malicious_inflate, "replay": replay}
    # thresholds (clean tuning data for every arm)
    th_org = {(o, t): _tune([w["counts"][o][ti] for w in tune], [w["campaign"] == t for w in tune])
              for o in range(n_orgs) for ti, t in enumerate(EVENT_TYPES)}
    th_sum = {t: _tune([sum(w["counts"][o][ti] for o in range(n_orgs)) for w in tune], [w["campaign"] == t for w in tune])
              for ti, t in enumerate(EVENT_TYPES)}
    # A_or (alert-bit sharing): ecosystem alert when >= k organisations alert; k tuned per type.
    k_vote = {t: _tune([sum(w["counts"][o][ti] >= th_org[(o, t)] for o in range(n_orgs)) for w in tune],
                       [w["campaign"] == t for w in tune]) for ti, t in enumerate(EVENT_TYPES)}
    res["A_or_k"] = {t: (None if k == math.inf else int(k)) for t, k in k_vote.items()}
    # failure injection on the test windows
    present = [[rng.random() >= dropout for _ in range(n_orgs)] for _ in test]
    preds = {k: [] for k in ("A", "A_or", "B", "B_clip", "C")}
    truths = []
    shared = SharedSum(n_orgs) if run_c else None
    aborted = 0
    clip: Dict[str, int] = {}
    # plaintext range check: cap each org's count at the 99.5th percentile seen in tuning
    for ti, t in enumerate(EVENT_TYPES):
        vals = sorted(w["counts"][o][ti] for w in tune for o in range(n_orgs))
        clip[t] = vals[int(0.995 * (len(vals) - 1))] + int(strength) + 3
    a_per_org = {o: {t: [] for t in EVENT_TYPES} for o in range(n_orgs)}
    for wi, w in enumerate(test):
        counts = [row[:] for row in w["counts"]]
        if malicious_inflate:
            counts[0] = [c + malicious_inflate for c in counts[0]]  # org0 reports inflated counts
        live = [o for o in range(n_orgs) if present[wi][o]]
        total_c = None
        if shared is not None:
            vectors = {f"org{o}": w["counts"][o] for o in live}
            mal = {"org0": counts[0]} if malicious_inflate and 0 in live else None
            total_c = shared.round(f"w{wi}", vectors, mal, replay_from=("org1" if replay and 1 in live else None))
            if total_c is None:
                aborted += 1
        for ti, t in enumerate(EVENT_TYPES):
            truth = w["campaign"] == t
            truths.append(truth)
            per = {o: counts[o][ti] >= th_org[(o, t)] for o in live}
            for o in range(n_orgs):
                a_per_org[o][t].append(per.get(o, False))
            preds["A_or"].append(sum(per.values()) >= k_vote[t])
            s = sum(counts[o][ti] for o in live)
            if replay and 1 in live:
                s += counts[1][ti]  # plaintext pooling without replay protection double-counts
            preds["B"].append(s >= th_sum[t])
            preds["B_clip"].append(sum(min(counts[o][ti], clip[t]) for o in live) + (
                min(counts[1][ti], clip[t]) if replay and 1 in live else 0) >= th_sum[t])
            preds["C"].append(total_c is not None and total_c[ti] >= th_sum[t])
    org_scores = []
    for o in range(n_orgs):
        p = [a_per_org[o][t][wi] for wi in range(len(test)) for t in EVENT_TYPES]
        org_scores.append(_f1(p, truths))
    res["A"] = {k: round(sum(s[k] for s in org_scores) / n_orgs, 4) for k in ("precision", "recall", "f1", "fpr")}
    for k in ("A_or", "B", "B_clip"):
        res[k] = _f1(preds[k], truths)
    if shared is not None:
        res["C"] = _f1(preds["C"], truths)
        res["C"]["aborted_windows"] = aborted
        res["C"]["ms_per_window"] = round(1000 * shared.seconds / len(test), 3)
        res["C"]["bytes_per_window"] = round(shared.bytes / len(test))
        res["C"]["replays_attempted"] = shared.replays_attempted
        res["C"]["replays_rejected"] = shared.replays_rejected
        res["plaintext_bytes_per_window"] = round(sum(len(json.dumps(w["counts"][o])) for w in test
                                                      for o in range(n_orgs)) / len(test))
        res["alert_bits_bytes_per_window"] = n_orgs * len(EVENT_TYPES) // 8 + 1
    return res


def run_study_v2() -> Dict[str, Any]:
    t0 = time.time()
    out: Dict[str, Any] = {"design": {
        "event_types": EVENT_TYPES, "base_rates": BASE_RATE, "nodes": M_NODES, "bound": BOUND,
        "windows_per_seed": 48, "tune_seeds": "0-9", "test_seeds": "100-109", "campaign_probability": 0.25,
        "campaign_spread": 0.6, "org_size": "lognormal(0, 0.5) multiplier",
        "note": "Synthetic counts only. Not a real deployment. Thresholds tuned per arm and event type on clean "
                "tuning seeds; failure modes are injected only into the test windows."}}
    out["strength_x_orgs"] = [evaluate(n, s) for n in (3, 5, 10, 20) for s in (0.5, 1.0, 2.0, 4.0)]
    out["dropout"] = [evaluate(10, 2.0, dropout=p) for p in (0.0, 0.02, 0.05, 0.1)]
    out["malicious"] = [evaluate(10, 2.0, malicious_inflate=m) for m in (0, 5, 50, 1000)]
    out["replay"] = [evaluate(10, 2.0, replay=True)]
    out["elapsed_s"] = round(time.time() - t0, 1)
    return out


if __name__ == "__main__":
    lab = Path(__file__).resolve().parents[2]
    data = run_study_v2()
    (lab / "results" / "federation_study_v2.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    print("elapsed", data["elapsed_s"])
