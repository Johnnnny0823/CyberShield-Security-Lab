from __future__ import annotations

import json
import math
import random
import secrets
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

# Read-only import of frozen CyberShield v0.1.3-alpha federation module
CYBERSC_BACKEND = Path(r"D:\CyberSC\backend")
if str(CYBERSC_BACKEND) not in sys.path:
    sys.path.insert(0, str(CYBERSC_BACKEND))

from app.federation.node import NodeError, NodeState  # type: ignore  # noqa: E402
from app.federation.sharing import (  # type: ignore  # noqa: E402
    Q,
    InputRangeError,
    check_params,
    reconstruct_vector,
    share_vector,
)


def verify_secret_sharing_protocol(n_parties: int = 3, m_nodes: int = 2, bound: int = 10_000) -> Dict[str, Any]:
    """Verify CyberShield's existing Additive Secret Sharing & NodeState in-process."""
    check_params(n_parties, bound, m_nodes, Q)
    orgs = [f"org-{i+1}" for i in range(n_parties)]
    # Synthetic threat counts per org: [phishing_hits, prompt_injection_hits, sqli_alerts, domain_hits]
    org_vectors = [
        [2, 1, 0, 3],
        [3, 0, 1, 2],
        [1, 2, 0, 4],
    ][:n_parties]
    plaintext_sum = [sum(vec[d] for vec in org_vectors) for d in range(4)]

    nodes = [NodeState(f"agg-node-{j+1}") for j in range(m_nodes)]
    rid = "round-verify-001"
    for node in nodes:
        node.open_round(rid, orgs, dims=4, q=Q)

    wire_bytes_total = 0
    for org, vec in zip(orgs, org_vectors):
        shares = share_vector(vec, m_nodes, bound, Q)
        for j, node in enumerate(nodes):
            nonce = secrets.token_hex(16)
            payload_bytes = len(json.dumps(shares[j]).encode("utf-8"))
            wire_bytes_total += payload_bytes
            node.submit(rid, org, nonce, shares[j], wire_bytes=payload_bytes)

    node_sums = [node.local_sum(rid) for node in nodes]
    reconstructed = reconstruct_vector(node_sums, Q)

    # Security boundary checks: replay & out-of-range
    replay_blocked = False
    try:
        nodes[0].submit(rid, orgs[0], secrets.token_hex(16), [0, 0, 0, 0])
    except NodeError as e:
        replay_blocked = e.code == 409

    oor_blocked = False
    try:
        share_vector([bound + 1, 0, 0, 0], m_nodes, bound, Q)
    except InputRangeError:
        oor_blocked = True

    # Dropout check: open round with 3 parties, submit only 2
    dropout_blocked = False
    nodes[0].open_round("round-dropout", orgs, dims=4, q=Q)
    nodes[0].submit("round-dropout", orgs[0], secrets.token_hex(16), [1, 1, 1, 1])
    try:
        nodes[0].local_sum("round-dropout")
    except NodeError as e:
        dropout_blocked = e.code == 409

    plaintext_bytes = sum(len(json.dumps(v).encode("utf-8")) for v in org_vectors)

    return {
        "n_parties": n_parties,
        "m_nodes": m_nodes,
        "q": str(Q),
        "plaintext_sum": plaintext_sum,
        "reconstructed_sum": reconstructed,
        "exact_match": reconstructed == plaintext_sum,
        "replay_blocked": replay_blocked,
        "out_of_range_blocked": oor_blocked,
        "dropout_fails_closed": dropout_blocked,
        "wire_bytes_secret_sharing": wire_bytes_total,
        "wire_bytes_plaintext": plaintext_bytes,
        "comm_overhead_ratio": round(wire_bytes_total / plaintext_bytes, 2),
    }


def _poisson(rng: random.Random, lam: float) -> int:
    # Knuth's method; fine for the small rates used here.
    limit, k, p = math.exp(-lam), 0, 1.0
    while True:
        p *= rng.random()
        if p <= limit:
            return k
        k += 1


def _gen_windows(seed: int, n_orgs: int, n_windows: int, bg_rate: float, campaign_rate: float,
                 campaign_frac: float = 0.25) -> List[Dict[str, Any]]:
    """Synthetic per-window counts. Every org sees Poisson(bg) background; during a
    campaign window every org additionally sees Poisson(campaign_rate)."""
    rng = random.Random(seed)
    out = []
    for _ in range(n_windows):
        campaign = rng.random() < campaign_frac
        counts = [_poisson(rng, bg_rate) + (_poisson(rng, campaign_rate) if campaign else 0) for _ in range(n_orgs)]
        out.append({"campaign": campaign, "counts": counts})
    return out


def _f1(preds: List[bool], truths: List[bool]) -> Dict[str, float]:
    tp = sum(p and t for p, t in zip(preds, truths))
    fp = sum(p and not t for p, t in zip(preds, truths))
    fn = sum((not p) and t for p, t in zip(preds, truths))
    tn = sum((not p) and (not t) for p, t in zip(preds, truths))
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {"precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4),
            "fpr": round(fp / (fp + tn), 4) if fp + tn else 0.0}


def _tune_threshold(values: List[int], truths: List[bool]) -> int:
    """Pick the count threshold that maximises F1 on TUNING data only."""
    best_t, best_f1 = 1, -1.0
    for t in range(0, max(values) + 2):
        f1 = _f1([v >= t for v in values], truths)["f1"]
        if f1 > best_f1:
            best_t, best_f1 = t, f1
    return best_t


def _secret_shared_sum(counts: List[int], tag: str) -> List[int]:
    """Aggregate one window through the real CyberShield sharing + NodeState code."""
    orgs = [f"o{i}" for i in range(len(counts))]
    nodes = [NodeState("n1"), NodeState("n2")]
    for n in nodes:
        n.open_round(tag, orgs, dims=1, q=Q)
    for org, c in zip(orgs, counts):
        sh = share_vector([c], 2, 1000, Q)
        for j, n in enumerate(nodes):
            n.submit(tag, org, secrets.token_hex(16), sh[j])
    return reconstruct_vector([n.local_sum(tag) for n in nodes], Q)


def run_detection_study(n_orgs: int = 3, n_windows: int = 48, bg_rate: float = 1.0,
                        campaign_rates=(0.5, 1.0, 2.0, 4.0),
                        tune_seeds=range(0, 10), test_seeds=range(100, 110)) -> Dict[str, Any]:
    """Independent vs pooled detection under controlled signal strength.

    Thresholds are tuned on tune_seeds and evaluated once on disjoint test_seeds.
    Arm A: each org alone with its own tuned threshold (reported as the mean over orgs).
    Arm B: plaintext central sum. Arm C: the same sum computed via secret sharing.
    """
    rows = []
    all_equal = True
    for rate in campaign_rates:
        tune = [w for s in tune_seeds for w in _gen_windows(s, n_orgs, n_windows, bg_rate, rate)]
        test = [w for s in test_seeds for w in _gen_windows(s, n_orgs, n_windows, bg_rate, rate)]
        t_truth = [w["campaign"] for w in tune]
        e_truth = [w["campaign"] for w in test]

        per_org = []
        for o in range(n_orgs):
            th = _tune_threshold([w["counts"][o] for w in tune], t_truth)
            per_org.append({"threshold": th, **_f1([w["counts"][o] >= th for w in test], e_truth)})
        arm_a = {k: round(sum(p[k] for p in per_org) / n_orgs, 4) for k in ("precision", "recall", "f1", "fpr")}

        th_sum = _tune_threshold([sum(w["counts"]) for w in tune], t_truth)
        plain = [sum(w["counts"]) for w in test]
        arm_b = {"threshold": th_sum, **_f1([v >= th_sum for v in plain], e_truth)}

        t0 = time.perf_counter()
        shared = [_secret_shared_sum(w["counts"], f"r{rate}-w{i}")[0] for i, w in enumerate(test)]
        t_c = time.perf_counter() - t0
        equal = shared == plain
        all_equal &= equal
        arm_c = {"threshold": th_sum, **_f1([v >= th_sum for v in shared], e_truth),
                 "sums_equal_plaintext": equal, "elapsed_s": round(t_c, 3)}

        rows.append({"campaign_rate_per_org": rate, "test_windows": len(test),
                     "arm_a_independent_mean": arm_a, "arm_a_per_org": per_org,
                     "arm_b_plaintext_pooled": arm_b, "arm_c_secret_sharing": arm_c})
    return {
        "design": {"n_orgs": n_orgs, "windows_per_seed": n_windows, "bg_rate": bg_rate,
                   "tune_seeds": [min(tune_seeds), max(tune_seeds)],
                   "test_seeds": [min(test_seeds), max(test_seeds)],
                   "note": "Synthetic Poisson counts; independent background per org; shows WHEN pooling helps, not that it helps in real deployments."},
        "rows": rows,
        "arm_b_equals_arm_c": all_equal,
    }


def run_federation_experiment() -> Dict[str, Any]:
    """Protocol checks, the original 12-window toy (correctness only), and the
    threshold-tuned detection study."""
    # Antigravity's hand-written 12-window toy. Kept ONLY to check that secret-shared
    # sums equal plaintext sums. Its v1 "Arm A recall 0.2" came from a fixed org-1
    # threshold of >=3; threshold >=2 detects every campaign window with no false
    # positives, so it is not evidence that collaboration helps.
    windows = [
        {"w": 0, "campaign": False, "orgs": [[1, 0], [0, 1], [1, 0]]},
        {"w": 1, "campaign": False, "orgs": [[0, 1], [1, 0], [0, 0]]},
        {"w": 2, "campaign": False, "orgs": [[1, 1], [0, 0], [1, 0]]},
        {"w": 3, "campaign": False, "orgs": [[0, 0], [1, 1], [0, 1]]},
        {"w": 4, "campaign": True,  "orgs": [[2, 1], [2, 1], [2, 2]]},
        {"w": 5, "campaign": True,  "orgs": [[2, 2], [2, 1], [3, 1]]},
        {"w": 6, "campaign": True,  "orgs": [[3, 1], [2, 2], [2, 2]]},
        {"w": 7, "campaign": True,  "orgs": [[2, 2], [3, 2], [2, 1]]},
        {"w": 8, "campaign": True,  "orgs": [[2, 1], [2, 2], [2, 2]]},
        {"w": 9, "campaign": False, "orgs": [[1, 0], [0, 1], [0, 0]]},
        {"w": 10, "campaign": False, "orgs": [[0, 1], [1, 0], [1, 0]]},
        {"w": 11, "campaign": False, "orgs": [[1, 1], [0, 1], [0, 0]]},
    ]

    truths = [w["campaign"] for w in windows]
    org1 = [w["orgs"][0][0] for w in windows]
    threshold_sweep_org1 = {f">={t}": _f1([v >= t for v in org1], truths) for t in (1, 2, 3)}

    exact_matches = 0
    for w in windows:
        nodes = [NodeState("n1"), NodeState("n2")]
        orgs = ["o1", "o2", "o3"]
        for n in nodes:
            n.open_round(f"w-{w['w']}", orgs, dims=2, q=Q)
        for org, vec in zip(orgs, w["orgs"]):
            sh = share_vector(vec, 2, 1000, Q)
            for j, n in enumerate(nodes):
                n.submit(f"w-{w['w']}", org, secrets.token_hex(16), sh[j])
        rec = reconstruct_vector([n.local_sum(f"w-{w['w']}") for n in nodes], Q)
        plain = [sum(o[0] for o in w["orgs"]), sum(o[1] for o in w["orgs"])]
        if rec == plain:
            exact_matches += 1

    study = run_detection_study()
    return {
        "protocol_verification": verify_secret_sharing_protocol(),
        "toy_12_windows": {
            "secret_sharing_exact_matches": f"{exact_matches}/{len(windows)}",
            "org1_alone_threshold_sweep": threshold_sweep_org1,
            "note": "Correctness check only. Not a detection result (thresholds hand-picked, 12 hand-written windows).",
        },
        "detection_study": study,
        "arm_b_equals_arm_c": exact_matches == len(windows) and study["arm_b_equals_arm_c"],
    }
