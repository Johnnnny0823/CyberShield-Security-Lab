from __future__ import annotations

import json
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


def run_federation_experiment() -> Dict[str, Any]:
    """Compare Arm A (Independent), Arm B (Plaintext Centralized), Arm C (Secret Sharing)
    on a deterministic synthetic 3-org x 12-window collaborative threat dataset.
    """
    # Synthetic ground truth: windows 4..8 have a coordinated low-rate campaign (+2/org)
    # Windows 0..3 and 9..11 are normal background (0 or 1 per org)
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

    # Arm A: Single org threshold (flag if single org count[0] >= 3)
    # Arm B: Plaintext centralized sum threshold (flag if sum(count[0]) >= 5)
    # Arm C: Secret sharing sum threshold (flag if reconstructed_sum[0] >= 5)
    def score(preds: List[bool], truths: List[bool]) -> Dict[str, Any]:
        tp = sum(1 for p, t in zip(preds, truths) if p and t)
        fp = sum(1 for p, t in zip(preds, truths) if p and not t)
        fn = sum(1 for p, t in zip(preds, truths) if not p and t)
        tn = sum(1 for p, t in zip(preds, truths) if not p and not t)
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4), "fpr": round(fpr, 4)}

    truths = [w["campaign"] for w in windows]

    t0 = time.perf_counter()
    arm_a_preds = [w["orgs"][0][0] >= 3 for w in windows]  # Org 1 independent view
    t_a = round(time.perf_counter() - t0, 5)

    t0 = time.perf_counter()
    arm_b_preds = [sum(o[0] for o in w["orgs"]) >= 5 for w in windows]
    t_b = round(time.perf_counter() - t0, 5)

    t0 = time.perf_counter()
    arm_c_preds = []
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
        arm_c_preds.append(rec[0] >= 5)
    t_c = round(time.perf_counter() - t0, 5)

    return {
        "protocol_verification": verify_secret_sharing_protocol(),
        "experiment_windows": len(windows),
        "arm_a_independent_org1": {**score(arm_a_preds, truths), "elapsed_s": t_a},
        "arm_b_plaintext_centralized": {**score(arm_b_preds, truths), "elapsed_s": t_b},
        "arm_c_secret_sharing": {**score(arm_c_preds, truths), "elapsed_s": t_c, "exact_matches": f"{exact_matches}/{len(windows)}"},
        "arm_b_equals_arm_c": arm_b_preds == arm_c_preds,
    }
