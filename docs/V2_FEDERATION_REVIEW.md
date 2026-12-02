# V2 Federation: reproduction, protocol review and multi-organisation study

Date: 2026-12-03. Scope: CyberShield `backend/app/federation` (read-only; D:\CyberSC main untouched).
All data in this document is synthetic. Nothing here describes a real enterprise deployment.

## 1. Reproduction of the reported tests

| Item | Result |
|---|---|
| `tests/unit/test_sharing.py` + `tests/unit/test_federation_limits.py` | 14 + 7 = **21 tests collected, all pass**; the reported "21 tests" reproduces |
| Together with `test_shared_vectors.py` (message vectors, not federation) | 52 passed in 29 s |
| First attempt | 52 errors: the test conftest needs Postgres, and the CyberShield `db` container had exited (code 255, unclean shutdown). After `docker compose start db` and crash recovery, all passed. Not a federation defect. |

## 2. Live Docker Compose nodes

A synthetic round was run from inside `cybershield-api-1` against the real `node-a/b/c` containers
over HTTP (in-memory node rounds only; no database rows written):

| Check | Result |
|---|---|
| `/healthz` on node-a, node-b, node-c | ok |
| 3 synthetic orgs × 4 dims, reconstructed total | `[4, 3, 2, 7]` = expected plaintext sum |
| One node's local sum | uniformly random-looking values (e.g. 1101459634362575659) |
| Same participant submits again (new nonce) | 409 rejected |
| Participant not in round | 403 rejected |
| Wrong coordinator token | 401 |
| One participant missing | local sum refused (409) → round produces nothing |
| Wall time, share + submit + reconstruct, 3 orgs | 216 ms (single host, containers on one bridge network) |

## 3. Protocol review

| Property | Finding |
|---|---|
| Field | Z_q with q = 2^61 − 1 (prime). `check_params` enforces N·B < q, so honest totals never wrap. |
| Randomness | `secrets.randbelow` (CSPRNG) for m−1 shares; the last share is the difference. Correct. |
| Collusion | n-of-n additive: any m−1 nodes see uniformly random values (information-theoretic). All m nodes together (or the coordinator plus all nodes) recover every input. The coordinator also reconstructs, so it must not run a node. |
| Dropout | No tolerance: one missing participant aborts the round (by design, avoids partial totals). Availability: one participant can block every round. |
| Replay | Per round, one submission per participant plus a nonce set. Cross-round replay is blocked by round ids; tested live. |
| Authentication | One shared client token for all participants (documented as T20). Any token holder can submit **as another participant** first and block or poison that participant's slot. Needs per-participant credentials or mTLS. |
| Malicious values | Nodes only check that each share is in [0, q); they cannot see the value. A malicious client can share any value, including values above B or near q (wraps the total). Range checks happen only in the honest client. Needs range proofs or a verifiable scheme (not implemented; no new cryptography was invented here). |
| Inference | The published total leaks: N−1 colluding participants learn the last one's vector; changing participant sets across rounds allows differencing. `k_min` limits participant count only, not per-category counts. No differential privacy. |
| Transport | Plain HTTP inside the compose network; no TLS. |

## 4. Multi-organisation study (`src/federation_bridge/study_v2.py`)

Six synthetic event types (fraud domains, suspicious URLs, prompt injection, PII/secret, API anomalies,
software vulnerabilities); organisations of different sizes (log-normal multiplier); a campaign hits ~60% of
organisations on one event type. Thresholds are tuned per arm and event type on seeds 0–9 and evaluated once on
seeds 100–109. Arm C runs the real `share_vector` / `NodeState` code with 3 nodes.

Arms: **A** each organisation alone · **A'** only 1-bit alerts shared, ecosystem alert when ≥ k organisations
alert (k tuned) · **B** plaintext central sum · **B'** plaintext with per-organisation range clipping ·
**C** additive secret sharing (n-of-n).

Test-set F1 (results/federation_study_v2.json):

| orgs | strength | A | A' | B | C |
|---|---|---|---|---|---|
| 3 | 0.5 | 0.09 | 0.10 | 0.11 | 0.11 |
| 3 | 4.0 | 0.33 | 0.47 | 0.61 | 0.61 |
| 10 | 2.0 | 0.18 | 0.51 | 0.65 | 0.65 |
| 10 | 4.0 | 0.34 | 0.78 | 0.88 | 0.88 |
| 20 | 1.0 | 0.11 | 0.20 | 0.40 | 0.40 |
| 20 | 4.0 | 0.29 | 0.90 | 0.91 | 0.91 |

Failure modes (10 organisations, strength 2):

| Condition | A' F1 | B F1 / FPR | B' F1 / FPR | C F1 / FPR | C aborted windows |
|---|---|---|---|---|---|
| clean | 0.51 | 0.65 / 0.005 | 0.65 / 0.005 | 0.65 / 0.005 | 0 |
| 2% dropout | 0.48 | 0.62 | 0.62 | 0.55 | 77 / 480 |
| 10% dropout | 0.45 | 0.51 | 0.51 | 0.33 | 318 / 480 |
| one org inflates +5 | 0.35 | 0.47 / 0.066 | 0.48 / 0.065 | 0.47 / 0.066 | 0 |
| one org inflates +50 | 0.30 | 0.08 / 1.00 | 0.19 / 0.35 | 0.08 / 1.00 | 0 |
| replayed submission | 0.51 | 0.64 / 0.017 (double count) | — | 0.65 / 0.005; 1440/1440 replays rejected | 0 |

Cost (in-process): C ≈ 0.15–2 ms and 1.8–12 KB per window for 3–20 organisations; plaintext counts are ~90 B per
organisation-window; 1-bit alerts are a few bytes.

### What the study supports, and what it does not

- Pooling counts detects cross-organisation campaigns much better than any organisation alone once there are
  ≥ 5 organisations or the signal is moderate. With weak signals (strength 0.5) nothing works well.
- Secret sharing gives exactly the plaintext detection result (B = C in every row). Its benefit is privacy of the
  individual counts, not accuracy. Its cost here is negligible.
- Sharing only 1-bit alerts is a strong, cheap baseline at high strength / many organisations and is the most
  robust to a malicious participant (one vote of influence). It is weaker for faint signals.
- n-of-n is fragile under dropout; plaintext degrades gracefully. A threshold (t-of-n) scheme would be needed for
  availability (not implemented).
- Neither B nor C resists inflated inputs; plaintext at least allows clipping. C would need input validation that
  works on shares (range proofs), which is out of scope.
- Synthetic Poisson counts do not say how much pooling helps in real deployments.
