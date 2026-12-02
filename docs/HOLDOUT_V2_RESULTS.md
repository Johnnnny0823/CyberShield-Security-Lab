# holdout_v2: the single run of the frozen V2 pipeline

Run: 2026-12-03 05:20, 3070 s (`results/holdout_v2_run.json`). Executed **once** with `scripts/holdout_v2.py run`.
The script verified every frozen hash, the Ollama model digest and the Docker image ids, and it now refuses to
run again. All data is synthetic.

## Dataset and its independence
- Author: OpenAI Codex (gpt-6.1-sol) in a throwaway container with no access to the lab, the pipeline or the dev
  sets. The pipeline was frozen (`holdout_v2_freeze.json`, commit 2178e76) **before** the dataset existed.
- 7 apps: 3 vulnerable/patched pairs (FastAPI and Flask) plus 1 decoy app. 44 labelled (file, anchor, CWE) cases.
- Label review: a second, separate Codex session saw only the code, the policy and the unlabelled candidates.
  Result: 43/44 agreement. The one disagreement (H2-02, CWE-22 on `GET /clinic/documents/{name}`) was adjudicated
  **not vulnerable** before the run. The sink lacks a containment check, but a single-segment FastAPI path parameter
  cannot carry a slash, and sandbox probes (`..%2F`, `%2E%2E%2F`, `..`, `..%5C`) all failed. Adjudicated label set:
  17 vulnerabilities over 11 CWEs. Records: `docs/holdout_provenance/v2/`.
- Freeze amendment (before the run): Semgrep mounts only the rules and the target. Findings were identical on all
  dev sets (`results/semgrep_mount_equivalence.json`).

## Results (exact file + anchor + CWE scoring)

| Arm | P | R | F1 | TP | FP | FN | P / R with author labels | Family P / R |
|---|---|---|---|---|---|---|---|---|
| A Semgrep | 1.00 | 0.06 | 0.11 | 1 | 0 | 16 | 1.00 / 0.06 | 1.00 / 0.06 |
| B PyFlow (≥ medium) | 0.90 | 0.53 | 0.67 | 9 | 1 | 8 | 1.00 / 0.56 | 0.90 / 0.53 |
| C LLM qwen2.5:7b | 0.32 | 0.35 | 0.33 | 6 | 13 | 11 | 0.37 / 0.39 | 0.29 / 0.41 |
| C' LLM (≥ medium) | 0.33 | 0.35 | 0.34 | 6 | 12 | 11 | 0.39 / 0.39 | 0.30 / 0.41 |
| D Union, no validation | 0.50 | 0.77 | 0.61 | 13 | 13 | 4 | 0.54 / 0.78 | 0.43 / 0.77 |
| **E Fused + validator (reported)** | **0.83** | **0.59** | **0.69** | 10 | 2 | 7 | 0.92 / 0.61 | 0.63 / 0.59 |
| **F Confirmed only** | **1.00** | **0.53** | **0.69** | 9 | 0 | 8 | 1.00 / 0.50 | 1.00 / 0.53 |

"Author labels" rescores the same outputs against the author's original labels, with no rerun
(`results/holdout_v2_sensitivity.json`). Fix validation on the patched twins: 9 Fix Validated, 0 Fix Failed,
0 Inconclusive. Cost: LLM 3018 s for 53 units, Semgrep 38 s, PyFlow 0.05 s, validator 9 s.

## What this shows
- **Generalisation is much lower than on dev data.** PyFlow drops from 1.0/1.0 on dev to 0.90/0.53. The fused
  output drops from 0.89–0.92 precision and 1.0 recall on the dev sets to 0.83/0.59. The dev numbers were fit.
- **The validator does its job on precision.** Union precision 0.50 → fused 0.83 → Confirmed-only 1.00. No safe
  route was ever Confirmed, and every fix on the patched twins validated.
- **The local 7B LLM is a weak, noisy source** (P 0.32). It added recall to the union (D finds 13 vs PyFlow's 9),
  but almost all of that gain was lost again in fusion and validation.
- **Semgrep recall is negligible** (1/17) on code it was not written for.

## Error analysis (from the stored run; nothing was changed afterwards)
Missed by every source (D false negatives):
- `POST /clinic/roster/rebuild` CWE-306: a handler with no identity check at all. PyFlow's 306 rule requires a
  privileged-route signal it did not find.
- `func:issue_ticket` CWE-330: tickets drawn from a module-level `random.Random(731)` (seeded, non-cryptographic).
- `module` CWE-942: an `after_request` hook echoes the request Origin with `Allow-Credentials: true`, which is not a recognised CORS setup.
- `GET /media/share` CWE-644: Host read through `request.environ["HTTP_HOST"]` instead of `request.host`.

Found statically, then lost in fusion/validation (D → E):
- `POST /ledger/login` CWE-916: PyFlow found it, but a static-only CWE from a single source stays "Candidate",
  which is not reported. Design consequence: single-source static-only findings are never reported.
- `POST /ledger/transfer` and `POST /media/layout` CWE-352: the cross-site oracle returned Not Reproduced. Per the
  dataset's policy the portal cookie is `SameSite=None`, set at login, and our oracle could not reproduce that
  session setup. **The validator removed two true positives.** The same failure mode appeared in holdout_v1.
  `Not Reproduced` is not proof of absence.

False positives of E:
- H2-02 (`GET /clinic/documents/{name}`): the validator correctly said Not Reproduced. PyFlow and the LLM both flagged
  it at high confidence, so by the documented rule fusion kept it as "Needs Review (conflict)". Under the author's
  labels this is a true positive.
- `ledger_service_fixed.py module` CWE-798: a static-only hard-coded-secret report on the patched file.

PyFlow misses also include:
- Missing ownership checks after an identity check: `/clinic/records/{record_id}` calls a `caller()` helper, and
  `/media/assets/{asset_id}` uses a `@member` decorator. Neither compares the owner (CWE-862). PyFlow treated the
  identity read as sufficient.
- Reflected XSS built by string concatenation in a FastAPI route declared `response_class=HTMLResponse` (`/clinic/welcome`).
- Traversal through a method on a module-level store object (`/media/download`, CWE-22 across a class boundary).

## Limits of this result
One synthetic, LLM-authored sample with 17 vulnerabilities. Every number above has a wide confidence interval.
For example, F's precision of 1.0 rests on 9 findings. holdout_v2 is now spent. Fixing any miss listed above and
re-measuring requires a new holdout_v3 from a different author.
