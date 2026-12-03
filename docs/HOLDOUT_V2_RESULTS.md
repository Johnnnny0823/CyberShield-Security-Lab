# holdout_v2: the single run of the frozen V2 pipeline

Run: 2026-12-03, started about 05:20:58 and finished 06:12:08, 3070 s (`results/holdout_v2_run.json`). The start
time is derived from the finish time and the elapsed time, because the result file overwrites its "started" record.
Executed **once** with `scripts/holdout_v2.py run`. The script verified every frozen hash, the Ollama model digest and
the Docker image ids, and it refuses to run again while the result file exists. All data is synthetic.

Every number below is recomputed from integer counts by `audit/recompute_holdout_v2.py` (output:
`audit/holdout_v2_recount.json`) and rounded only for display. Nothing was rerun. Corrected on 2026-12-03 by the final
evidence audit (`docs/FINAL_EVIDENCE_AUDIT.md`): the union's recall and F1 were double-rounded, and unlabeled reports
were not disclosed.

## Dataset and its independence
- Author: OpenAI Codex (gpt-6.1-sol) in a throwaway container with no access to the lab, the pipeline or the dev
  sets. The pipeline was frozen (`holdout_v2_freeze.json`, commit 2178e76) **before** the dataset existed.
  The author prompt was written by the pipeline developer (an AI assistant). It fixes the CWE list, the anchor format
  and the policy schema to the pipeline's scope, so this benchmark only measures performance inside that scope.
- 7 apps: 3 vulnerable/patched pairs (FastAPI and Flask) plus 1 decoy app. 44 labelled (file, anchor, CWE) cases.
- Label review: a second Codex session, **the same model as the author**, saw only the code, the policy and the 44
  author-defined candidates (without labels). Result: 43/44 agreement. It proposed 2 additional CWE-862 items, which
  were not added (same root cause as labelled CWE-306 cases). This is an AI cross-check, not an independent human review.
- The one disagreement (H2-02, CWE-22 on `GET /clinic/documents/{name}`) was adjudicated **not vulnerable** before
  the run, **automatically by the AI assistant, not by a human expert**. Evidence:
  - The sink lacks a containment check, so the suspicious pattern is present.
  - A single-segment FastAPI path parameter cannot carry a slash (a reachability argument from framework routing).
  - Sandbox probes (`..%2F`, `%2E%2E%2F`, `..`, `..%5C`) all failed (non-reproduction).

  Neither the reachability argument nor the non-reproduction proves that no vulnerability exists. The adjudication is
  uncertain, so every result is also reported against the author's original labels.
- Adjudicated label set: 17 vulnerabilities over 11 CWEs (22, 79, 89, 306, 330, 352, 644, 798, 862, 916, 942). The
  author labels have 18 vulnerabilities over the same 11 CWEs. Records: `docs/holdout_provenance/v2/`.
- **Freeze Exception** (before the run): `src/analyzer/semgrep_runner.py` was modified after the freeze. See the
  "Freeze Exception" section below. The formal evaluation did **not** use the unmodified original frozen pipeline.

## How to read precision here: unlabeled reports and Ground Truth incompleteness
The labels list 44 (file, anchor, CWE) cases. They do not enumerate every route × CWE combination. A report whose
triple is not among the 44 cases is **unlabeled**: it is neither a TP nor an FP, and its correctness is unknown. The
frozen scorer (unchanged since V1) computes precision over labelled reports only. Therefore, for every arm with
unlabeled reports:
- **Labeled-only precision** = TP / (TP + FP). This is not an unconditional overall precision.
- **Conservative precision** = TP / all reports, which assumes every unlabeled report is wrong. This is a lower bound,
  not a confirmed true precision.
- **Evaluation coverage** = (TP + FP) / all reports. **Unlabeled rate** = unlabeled / all reports.
- **Overall precision: unknown.**

A population TN cannot be defined because the negative space is not enumerated, so FPR is not reported.
"TN (labelled)" counts only the labelled-negative cases that were not reported.

## Results: exact (file + anchor + CWE) scoring, adjudicated labels, micro-averaged over all cases

| Arm | Reports | TP | FP | FN | TN (labelled) | Unlabeled | Coverage | Labeled-only P | Conservative P | Overall P | R | F1 (labelled) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| A Semgrep | 1 | 1 | 0 | 16 | 27 | 0 | 1/1 | 1/1 = 1.00 | 1.00 | 1.00 | 1/17 = 0.06 | 0.11 |
| B PyFlow (≥ medium) | 10 | 9 | 1 | 8 | 26 | 0 | 10/10 | 9/10 = 0.90 | 0.90 | 0.90 | 9/17 = 0.53 | 0.67 |
| C LLM qwen2.5:7b | 46 | 6 | 13 | 11 | 14 | 27 | 19/46 = 41.30% | 6/19 = 0.32 | 6/46 = 0.13 | unknown | 6/17 = 0.35 | 0.33 |
| C' LLM (≥ medium) | 41 | 6 | 12 | 11 | 15 | 23 | 18/41 = 43.90% | 6/18 = 0.33 | 6/41 = 0.15 | unknown | 6/17 = 0.35 | 0.34 |
| D Union, no validation | 53 | 13 | 13 | 4 | 14 | 27 | 26/53 = 49.06% | 13/26 = 0.50 | 13/53 = 0.25 | unknown | 13/17 = **0.76** | **0.60** |
| **E Fused + validator (reported)** | **33** | **10** | **2** | 7 | 25 | **21** | **12/33 = 36.36%** | **10/12 = 83.33%** | **10/33 = 30.30%** | **unknown** | 10/17 = 0.59 | 0.69 |
| **F Confirmed only** | 9 | 9 | 0 | 8 | 27 | 0 | 9/9 | 9/9 = 1.00 | 1.00 | 1.00 (on 9 items) | 9/17 = 0.53 | 0.69 |

**Method E in one line:** 33 reports = 10 TP + 2 FP + 21 unlabeled. Unlabeled rate 21/33 = 63.64%. Overall precision
is **unknown**.
- Labeled-only precision 10/12 = 83.33% describes the 12 labelled reports only. It is not an upper bound.
- Theoretical bounds: 10/33 = 30.30% (every unlabeled report wrong) to 31/33 = 93.94% (every unlabeled report
  right). These bounds assume that the existing labels are correct, that every report is scored at the same unit
  (file, route, CWE), and that each unlabeled report is either right or wrong. They are not a statistical confidence
  interval and do not mean the true precision is known. (Errata: an earlier version of this paragraph gave the range
  as 30.30%–83.33%; see `docs/ERRATA.md`.)

Where the 21 unlabeled reports are:
- 9 in patched (`_fixed`) files.
- 5 in the all-safe decoy `ops_console.py`.
- 7 elsewhere.

Previous versions of this file gave D's recall as 0.77 and F1 as 0.61. Both were double-rounded (0.7647 → 0.765 →
0.77; 0.6047 → 0.605 → 0.61). The correct values are 0.76 and 0.60.

### Against the author's original labels (same outputs rescored, no rerun)

| Arm | TP | FP | FN | Unlabeled | Labeled-only P | Conservative P | R | F1 |
|---|---|---|---|---|---|---|---|---|
| A | 1 | 0 | 17 | 0 | 1.00 | 1.00 | 1/18 = 0.06 | 0.11 |
| B | 10 | 0 | 8 | 0 | 1.00 | 1.00 | 10/18 = 0.56 | 0.71 |
| C | 7 | 12 | 11 | 27 | 7/19 = 0.37 | 7/46 = 0.15 | 7/18 = 0.39 | 0.38 |
| C' | 7 | 11 | 11 | 23 | 7/18 = 0.39 | 7/41 = 0.17 | 7/18 = 0.39 | 0.39 |
| D | 14 | 12 | 4 | 27 | 14/26 = 0.54 | 14/53 = 0.26 | 14/18 = 0.78 | 0.64 |
| E | 11 | 1 | 7 | 21 | 11/12 = 0.92 | 11/33 = 0.33 | 11/18 = 0.61 | 0.73 |
| F | 9 | 0 | 9 | 0 | 1.00 | 1.00 | 9/18 = 0.50 | 0.67 |

### Family scoring (CWE family; adjudicated labels; fractions from the stored integer counts)
- A: 1/1 = 1.00, recall 1/17 = 0.06.
- B: 9/10 = 0.90, recall 9/17 = 0.53.
- C: labelled 7/24 = 0.29, recall 7/17 = 0.41, 20 unlabeled.
- C': labelled 7/23 = 0.30, recall 0.41, 18 unlabeled.
- D: labelled 13/30 = 0.43, recall 13/17 = **0.76** (previously double-rounded to 0.77), 20 unlabeled.
- E: labelled 10/16 = 0.625, recall 10/17 = 0.59, 17 unlabeled.
- F: 9/9 = 1.00, recall 0.53.

Family sets are not rebuilt independently, because the family map belongs to the pipeline. Only their fractions are
recomputed.

### Other recorded outputs
- Fix validation runs only on Confirmed findings, so it covered 9 of the 17 vulnerabilities, not all of them: 9 Fix
  Validated, 0 Fix Failed, 0 Inconclusive.
- Cost: LLM 3018 s for 53 units, Semgrep 38 s, PyFlow 0.05 s, validator 9 s.

### Uncertainty
95% intervals are Wilson score intervals on the labelled denominator. They **exclude** unlabeled reports, except the
conservative row, which counts them as wrong.

| Measure | Interval |
|---|---|
| F (Confirmed-only) precision 9/9 | 0.70–1.00 (F has no unlabeled reports) |
| E labeled-only precision 10/12 | 0.55–0.95 |
| E conservative precision 10/33 | 0.17–0.47 |
| E recall 10/17 | 0.36–0.78 |
| D recall 13/17 | 0.53–0.90 |

Paired exact McNemar tests on the 17 vulnerabilities give p = 1.0 for both comparisons:
- E vs B: 4 vulnerabilities only E found, 3 only B found.
- F vs B: 4 vs 4.

**No statistically significant advantage of fusion over a single tool was established.**

## What this shows
- **Generalisation is much lower than on dev data.** PyFlow drops from 1.0/1.0 on dev to 0.90/0.53 here. The fused
  output's recall drops from 0.91–1.0 on the dev sets to 0.59. The dev numbers were fit. This sample does not
  establish general generalisation in either direction.
- **The validator raises labelled precision**: union 0.50 → fused 0.83 → Confirmed-only 1.00. The fused arm (E),
  however, still carries 21 unlabeled reports, 14 of them in patched or decoy files. No labelled-safe case was
  Confirmed, and F had no unlabeled reports. With 9 items this is not evidence of "no false positives" in general.
- **The local 7B LLM is a weak, noisy source**: labeled-only P 0.32, conservative 0.13. It added recall to the union
  (D finds 13 vs PyFlow's 9), but much of that gain was lost again in fusion and validation.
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
- `POST /ledger/transfer` and `POST /media/layout` CWE-352: **two real CSRF vulnerabilities that the validator did not
  reproduce.** Per the dataset's policy the portal cookie is `SameSite=None`, set at login, and our cross-site oracle
  could not reproduce that session setup. The validator removed two true positives. The same failure mode appeared
  in holdout_v1. **`Not Reproduced` is not proof of absence and must never be read as "safe".**

False positives of E (labelled):
- H2-02 (`GET /clinic/documents/{name}`): the validator said Not Reproduced. PyFlow and the LLM both flagged it at
  high confidence, so by the documented rule fusion kept it as "Needs Review (conflict)". Under the author's labels
  this is a true positive (see the adjudication uncertainty above).
- `ledger_service_fixed.py module` CWE-798: a static-only hard-coded-secret report on the patched file. **Disputed
  label:** the patched file still contains literal user passwords (`'AprilDesk7!'`, `'RiverDesk8!'`) used for login.
  So this report can reasonably be argued to be a true positive. The ground truth is kept unchanged. The dispute is
  recorded here and in `docs/FINAL_EVIDENCE_AUDIT.md`.

PyFlow misses also include:
- Missing ownership checks after an identity check: `/clinic/records/{record_id}` calls a `caller()` helper, and
  `/media/assets/{asset_id}` uses a `@member` decorator. Neither compares the owner (CWE-862). PyFlow treated the
  identity read as sufficient.
- Reflected XSS built by string concatenation in a FastAPI route declared `response_class=HTMLResponse` (`/clinic/welcome`).
- Traversal through a method on a module-level store object (`/media/download`, CWE-22 across a class boundary).

## Freeze Exception
- **What changed:**
  - Before the run, `src/analyzer/semgrep_runner.py` was changed to bind-mount only the rules file and the scan
    target, at the same container paths, instead of the whole lab root.
  - Commit `5b04104`, 2026-12-03 05:18:28, about two minutes before the run started. Diff: +6/−3 lines.
  - SHA-256 (CRLF-normalised): `811ea0d6f573a25b1f889382a106cc9a32fbd64bac90e3f4cacd1afce503b974` →
    `4becb6aad0b576caaeb42cd9da8d6bf02fef6880afed1b698a6b1d07344d8455`. Both are recorded in
    `holdout_v2_freeze.json → amendments`.
- **Why:** Semgrep exceeded the frozen 180 s timeout on every dataset with the root mount.
- **Unchanged:** the rules, the flags (including `--no-git-ignore`), the image and the timeout. Semgrep OSS does
  single-file analysis only, so no cross-file context existed to lose.
- **Changed:** the files visible inside the container.
- **Regression evidence** (`results/semgrep_mount_equivalence.json`): identical findings on 4 dev datasets:
  dev_fastapi, dev_flask, holdout_v1 and idioms_v2.
- This is a limited regression test on 4 inputs, **not a proof of equivalence for all inputs**.
- The evaluation therefore used the frozen pipeline **plus one documented Freeze Exception**, not the unmodified
  original freeze.

## Limits of this result
- One synthetic, LLM-authored sample with 17 vulnerabilities, so every number above has a wide confidence interval.
- The labels are incomplete: 21 of E's 33 reports are unlabeled.
- The author and the reviewer are the same AI model, and adjudication was automated.
- The validator uses the author-provided policy (`protected_routes`, `owned_resources`). This is label-adjacent
  information: it says which routes are privileged or owned, though not which are vulnerable. That makes access-control
  checks easier than they would be without a specification.
- holdout_v2 is now spent. Fixing any miss listed above and re-measuring requires a new holdout_v3 from a different
  author, preferably with human labels.
