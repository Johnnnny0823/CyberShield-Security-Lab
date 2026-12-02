# Held-out Results — holdout_v1 (single run, 2026-12-03 01:36 +0800)

Protocol: `docs/HOLDOUT_PROTOCOL.md` (pre-registered, committed at `42f3049` before the run).
Raw output: `results/holdout_v1_run.json` (`freeze_verified: true`). Command: `cli.py run-holdout`.
This file was written after the run; the protocol file was not edited.

## Metrics (35 labelled locations: 12 vulnerable, 23 safe)

| Arm | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Unlabelled preds | Fix validated | Regression |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| A: Semgrep custom rules | 2 | 3 | 10 | 20 | 0.400 | 0.167 | 0.235 | 0.130 | 0 | – | – |
| B: keyword/AST heuristic (not LLM) | 4 | 4 | 8 | 19 | 0.500 | 0.333 | 0.400 | 0.174 | 4 | – | – |
| A+B, no validation | 4 | 4 | 8 | 19 | 0.500 | 0.333 | 0.400 | 0.174 | 4 | – | – |
| C strict (Confirmed only) | 2 | 0 | 10 | 23 | 1.000 | 0.167 | 0.286 | 0.000 | 0 | 1.0 (2/2) | 1.0 (2/2) |
| C lenient (Confirmed + Needs Review) | 2 | 0 | 10 | 23 | 1.000 | 0.167 | 0.286 | 0.000 | 2 | 1.0 (2/2) | 1.0 (2/2) |

Compare dev sets (same frozen tools): A recall 0.625 / 0.571, B recall 1.0 / 1.0, C strict F1 0.933 / 0.833.

## What happened

**Discovery is the bottleneck.** Across both detectors, only 4 of the 12 planted bugs produced a candidate
at the right location: two CWE-306 (H-06, H-10), one CWE-89 (H-07) and one CWE-352 (H-09). Nothing was found for path traversal
(2 bugs), Host header (1), CORS via `allow_origin_regex` (1), object-level authorization (2) or the
hardcoded `MAINTENANCE_KEY` (1). The dev-set recall did not transfer: Semgrep rules and heuristic keywords
match the idioms they were written against (`os.path.join`, `send_file`, `allow_origins=["*"]`,
`SECRET_KEY`, `doc_id`), and Codex used different ones (`Path / name`, `allow_origin_regex`, `MAINTENANCE_KEY`).

**Validation removed every false positive it saw** (A+B: 4 FP → C: 0 FP). It refuted Semgrep's CWE-306
flags on the fixed apps and the decoy `POST /admin/reindex`, all of which reject unauthenticated requests.
The two Confirmed bugs (`POST /shop/admin/promotion`, `POST /notes/admin/publish`) were also shown fixed in the
patched apps, and their functional checks passed.

**Validation also threw away two real bugs**, both from harness gaps pre-registered before the run:
- H-07 SQLi in `notes_app.py` (inside `LIKE '%...%'`): the boolean payload pair showed no difference → marked
  False Positive. Pre-registered gap #2.
- H-09 CSRF on `POST /notes/{note_id}/title`: the probe sends no form body, so the app answered 400 → marked
  False Positive. Pre-registered gap #4.
So the "False Positive" status from a probe is not reliable evidence of safety (FINAL_REPORT limitation #5
was correct and matters in practice).

Pre-registered gap #1 (`.replace()` route) had no effect: no candidate was raised in that function.
Gap #3 (functional checks needing body/env) had no effect: the related findings were not Confirmed.

## Answer to the research questions on this evidence

- RQ1 (do proposed vulnerabilities exist?): of 8 labelled candidates, 4 were real. Raw tool output cannot
  be trusted, confirming the premise.
- RQ3 (does independent validation reduce false positives?): **yes on this set (FPR 0.174 → 0)**, but it
  also discarded 2 of 4 true candidates, so recall fell from 0.333 to 0.167 and F1 fell from 0.400 to 0.286.
  Net effect on F1 is negative here.
- RQ2/RQ1 combined: the pipeline as built **does not generalise** to code written in idioms it has not seen.
  Dev-set numbers overstated it substantially.

## Limitations of this held-out set

- One author (Codex), 5 small files, 35 locations. Confidence intervals would be very wide; no significance claims.
- Labels are Codex's and were not independently reviewed by a human.
- Codex was told, not technically prevented, from reading other files; its event log shows no commands.

## What may and may not be done next

- This set is now **spent**. Any rule, heuristic or probe change made after reading this file turns
  holdout_v1 into development data. A new held-out set (holdout_v2, different author) is required to
  measure any improvement.
- Fixing the pre-registered gaps is legitimate engineering, but must be reported as "after seeing
  holdout_v1" and evaluated on holdout_v2.
