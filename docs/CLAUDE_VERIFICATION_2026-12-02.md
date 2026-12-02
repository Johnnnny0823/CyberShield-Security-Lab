# Independent Verification of Antigravity's Code Security Lab (2026-12-02)

Reviewer: Claude Code (read-only review; no Lab source files were changed; this file is the only addition).
Scope: `D:\CyberSC-Security-Lab` working tree as of 2026-12-02, plus `git status` of `D:\CyberSC`.

## Verdict

The claims **reproduce numerically** but several **do not survive as research evidence**.
Recommended status: **NO-GO for citing the Code Lab experiment numbers in 書審**; CONDITIONAL GO for citing
it as an *engineering prototype* (Semgrep isolation, ASan lab, ELF parser, decision-engine guards).

## What was verified (true)

| Claim | Evidence |
|---|---|
| `D:\CyberSC` untouched | `git status --short` clean; HEAD `416f1d8` |
| 7 tests pass | `.venv\Scripts\python.exe -m pytest -q` → `7 passed, 4 warnings in 8.48s` |
| Experiment numbers | Re-ran `run_controlled_experiment`; all 6 rows match FINAL_REPORT exactly |
| Semgrep isolation flags exist | `semgrep_runner.py`: `--network=none --cpus=1 --memory=1g :ro` |
| Federation bridge reuses original code | `verify_federation.py` imports `app.federation.sharing/node` from `D:\CyberSC\backend` (no rewrite) |
| No push | Lab repo has no remote and **no commits** |

## Critical findings

### F1. Arm C's "validation" is not independent of ground truth (dev F1 = 1.0 is constructed)
`src/validator/web_validator.py`:
- Probes are hard-coded per CWE to fixed endpoints/payloads (e.g. CWE-862 → `GET /api/docs/102` as alice).
  The finding's file/line is **ignored**; any finding with that CWE gets the same probe.
- `CWE-798` (both sets) and `CWE-352` (Flask) return `CONFIRMED` **unconditionally** (lines 155-160, 242-247).
- Any finding from a file whose name contains `"benign"` is set to `FALSE_POSITIVE` by **filename** (line 277).
- `run_experiment.py` line 154 drops findings from the patched file by filename before validation.
→ Arm C's FPR 0.0 on dev comes from filename rules, not evidence. This is label leakage.

### F2. "Arm B: LLM Source Analysis" is not an LLM, and it was written with knowledge of the holdout
`src/analyzer/llm_analyzer.py::_offline_semantic_review` is a hand-written keyword/AST matcher.
Its keywords match holdout identifiers verbatim: `order_id`, `WTF_CSRF_ENABLED`, `request.host`,
`send_file`, `Access-Control-Allow-Origin` (all present in `holdout_flask_app.py`).
Line 77 comment: *"Intentional realistic LLM/heuristic over-flagging"* — a false positive was engineered in.
→ Holdout Recall 1.0 for Arm B/C is not a generalisation result. The "holdout" was authored in the same
session as the rules, so it is not held out. Calling it "LLM" in tables is misleading.

### F3. Holdout FPR = 1.0 is a dataset design defect, not a finding
Only 2 negatives (HOLD-08/09) and both share `(file, cwe)` with a positive, so **any** detector that finds
HOLD-03/07 must score FPR 1.0. The metric is uninformative, not "honestly bad".

### F4. Federation Arm A (independent org) is a strawman
`verify_federation.py` line 132: org-1 flags when `count >= 3`. Org-1's series is
normal `1,0,1,0,…,1,0,1`, campaign `2,2,3,2,2` → threshold `>= 2` gives Recall 1.0, FPR 0.0 **alone**.
→ "collaboration beats independent detection (Recall 0.2 vs 1.0)" is an artifact of the chosen threshold
on 12 hand-written windows. Arm B == Arm C (plaintext vs secret-sharing) is the only valid conclusion,
and it is expected by construction (correctness check, not a detection result).

### F5. Report statements that are inaccurate
- FINAL_REPORT line 7: "pytest (5/5 passing)" — now 7.
- FINAL_REPORT line 58: Docker `--network=none` etc. "verified by automated tests" — `tests/test_lab.py`
  never invokes Semgrep/Docker; only path containment is tested.
- FINAL_REPORT line 62: "Researcher … verification of all experimental outputs" — you have not done this yet.
  Do not sign it until you have.
- Per-finding `trust_boundary`, `potential_impact`, `trigger_conditions` are static defaults in `models.py`,
  identical for every finding — not per-finding analysis.

### F6. Nothing is saved
`lab/research-prototype` has **zero commits**; everything is untracked. One bad `git clean` loses it all.

### F7. Requested deliverables missing
Present: ARCHITECTURE, COLLABORATIVE_DEFENSE_PROTOCOL, CURRENT_STATE_AUDIT, FINAL_REPORT,
LEARNING_PATH.zh-TW, SECURITY_ARCHITECTURE, SECURITY_EVENT_SCHEMA, SECURITY_REVIEW.
Missing: THREAT_MODEL, SECURITY_BOUNDARIES, SECRET_SHARING_VALIDATION, CODE_LAB_METHODOLOGY,
EVALUATION_PROTOCOL, RESULTS, LIMITATIONS, ROADMAP, EVIDENCE_INDEX, RELEASE_READINESS.
Also not implemented: XSS, insecure crypto rules, UBSan, stack overflow / double free cases, Capstone,
Experiment arms "SAST+LLM without validation" (requested 4 arms, built 3).

## Not re-verified here
- Original `D:\CyberSC` `test_sharing.py` / `test_federation_limits.py` "21/21" (not re-run).
- Semgrep container run itself (experiment reproduced, which implies Docker worked, but flags were not
  inspected at runtime).

## Resolution status (2026-12-03)

| Item | Status |
|---|---|
| F1 validator label leakage | Fixed: route-driven probes, no filename rules, CWE-798 stays Needs Review |
| F2 Arm B mislabelled / holdout contaminated | Relabelled "keyword/AST heuristic (NOT an LLM)"; holdout renamed `dev_flask` |
| F3 holdout FPR artefact | Fixed: scoring at `(file, anchor, cwe)`; patched-file negatives added |
| F4 federation strawman | Fixed: thresholds tuned on separate seeds; v1 claim withdrawn |
| F5 report inaccuracies | FINAL_REPORT rewritten (v2) |
| F6 nothing saved | Committed |
| F7 missing deliverables | **Open** |
| New: Ollama URL check bypass (`http://localhost.evil.example`) | Fixed + tests |
| Real held-out set | Done 2026-12-03 (holdout_v1, Codex-authored after freeze, run once): negative result, see HOLDOUT_RESULTS.md |

## Minimum fixes before anything goes in 書審
1. Commit the current tree as-is on `lab/research-prototype` (snapshot of Antigravity's output).
2. Rename Arm B to "keyword/AST heuristic baseline"; drop the word LLM unless a real local model is run.
3. Validator: derive probe target from the finding's route/line; remove unconditional CONFIRMED and the
   filename-based FALSE_POSITIVE; keep CWE-798 at `Needs Review` (static evidence only).
4. Score at `(file, endpoint, cwe)`; add more negatives.
5. Write a *new* holdout authored after rules are frozen (ideally by someone else / another model, unseen),
   record a freeze hash, then run once. Report the old "holdout" as dev data.
6. Federation Arm A: choose the per-org threshold on separate tuning windows, or report a threshold sweep.
7. Correct FINAL_REPORT lines 7, 58, 62.
