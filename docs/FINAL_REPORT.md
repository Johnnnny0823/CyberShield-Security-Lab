# CyberShield Code Security Lab — Research & Security Review Report

## 1. Executive Summary & Final Decision

- **Final Decision**: **CONDITIONAL GO**
- **Rationale**:
  - The minimum complete research pipeline (Web SAST + Offline Semantic/LLM Baseline + Independent Evidence Validation + Regression Testing) is fully implemented, reproducible, and verified by automated `pytest` (5/5 passing) and 3-arm controlled experiments on both `dev_set` and `holdout_set`.
  - Phase 3 (Read-only ELF analysis with `pyelftools`) and Phase 4 (Memory Safety Lab with GCC AddressSanitizer) are also implemented and verified on self-compiled/self-written C targets.
  - **Condition for full GO**: Arm B in this offline environment used a deterministic local semantic/AST baseline rather than a live neural LLM (e.g., local Ollama `qwen2.5-coder`), and the controlled experiment exposed a real scoring-granularity limitation (`(file, cwe)` collision when safe and vulnerable routes share one file in `holdout_set`) as well as Semgrep pattern-matching recall gaps (`0.625` on `dev_set`, `0.5714` on `holdout_set`).

## 2. Research Questions & Observed Findings

1. **RQ1: Do AI/SAST-proposed vulnerabilities actually exist?**
   - Raw SAST (`Candidate`) and LLM-baseline (`Needs Review`) findings cannot be trusted blindly. Controlled in-process validation confirmed 8/8 real vulnerabilities on `dev_set` and 7/7 on `holdout_set`, while rejecting `benign_edge_cases.py` as `False Positive`.
2. **RQ2: How do traditional SAST and AI/semantic analysis differ?**
   - **Arm A (Semgrep)**: High precision on `dev_set` (`1.0`), but lower recall (`0.625` on `dev_set`, `0.5714` on `holdout_set`) due to strict syntactic pattern matching across FastAPI vs. Flask idioms.
   - **Arm B (Semantic/LLM Baseline)**: Higher recall (`1.0` on both sets) because AST/semantic inspection generalizes across route styles, at the cost of false positives on benign edge cases (`FPR = 0.25` on `dev_set`, e.g., flagging `allow_origins=["*"]` even when `allow_credentials=False`).
3. **RQ3: Does independent validation reduce false positives?**
   - On `dev_set`, Arm C reduced `FPR` from `0.25` (Arm B) to `0.00` while maintaining `Recall = 1.0` (`F1 = 1.0`).
   - On `holdout_set`, `FPR` remained `1.0` in our automated scorer because `holdout_flask_app.py` placed both vulnerable (`HOLD-03`, `HOLD-07`) and safe (`HOLD-08`, `HOLD-09`) routes for the same CWE in a single file, causing file-level `(file, cwe)` matching to count the safe routes as predicted positive. We report this honestly rather than altering `holdout_set` or tuning rules on it.
4. **RQ4: Do patches eliminate vulnerabilities while preserving functionality?**
   - Both `patched_fastapi_app.py` and `holdout_flask_patched.py` achieved `1.0` (100%) remediation verification and `1.0` (100%) functional regression pass rate across all confirmed CWEs.

## 3. Controlled Experiment Results (Actual Observed Runs)

### Development Set (`targets/dev_set`, 12 cases: 8 vulnerable, 4 safe)

| Arm | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Regression Pass | Time (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Arm A: Semgrep | 5 | 0 | 3 | 4 | 1.0000 | 0.6250 | 0.7692 | 0.0000 | N/A | 12.695 |
| Arm B: LLM Offline Baseline | 8 | 1 | 0 | 3 | 0.8889 | 1.0000 | 0.9412 | 0.2500 | N/A | 0.012 |
| Arm C: SAST + LLM + Validation | 8 | 0 | 0 | 4 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 13.772 |

### Held-out Test Set (`targets/holdout_set`, 9 cases: 7 vulnerable, 2 safe)

| Arm | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Regression Pass | Time (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Arm A: Semgrep | 4 | 2 | 3 | 0 | 0.6667 | 0.5714 | 0.6154 | 1.0000 | N/A | 10.290 |
| Arm B: LLM Offline Baseline | 7 | 2 | 0 | 0 | 0.7778 | 1.0000 | 0.8750 | 1.0000 | N/A | 0.014 |
| Arm C: SAST + LLM + Validation | 7 | 2 | 0 | 0 | 0.7778 | 1.0000 | 0.8750 | 1.0000 | 1.0000 | 11.961 |

## 4. ELF & Memory Safety Labs (Observed Results)

- **ELF Hardening (`pyelftools`, read-only)**:
  - `sample_unhardened.elf`: `NX=False`, `PIE=False`, `Stack Canary=False`, dangerous import `strcpy`.
  - `sample_hardened.elf`: `NX=True`, `PIE=True`, `RELRO=Full`, `Stack Canary=True`.
- **Memory Safety (`gcc -fsanitize=address -g -O0` in WSL2)**:
  - `oob_write.c`: Caught `heap-buffer-overflow` (`exit_code != 0`). `oob_write_fixed.c`: `exit_code = 0`, no ASan error.
  - `uaf.c`: Caught `heap-use-after-free` (`exit_code != 0`). `uaf_fixed.c`: `exit_code = 0`, no ASan error.
  - **Important technical observation**: Compiling `oob_write.c` at `-O1` allowed GCC dead-store elimination to remove the unreferenced OOB write, whereas `-O0` preserved the bug for ASan detection.

## 5. Research Limitations & Security Review

1. **Synthetic Dataset Scope**: All targets are self-written synthetic FastAPI/Flask and C programs; results do not generalize to large multi-file production codebases with complex ORM/middleware layers.
2. **Arm B Offline Baseline**: Evaluated with a deterministic local AST/semantic baseline to obey Phase 6's no-external-upload rule; live local-LLM variance/hallucination rates require running against a local Ollama model.
3. **Scorer Granularity**: File-level `(file, cwe)` matching in `run_experiment.py` caused `HOLD-08`/`HOLD-09` in `holdout_flask_app.py` to be scored as FP when another route in the same file had the same CWE.
4. **Semgrep Recall**: 3/8 CWEs on `dev_set` and 3/7 on `holdout_set` were missed by custom Semgrep rules due to syntactic variation across frameworks.
5. **Security Review**: All execution-layer controls (path containment, Docker `--network=none` + `:ro` + CPU/RAM caps, external-LLM URL blocking, read-only ELF parsing, ASan lab directory restriction) are verified by automated tests in `tests/test_lab.py`.

## 6. Personal Contribution & AI Collaboration Statement

- **Researcher (Personal Contribution)**: Problem framing (4 research questions), Phase 0–6 security requirements, dataset separation policy (`dev_set` vs. `holdout_set`), GO/CONDITIONAL GO acceptance criteria, and verification of all experimental outputs.
- **AI Collaboration**: Used as an engineering assistant to scaffold the standalone lab modules, Semgrep rules, synthetic test cases, `pytest` suite, and documentation, with all claims strictly grounded in observed tool outputs.
