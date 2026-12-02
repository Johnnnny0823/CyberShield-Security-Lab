# CyberShield Code Security Lab — Research & Security Review Report (v2, 2026-12-03)

> v1 was written by Antigravity on 2026-12-02 (git `62975b9`). An independent review
> (`docs/CLAUDE_VERIFICATION_2026-12-02.md`) found that its headline results came from label
> leakage and a strawman baseline. This v2 replaces the result sections. v1 numbers are kept in §6
> for the record and must not be cited.

## 1. Decision

- **Engineering prototype: CONDITIONAL GO.** The pipeline runs end to end, 14 automated tests pass,
  execution-layer controls are tested, ELF and ASan labs work on self-authored targets.
- **Held-out result (holdout_v1, Codex-authored blind to the rules, single run 2026-12-03): negative.**
  Recall 0.167 (Semgrep) / 0.333 (heuristic) / 0.167 (with validation). Validation cut FPR from 0.174 to 0,
  but also discarded 2 of 4 true candidates, so F1 fell 0.400 → 0.286. The pipeline does not generalise to
  unseen coding idioms; dev-set numbers overstated it. Details: `docs/HOLDOUT_RESULTS.md`.
- **What can be cited in 書審:** the method (freeze → blind held-out → pre-registered gaps → one run) and the
  honest negative result. Do not cite dev-set F1 as a capability. Arm B is not an LLM.

## 2. What the v2 pipeline does

| Step | Implementation | Notes |
|---|---|---|
| Discover (A) | Semgrep 1.187.0 in `cybershield-worker:0.1.0`, `--network=none --cpus=1 --memory=1g`, workspace mounted `:ro` | Raw findings are `Candidate` |
| Discover (B) | `_offline_semantic_review` keyword/AST heuristic | **Not an LLM.** Keywords were written knowing both datasets |
| Correlate | Dedup by `(file, anchor, cwe)`; anchor = route `METHOD /path`, `func:<name>` or `module` (`src/validator/anchors.py`) | v1 used `(file, cwe)` |
| Validate | `src/validator/web_validator.py`: probe chosen from the finding's own route; no filename rules; CWE-798 never auto-confirmed; CWE-306/862 need the dataset's declared security policy | Probe found evidence → `Confirmed`; attack rejected → `False Positive` (probe-level, not proof of absence); no applicable probe → `Needs Review` |
| Remediate / Retest | Same probe re-run on the paired patched app at the same anchor (`fix_validation`) | |
| Regression | Functional checks declared in `targets/*/manifest.json`, run on the patched app | |

## 3. Results (development data only)

Run: `.\.venv\Scripts\python.exe cli.py run-experiment` → `results/web_experiment.json` (2026-12-03).
Env: Windows 11, Python 3.12.10, fastapi 0.165.0, starlette 1.10.0, flask 3.1.3, Semgrep 1.187.0 (container).
Time for A includes Docker start-up.

### dev_fastapi (20 cases: 8 vulnerable, 12 safe)

| Arm | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Fix validated | Regression | Time (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| A: Semgrep custom rules | 5 | 1 | 3 | 11 | 0.833 | 0.625 | 0.714 | 0.083 | – | – | 54.0 |
| B: keyword/AST heuristic (not LLM) | 8 | 1 | 0 | 11 | 0.889 | 1.000 | 0.941 | 0.083 | – | – | 0.02 |
| A+B, no validation | 8 | 2 | 0 | 10 | 0.800 | 1.000 | 0.889 | 0.167 | – | – | 54.0 |
| C strict (Confirmed only) | 7 | 0 | 1 | 12 | 1.000 | 0.875 | 0.933 | 0.000 | 1.0 | 1.0 | 54.6 |
| C lenient (Confirmed + Needs Review) | 8 | 0 | 0 | 12 | 1.000 | 1.000 | 1.000 | 0.000 | 1.0 | 1.0 | 54.6 |

### dev_flask (formerly "holdout_set"; 16 cases: 7 vulnerable, 9 safe)

| Arm | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Fix validated | Regression | Time (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| A: Semgrep custom rules | 4 | 0 | 3 | 9 | 1.000 | 0.571 | 0.727 | 0.000 | – | – | 42.8 |
| B: keyword/AST heuristic (not LLM) | 7 | 0 | 0 | 9 | 1.000 | 1.000 | 1.000 | 0.000 | – | – | 0.01 |
| A+B, no validation | 7 | 0 | 0 | 9 | 1.000 | 1.000 | 1.000 | 0.000 | – | – | 42.8 |
| C strict (Confirmed only) | 5 | 0 | 2 | 9 | 1.000 | 0.714 | 0.833 | 0.000 | 1.0 | 1.0 | 44.1 |
| C lenient (Confirmed + Needs Review) | 7 | 0 | 0 | 9 | 1.000 | 1.000 | 1.000 | 0.000 | 1.0 | 1.0 | 44.1 |

### What these numbers do and do not show

- The two false positives removed by validation on dev_fastapi are concrete: Semgrep flagged the
  **patched** CSRF endpoint (probe: request without token → 403), and the heuristic flagged the benign
  `allow_credentials=False` CORS config (probe: no `Allow-Credentials`). Both were refuted by a probe
  at the finding's own route, not by a filename.
- Strict C loses recall exactly where no dynamic probe exists: hardcoded secrets (CWE-798, both sets)
  and the Flask `WTF_CSRF_ENABLED=False` config with no cookie-authenticated state-changing route.
  These stay `Needs Review` by design.
- Heuristic B's perfect recall is not evidence of anything: its keywords were written against these
  files. On dev_flask, A+B with no validation already scores 1.0, so validation cannot show a benefit there.
- 36 labelled locations in two small synthetic apps. Validator, labels v2 and manifests were all
  designed after v1 results were seen.

### Federation (Module D) — `cli.py verify-federation` → `results/federation_experiment.json`

- Protocol (reuses `D:\CyberSC\backend\app\federation` read-only): 3 orgs × 2 nodes, reconstructed sum
  equals plaintext; replay rejected (409); out-of-range input rejected; dropout fails closed.
- v1's "independent Recall 0.2 vs collaborative 1.0" is withdrawn: it used org-1 threshold `>=3`;
  `>=2` gives Recall 1.0, FPR 0.0 on the same 12 windows. The 12-window toy is now a correctness check only.
- New synthetic study: Poisson background (λ=1) per org; during campaign windows each org gets an extra
  Poisson(r). Thresholds tuned on seeds 0–9, evaluated once on seeds 100–109 (480 windows per r).

| campaign rate r per org | A: single org (mean of 3), F1 / FPR | B: pooled plaintext, F1 / FPR | C: secret-shared sums equal B |
|---:|---|---|---|
| 0.5 | 0.426 / 0.755 | 0.465 / 0.359 | yes |
| 1.0 | 0.490 / 0.412 | 0.567 / 0.366 | yes |
| 2.0 | 0.635 / 0.226 | 0.822 / 0.034 | yes |
| 4.0 | 0.826 / 0.094 | 0.973 / 0.006 | yes |

  Pooling helps most at moderate per-org signal. This follows from summing independent noise and is
  shown here only on synthetic Poisson data with a campaign that hits every org equally; it says nothing
  about real cross-organisation traffic. Secret sharing changes cost and privacy, not detection (C = B by construction).

## 4. ELF & Memory Safety (unchanged from v1; covered by passing tests)

- `sample_unhardened.elf`: NX=False, PIE=False, canary=False, imports `strcpy`. `sample_hardened.elf`:
  NX=True, PIE=True, RELRO=Full, canary=True. Missing hardening is not reported as an exploitable bug.
- `oob_write.c` → ASan `heap-buffer-overflow`; `uaf.c` → `heap-use-after-free`; fixed versions exit 0.
  Built with `gcc -fsanitize=address -g -O0` in WSL2 (at `-O1` GCC removed the dead OOB store).
- Not done: stack overflow, double free, integer overflow cases, UBSan, Capstone, Ghidra.

## 5. Limitations

1. One small held-out set (holdout_v1: 5 files, 35 locations, one AI author, labels not human-reviewed).
   It is now spent; measuring any improvement needs holdout_v2 from a different author.
2. Arm B is a heuristic. The localhost-Ollama LLM path exists but has never been run.
3. The validator imports targets **in-process with no sandbox**; it is restricted to manifest-listed,
   self-authored files under `targets/`. It must not be pointed at untrusted code.
4. Probes are single-request heuristics: SQLi only on query parameters; traversal assumes the app file is
   within 3 levels of the served directory; CORS checks one GET route for module-level findings.
5. `False Positive` from a probe means "this attack was rejected", not "the code is safe".
6. Label HOLD-02 (Flask CSRF config) is questionable and is flagged for human review in its ground truth.
7. `tests/test_lab.py` does not run Semgrep/Docker; the container flags are verified by code reading and by
   the experiment running, not by a dedicated test.
8. Requested documents still missing: THREAT_MODEL, SECURITY_BOUNDARIES, SECRET_SHARING_VALIDATION,
   CODE_LAB_METHODOLOGY, EVALUATION_PROTOCOL, RESULTS, LIMITATIONS, ROADMAP, EVIDENCE_INDEX, RELEASE_READINESS.

## 6. v1 numbers (withdrawn, kept for transparency)

v1 reported dev Arm C F1 = 1.0 and holdout FPR = 1.0 at `(file, cwe)` granularity. Arm C's dev result came
from filename-based False Positive marking and unconditional Confirmed for CWE-798; the holdout FPR came from
two negatives sharing `(file, cwe)` with positives. See git `62975b9` and the verification document.

## 7. Contribution statement

- **Researcher**: research questions, Phase 0–6 requirements, integrity rules, decision to audit and revise
  the v1 results. *Verification of outputs: to be completed by the researcher before citing; not yet done.*
- **Antigravity (AI)**: v1 code, rules, datasets, docs.
- **Claude Code (AI)**: independent review; v2 validator, anchors, scorer, labels v2, federation study,
  loopback-URL fix, this report.
