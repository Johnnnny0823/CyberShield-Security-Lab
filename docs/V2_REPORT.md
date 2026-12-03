# CyberShield Security Research Suite — V2 technical report

Date: 2026-12-03 · Branch `lab/v2` (V1 is preserved at `d3ca0fd`) · D:\CyberSC main was not modified.

All targets, telemetry and organisations here are **synthetic or fixtures**. Nothing describes a real
enterprise deployment. "Validated" means *validated automatically by the lab's sandbox oracles*. It does
**not** mean a human researcher reproduced the finding by hand, unless the text says so.

## 1. What changed from V1, in one table

| Area | V1 | V2 |
|---|---|---|
| Dynamic validation | target code `import`ed into the controller process | isolated Docker sandbox; the controller exchanges JSON only |
| Validation criterion | partly HTTP status | content oracles; status is used only to recognise errors; `Inconclusive` when the evidence is insufficient |
| Static analysis | Semgrep plus a keyword heuristic | PyFlow: framework-aware routes, inter-procedural taint, aliases, guards, authorization semantics |
| "LLM" | a keyword/AST heuristic labelled as an LLM (the Ollama path never ran) | a real local model, qwen2.5:7b via a loopback Ollama, schema-constrained, candidate evidence only |
| Evidence combination | union | fusion with CWE families, conflict records and explicit status rules |
| Binary | pyelftools protections | plus Capstone disassembly and a readelf cross-check (0 field mismatches) |
| Memory safety | 2 ASan cases (exit codes recorded wrongly) | 7 sanitizer cases (ASan/UBSan) with fixed twins |
| Federation | 12-window toy data, fixed threshold | multi-organisation study: tuning and test split, dropout, replay, malicious inflation, cost |
| Analytics | none | rolling mean / Z / EWMA baselines vs Isolation Forest, leak-free split, plus a federation feed |
| Integration | none | a unified `SecurityEvent`, a decision engine, SARIF 2.1.0 and STIX 2.1 export with self-checks |

## 2. Architecture

```mermaid
flowchart LR
  subgraph Untrusted["Untrusted inputs"]
    SRC[Target source code]
    BIN[ELF binaries]
    CS[C memory-safety cases]
  end
  subgraph Static["Static evidence (no execution)"]
    SG[Semgrep, WSL]
    PF[PyFlow AST taint]
    LLM[qwen2.5:7b, loopback Ollama\nJSON schema, no tools]
  end
  subgraph Sandbox["Docker sandbox: no network, read-only rootfs,\nuid 65534, memory/pids/cpu limits"]
    H[harness.py\nloads the app, serves requests]
  end
  SRC --> SG & PF & LLM
  SG & PF & LLM --> FU[Fusion\nfamilies, conflicts, status rules]
  FU -- candidates --> VA[ValidatorV2\ncontent oracles + patch check]
  VA <-- JSON lines over stdin/stdout --> H
  VA --> FU
  BIN --> ELF[ELF v2: pyelftools + Capstone\nreadelf cross-check]
  CS --> MEM[WSL clang ASan/UBSan runner]
  FED[Federation study\nreal NodeState secret sharing] --> ANA[Analytics study]
  FU & ELF & MEM & FED & ANA --> SE[SecurityEvent + decide()]
  SE --> OUT[integration_bundle.json\nSARIF · STIX · Dashboard /lab]
```

## 3. Threat model and security boundary

Assets: the analyst's machine, its credentials and private data, and the integrity of the reported results.

| Threat | Control | Residual risk |
|---|---|---|
| Malicious target code runs during analysis | Static modules only parse it (AST/tokens). Dynamic code runs only inside the sandbox: `--network none`, `--read-only` plus a tmpfs `/work`, `--user 65534`, `--cap-drop ALL`, `no-new-privileges`, memory, pids and CPU limits, and a session deadline. A test asserts that PyFlow never imports the target. | A container escape via a kernel or Docker bug is out of scope. Docker Desktop on Windows runs in a WSL2 VM, which adds one boundary. |
| Target exfiltrates data | No network in the sandbox. The LLM endpoint is restricted to loopback in code (`check_loopback`). | Ollama itself is trusted. |
| Prompt injection through the code under review | Comments and docstrings are removed before prompting (v2.2). The code is wrapped as data, the model has no tools, the output must match a JSON schema, and items with an unknown CWE or a line outside the unit are dropped and counted. | Injection through string literals or identifiers can still bias the *candidates*; candidates never become Confirmed without a sandbox oracle. |
| Label leakage / overfitting | The analyzer is tested to contain no dataset names. Labels are read only in scoring. The pipeline was frozen (sha256 of the files, model digest, image ids) before holdout_v2 existed. holdout_v2 has a different author, is technically isolated, and has an AI label cross-check (same model as the author). | The dev idioms were written by the same team as PyFlow (documented). The validator reads the author's policy (label-adjacent). One Freeze Exception (Semgrep mounts) before the run. |
| Untrusted holdout author (Codex) | Ran in a throwaway container that mounts only its work folder and a read-only auth file. Its output is parsed as JSON and written as text. It runs only inside the sandbox. | — |
| Federation participant misbehaviour | See `V2_FEDERATION_REVIEW.md`: replay blocked, n-of-n privacy against m−1 nodes. **Not** resistant to inflated inputs or dropout. | One shared client token; no TLS; no range proofs. |

```mermaid
sequenceDiagram
  participant C as Controller (trusted)
  participant D as Docker sandbox (untrusted code)
  C->>D: docker run --network none --read-only --user 65534 ...
  C->>D: {"op":"load","file":"app.py","framework":"flask"}
  D-->>C: {"ok":true}
  C->>D: {"op":"request","method":"GET","path":"/files","params":{"name":"../canary"}}
  D-->>C: {"status":200,"text":"..."}
  Note over C: oracle compares *content*<br/>(canary token present?)<br/>status only flags errors
  C->>D: same probe on the patched app
  D-->>C: response
  Note over C: Fix Validated / Fix Failed / Fix Inconclusive<br/>+ functional checks on the patched app
```

## 4. Validation verdicts

| Verdict | Meaning |
|---|---|
| Confirmed | a content oracle observed the effect (canary content leaked, boolean differential, unescaped marker, cross-user content, unauthenticated equals authenticated content, cross-site cookie-only state change, reflected Host/Origin) |
| Not Reproduced | the oracle ran with valid preconditions and saw no effect |
| Inconclusive | the preconditions could not be met (for example, a privileged request was refused, or a signed session cannot be minted) |
| Static only | the CWE has no dynamic oracle (798, 327, 328, 916, 330) |

Fusion statuses: Confirmed · Needs Review (corroborated: ≥2 static sources agree, the oracle did not confirm) ·
Candidate (one static source) · Needs Review (conflict: the oracle says Not Reproduced but static sources disagree) ·
Not Reproduced.

## 5. Secret-sharing flow (federation)

```mermaid
sequenceDiagram
  participant O1 as Org 1
  participant O2 as Org 2
  participant N as Nodes A/B/C
  participant K as Coordinator
  O1->>O1: x1 = s1a + s1b + s1c (mod 2^61−1), CSPRNG shares
  O2->>O2: x2 = s2a + s2b + s2c
  O1->>N: one share per node (nonce, round id)
  O2->>N: one share per node
  N->>N: reject replay / unknown participant / missing participant
  N->>K: local sums
  K->>K: total = Σ local sums = x1 + x2
  K-->>O1: threshold alert on the total only
```

## 6. Results

### 6.1 Code Lab (dev data — not a generalisation claim)
Full table: `results/v2_experiment.md` (LLM prompt v2.2, comments stripped). Exact (file, anchor, CWE) scoring:

Cells without unlabeled reports show labeled-only P / R. Cells with unlabeled reports show **labeled-only P /
conservative P / R (number of unlabeled reports)**, where conservative P counts every unlabeled report as wrong.
Overall precision is unknown wherever unlabeled reports exist (see "unlabeled reports" in
`docs/HOLDOUT_V2_RESULTS.md`). Values come from integer counts (`audit/holdout_v2_recount.json →
dev_sets_from_stored_counts`) and are rounded once, half-up.

| Dataset | A Semgrep | B PyFlow | C LLM | D Union | E Fused | F Confirmed |
|---|---|---|---|---|---|---|
| dev_fastapi | 0.83 / 0.63 | 1.00 / 0.89 / 1.00 (1) | 0.50 / 0.20 / 0.50 (12) | 0.62 / 0.31 / 1.00 (13) | 0.89 / 0.44 / 1.00 (9) | 1.00 / 0.88 |
| dev_flask | 1.00 / 0.57 | 1.00 / 0.71 | 0.45 / 0.31 / 0.71 (5) | 0.54 / 0.39 / 1.00 (5) | 0.88 / 0.64 / 1.00 (3) | 1.00 / 0.71 |
| holdout_v1 (now dev) | 0.40 / 0.17 | 1.00 / 1.00 | 0.47 / 0.21 / 0.67 (21) | 0.52 / 0.27 / 1.00 (21) | 0.92 / 0.43 / 1.00 (15) | 1.00 / 0.92 |
| idioms_v2 | 0.63 / 0.22 | 1.00 / 1.00 | 0.47 / 0.26 / 0.61 (24) | 0.56 / 0.35 / 1.00 (24) | 0.75 / 0.49 / 0.91 (15) | 1.00 / 0.94 / 0.74 (1) |

(The previous version of this table listed dev_flask C as 0.46. That was double-rounded: 5/11 = 0.4545 → 0.455 →
0.46. The correct value is 0.45.)

Reading: PyFlow was developed against these sets, so its 1.0 values are **fit to dev data**, not evidence of
generalisation. The validator raises labeled-only precision from the union's 0.52–0.62 to 0.75–0.92. Conservative
precision rises from 0.27–0.39 to 0.43–0.64. Confirmed-only gives labeled-only precision 1.0 (one unlabeled report
on idioms_v2) at a recall cost. The LLM alone stays near 0.5 labeled-only precision. Fix validation: 27 Fix Validated,
0 Fix Failed, 1 Fix Inconclusive. Cost per dataset: Semgrep 9–13 s, PyFlow < 0.1 s, LLM 255–949 s, validator 7–10 s.

### 6.2 Binary
`results/elf_crosscheck.json`: three build variants. Our NX, RELRO, PIE, entry, section and segment counts
match `readelf` field for field (**0 mismatches**). FORTIFY is reported as unknown (None) for static binaries
instead of guessing.

### 6.3 Memory safety
`results/memory_lab_v2.json`: stack overflow, heap overflow, double free, integer-overflow allocation and signed
overflow (UB). **7/7 detected** by ASan/UBSan. All fixed twins are clean (the int-overflow fix exits with 2 by
design, after rejecting the size). No exploit or shellcode was written.

### 6.4 Analytics (synthetic telemetry)
Test seeds 100–104, thresholds tuned on validation seeds 0–4 at ≤ 5 false alarms per day:

| Detector | Event recall | Point F1 | False alarms/day | Delay (min) |
|---|---|---|---|---|
| Rolling mean | 0.46 | 0.08 | 5.8 | 6.4 |
| Rolling Z | 0.68 | 0.07 | 7.1 | 1.2 |
| EWMA Z | 0.72 | 0.04 | 7.0 | 4.1 |
| Isolation Forest | **0.84** | **0.44** | 5.1 | 8.4 |

The baselines stay over budget on the test seeds. Rolling baselines absorb long attacks (low point recall).
Federation feed: a pooled 10-organisation rolling Z reaches F1 0.45, against 0.20 for a single organisation.

### 6.5 Federation
`docs/V2_FEDERATION_REVIEW.md`. Secret sharing equals the plaintext sum in accuracy (B = C). The benefit is
privacy, not detection. n-of-n is fragile under dropout. Inflated inputs are not resisted.

### 6.6 Holdouts
`docs/HOLDOUT_RESULTS.md` (V1) and `docs/HOLDOUT_V2_RESULTS.md` (V2, one run). holdout_v2, exact scoring, adjudicated labels:

| Arm | Reports | TP | FP | Unlabeled | Labeled-only P | Conservative P | Overall P | R | F1 |
|---|---|---|---|---|---|---|---|---|---|
| A Semgrep | 1 | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 | 1/17 = 0.06 | 0.11 |
| B PyFlow | 10 | 9 | 1 | 0 | 0.90 | 0.90 | 0.90 | 9/17 = 0.53 | 0.67 |
| C LLM | 46 | 6 | 13 | 27 | 6/19 = 0.32 | 6/46 = 0.13 | unknown | 6/17 = 0.35 | 0.33 |
| D Union | 53 | 13 | 13 | 27 | 13/26 = 0.50 | 13/53 = 0.25 | unknown | 13/17 = 0.76 | 0.60 |
| E Fused + validator | 33 | 10 | 2 | 21 | 10/12 = 83.33% | 10/33 = 30.30% | unknown | 10/17 = 0.59 | 0.69 |
| F Confirmed only | 9 | 9 | 0 | 0 | 9/9 = 1.00 | 1.00 | 1.00 (9 items) | 9/17 = 0.53 | 0.69 |

**Method E:**
- Evaluation coverage 12/33 = 36.36%; unlabeled rate 21/33 = 63.64%.
- Where the 21 unlabeled reports are: 9 in patched files, 5 in the safe decoy file, 7 elsewhere.
- 83.33% is the precision over labelled reports only, not an overall precision.
- 30.30% is a lower bound that assumes every unlabeled report is wrong, not a confirmed precision.
- Overall precision is unknown.

Other points:
- D's recall and F1 were previously shown as 0.77 and 0.61 (double-rounded). They are 0.76 and 0.60.
- The dev-set values do not carry over.
- Validation buys labelled precision, but its Not Reproduced verdict also removed two real CSRFs.
- F's 9/9 has a Wilson 95% interval of 0.70–1.00.
- E vs PyFlow: McNemar p = 1.0, so no significant advantage was established.
- Against the author's original labels E is labeled-only 0.92 / conservative 0.33 / recall 0.61
  (`results/holdout_v2_sensitivity.json`, `audit/holdout_v2_recount.json`).

## 7. Withdrawn conclusions
1. "Collaboration raised detection recall from 0.2": an artefact of a fixed ≥3 threshold; at ≥2 everything is detected.
2. "LLM analysis" in V1: it was a keyword/AST heuristic.
3. V1 dev-set scores as evidence of generalisation: the holdout_v1 run showed that discovery is the bottleneck.
4. V1 ASan exit codes: `wsl -- bash -c "...$?..."` was expanded by the outer shell, so every exit code was recorded as 0.

## 8. Negative results
- holdout_v1 (V1 pipeline): Semgrep recall 0.17, the V1 heuristic 0.33. Validation removed every false positive, but also 2 true positives.
- The 7B local LLM alone is low precision and proposes candidates on already-patched files. It is useful only as candidate evidence.
- The first LLM dev run leaked labels through `# VULN` comments. The numbers from that run are discarded; v2.2 strips comments.
- Secret sharing gives no accuracy gain, fails under dropout and accepts inflated inputs.
- Rolling baselines absorb sustained attacks.
- Flask signed sessions cannot be minted by the validator, so related CSRF checks end Inconclusive.
- PyFlow on idioms_v2: the idioms were written after PyFlow existed, and route names hint at the class.
- **Freeze Exception:** the frozen pipeline was modified once before the holdout run.
  - What and when: `semgrep_runner.py`, commit `5b04104`, 05:18:28, about two minutes before the run.
  - Hashes: `811ea0d6…b974` → `4becb6aa…8455`.
  - Why: Semgrep exceeded its frozen 180 s timeout because the whole lab root was bind-mounted.
  - The change: only the rules and the target are mounted now. Rules, flags, image and timeout are unchanged.
  - Regression evidence: findings were identical on 4 dev sets (`results/semgrep_mount_equivalence.json`). That is
    a limited regression test, not a proof of equivalence for all inputs.
  - The formal evaluation therefore did not use the unmodified original freeze. Record:
    `holdout_v2_freeze.json → amendments`.
- holdout_v2: two real CSRF vulnerabilities were not reproduced by the validator (SameSite=None session). Not
  Reproduced is not evidence of safety.
- holdout_v2: 21 of the fused arm's 33 reports are unlabeled, 14 of them in patched or decoy files. Its overall
  precision is unknown. Under the assumptions that the labels are correct, the scoring unit is consistent and each
  unlabeled report is either right or wrong, it lies between 10/33 = 30.30% and 31/33 = 93.94%; this is not a
  confidence interval. (An earlier version wrongly gave 30.30%–83.33%; see `docs/ERRATA.md`.)

## 9. Limitations
- Python web code (Flask/FastAPI) only, small single-file apps. Taint is intra-module.
- Every dataset is synthetic and LLM-authored. holdout_v2 is only one sample: 17 vulnerabilities after adjudication
  (18 under the author's labels), 44 labelled cases.
- Ground truth is incomplete. The labels do not enumerate every route × CWE, so unlabeled reports exist in every arm
  that reports outside the 44 cases, and no population TN or FPR can be computed.
- The holdout author and the label reviewer are the same AI model (Codex gpt-6.1-sol), so their errors may be
  correlated. The one disagreement (H2-02) was adjudicated automatically by the AI assistant, without human expert
  review. The adjudication is uncertain: non-reproduction plus a framework-routing argument is not proof of absence.
  Both label sets are therefore reported.
- The validator reads the author-provided policy (`protected_routes`, `owned_resources`). This is label-adjacent
  information: it reveals which routes are privileged or owned, though not which are vulnerable. That creates a risk
  of evaluation bias for access-control checks.
- The author prompt was written by the pipeline developer and fixes the CWE list and policy schema to the pipeline's
  scope. Results only describe performance inside that scope.
- Statistics: E vs PyFlow McNemar p = 1.0. F's 9/9 Confirmed-only precision has a Wilson 95% interval of
  0.70–1.00, computed on labelled reports (F has none unlabeled). No general generalisation, zero-day or real-world
  protection claim follows from this sample.
- The CWE set is limited to 13 ids. Business-logic flaws are out of scope.
- The local LLM costs about 44 s per unit on an RTX 3050 4 GB.
- The federation study uses Poisson counts. Real campaign structure may differ.

## 10. Contribution and AI-collaboration statement
- V1 was implemented by Google Antigravity (an AI agent) and audited by Claude Code. V2 was designed and implemented by
  Claude Code (Anthropic) under the project owner's goals, which GPT helped formulate.
- holdout_v2 was written by OpenAI Codex (gpt-6.1-sol) in an isolated container. Its labels were cross-checked by a
  second, separate Codex session (the same model) that saw only the code, the policy and the unlabelled candidates.
  The one disagreement was adjudicated automatically by Claude Code. No human expert reviewed the labels.
  Disagreements are recorded in `docs/holdout_provenance/v2/holdout_v2_label_review.json`.
- All "Confirmed"/"Validated" statements are automatic oracle results. The project owner has not independently
  re-verified each finding, unless a section explicitly says so.

## 11. Reproduction
```powershell
cd D:\CyberSC-Security-Lab
.venv\Scripts\python.exe -m pytest tests\test_v2.py -q
.venv\Scripts\python.exe scripts\run_llm_v2.py targets\dev_fastapi targets\dev_flask targets\holdout_v1 targets\idioms_v2
.venv\Scripts\python.exe scripts\experiment_v2.py targets\dev_fastapi targets\dev_flask targets\holdout_v1 targets\idioms_v2
.venv\Scripts\python.exe scripts\elf_crosscheck.py
.venv\Scripts\python.exe scripts\run_memory_lab_v2.py
.venv\Scripts\python.exe scripts\run_analytics.py
.venv\Scripts\python.exe scripts\build_bundle.py
.venv\Scripts\python.exe scripts\holdout_v2.py run   # once; verifies the freeze first
```
Requirements: Docker Desktop (sandbox image `cybersc-lab-sandbox`), WSL2 with clang and Semgrep, and Ollama with `qwen2.5:7b`.
