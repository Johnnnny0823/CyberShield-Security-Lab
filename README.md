# CyberShield Code Security Lab

Standalone research prototype for AI-assisted vulnerability analysis, independent evidence validation, and remediation/regression verification. Kept completely separate from `D:\CyberSC` (CyberShield AI).

## V2 status (branch `lab/v2`)
All data is synthetic. Read the results through these documents:
- `docs/V2_REPORT.md`: the main report.
- `docs/HOLDOUT_V2_RESULTS.md`: the single holdout_v2 run.
- `docs/FINAL_EVIDENCE_AUDIT.md`: the final evidence audit.

holdout_v2, one run, 17 vulnerabilities:
- The fused arm made 33 reports: 10 TP, 2 FP and **21 unlabeled**.
- Its labeled-only precision is 10/12 = 83.33%, its conservative precision (unlabeled counted wrong) is
  10/33 = 30.30%, and its **overall precision is unknown**. Recall is 10/17 = 0.59.
- Confirmed-only scored 9/9 (Wilson 95% interval 0.70–1.00), recall 0.53.
- No statistically significant advantage over a single tool was established (McNemar p = 1.0).
- The run used the frozen pipeline plus one documented **Freeze Exception** (Semgrep mounts).
- Labels were cross-checked by AI (the same model as the author), not by human experts.

History note: before publication, the git history was rewritten once for privacy (the author's email was replaced
with a noreply address, and a local path was removed from two old versions of one audit document). Experiment data,
freeze contents and evaluation results did not change, which was verified file by file. Old commit ids quoted in files
are mapped in `docs/HISTORY_REWRITE_NOTE.md`.

Recompute every number from the stored outputs, without rerunning detection:
`.venv\Scripts\python.exe audit\recompute_holdout_v2.py`.

The quickstart below describes the V1 commands. The V2 commands are in `docs/V2_REPORT.md` §11.

## Quickstart (Reproducible Execution)

```powershell
cd D:\CyberSC-Security-Lab

# 1. Run automated test suite (security controls, validator, ELF, ASan)
.\.venv\Scripts\python.exe -m pytest -v

# 2. Run the V1 5-arm comparison on both DEVELOPMENT datasets (V1 held-out results: docs/HOLDOUT_RESULTS.md)
.\.venv\Scripts\python.exe cli.py run-experiment

# 3. Semgrep + route-driven validation of one trusted lab dataset
.\.venv\Scripts\python.exe cli.py validate-web targets/dev_fastapi

# 3b. Secret-sharing protocol checks + federation detection study
.\.venv\Scripts\python.exe cli.py verify-federation

# 4. Read-only ELF hardening analysis
.\.venv\Scripts\python.exe cli.py analyze-elf labs/elf/sample_unhardened.elf
.\.venv\Scripts\python.exe cli.py analyze-elf labs/elf/sample_hardened.elf

# 5. Memory Safety ASan lab
.\.venv\Scripts\python.exe cli.py run-asan-lab labs/memory_safety/oob_write.c
.\.venv\Scripts\python.exe cli.py run-asan-lab labs/memory_safety/uaf.c
```

See [docs/SECURITY_ARCHITECTURE.md](docs/SECURITY_ARCHITECTURE.md) and [docs/FINAL_REPORT.md](docs/FINAL_REPORT.md) for full details.
