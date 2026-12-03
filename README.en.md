# CyberShield Code Security Lab

[中文版（主要版本）](README.md)

Standalone research prototype for AI-assisted vulnerability analysis, independent evidence validation, and remediation/regression verification. Kept completely separate from the CyberShield main repository (CyberShield AI); it is not merged into it.

> **⚠ Safety notice: this repository contains deliberately vulnerable code.**
> - `targets/` holds small synthetic Flask/FastAPI apps with planted vulnerabilities (SQL injection, path traversal,
>   XSS, missing authentication/authorization, CSRF, hard-coded credentials, weak hashing/randomness, permissive CORS
>   and others). The hard-coded "credentials" are fake test
>   literals, not real secrets.
> - `labs/memory_safety/` and `labs/elf/` hold C programs with planted memory-safety bugs and sample ELF binaries.
> - They exist only as research and test data for the analyzers in this repository. **Do not deploy them, do not use
>   them in production, and do not expose them to any network.**
> - None of the targets starts a network server. The V2 validator runs them inside Docker with `--network=none`,
>   a read-only root filesystem, dropped capabilities and an unprivileged user (`src/sandbox/runner.py`). The V1
>   command `cli.py validate-web` imports a target in-process through an in-memory test client (no listening port),
>   so run it only on the bundled datasets. The memory-safety lab compiles and runs the C cases locally under
>   ASan/UBSan in WSL.
> - This repository adds no exploit tooling beyond the request checks needed to confirm the planted bugs.

## V2 status (branch `lab/v2`)
All data is synthetic. Read the results through these documents:
- `docs/V2_REPORT.md`: the main report.
- `docs/HOLDOUT_V2_RESULTS.md`: the single holdout_v2 run.
- `docs/FINAL_EVIDENCE_AUDIT.md`: the final evidence audit.

holdout_v2, one run, 17 vulnerabilities:
- The fused arm made 33 reports: 10 TP, 2 FP and **21 unlabeled**.
- Its labeled-only precision is 10/12 = 83.33%, its conservative precision (unlabeled counted wrong) is
  10/33 = 30.30%, and its **overall precision is unknown**. Recall is 10/17 = 0.59.
- Theoretical bounds on that unknown precision are 10/33 = 30.30% to 31/33 = 93.94%, assuming the labels are correct,
  the scoring unit is consistent and each unlabeled report is either right or wrong. This is not a confidence interval;
  83.33% is not an upper bound.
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
cd CyberShield-Security-Lab   # repository root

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

## Limitations (summary)
- Small sample: holdout_v2 has 17 vulnerabilities across 11 CWEs; holdout_v2 has now been spent.
- Every dataset is synthetic and AI-generated; labels were reviewed by AI, not by human experts.
- Ground truth is incomplete, so overall precision is unknown wherever reports are unlabeled.
- The validator uses an author-supplied policy (label-adjacent information).
- One Freeze Exception (Semgrep mounts), regression-tested on 4 inputs only.
- Two real CSRFs were not reproduced by the validator; not reproduced is not evidence of safety.
- The H2-02 adjudication is uncertain.
- No statistically significant advantage was established (McNemar p = 1.0).

Full list: `docs/V2_REPORT.md` §9. Corrections: `docs/ERRATA.md`.

## License
This repository uses two licenses. Each applies only to material in which the author holds rights.

| Material | Paths | License |
|---|---|---|
| Code: analyzers, validator, sandbox, fusion, scoring, scripts, tests, Semgrep rules, CLI, audit scripts | `src/`, `scripts/`, `audit/*.py`, `sandbox/`, `tests/`, `rules/`, `cli.py` | MIT ([LICENSE](LICENSE)) |
| Synthetic vulnerable applications and lab programs (source and the two ELF samples built from that source) | `targets/**/*.py`, `labs/**/*.c`, `labs/elf/*.elf` | MIT ([LICENSE](LICENSE)) |
| Documentation, reports, figures and tables | `README.md`, `README.en.md`, `docs/`, `THIRD_PARTY_NOTICES.md`, `results/v2_experiment.md` | CC BY 4.0 ([LICENSE-DATA](LICENSE-DATA)) |
| Data: labels, manifests, dataset text files, freeze records, experiment results, SARIF/STIX exports, recount output, stored LLM outputs and holdout provenance | `targets/**/*.json`, `targets/**/*.txt`, `holdout_freeze.json`, `holdout_v2_freeze.json`, `results/` (other files), `audit/holdout_v2_recount.json`, `docs/holdout_provenance/` | CC BY 4.0 ([LICENSE-DATA](LICENSE-DATA)) |

- Third-party material is **not** relicensed. This repository does not include third-party code, rule packs, model
  weights or datasets. Dependencies, tools and models keep their own licenses; see
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Names such as Semgrep, Docker, Ollama, Qwen, OpenAI Codex, CWE,
  SARIF and STIX belong to their owners and are used only to identify those works.
- Much of the code, data and text was produced with AI assistants (see below). Where such output is not protected by
  copyright in a given jurisdiction, no rights are claimed and the licenses grant nothing beyond what the law allows.
- Attribution for CC BY 4.0 material: "CyberShield Security Lab V2, Johnnnny0823, CC BY 4.0", with a link to this
  repository and an indication of changes. Citation metadata: [CITATION.cff](CITATION.cff) (no DOI and no peer-reviewed
  publication exist).
- The safety notice at the top of this README is guidance for safe handling. It is **not** an additional license term
  and does not restrict the rights granted by MIT or CC BY 4.0. Both licenses already disclaim warranties.

## AI collaboration statement
The code and documentation were produced mainly by AI coding assistants (Claude Code; earlier V1 work with another AI
tool) under the author's direction. The holdout_v2 dataset was authored and its labels reviewed by isolated OpenAI Codex
sessions; one disagreement was adjudicated automatically by an AI assistant. No label or validation result was reviewed
case by case by a human expert. The author is responsible for the research design, the decisions recorded in the
documents and the claims made here.
