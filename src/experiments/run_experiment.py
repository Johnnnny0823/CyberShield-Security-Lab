"""Controlled comparison of web-finding pipelines (revised 2026-12-02).

Scoring is per (file, anchor, cwe), where anchor is the route / function / module
scope that contains the finding (see src/validator/anchors.py). The v1 scorer used
(file, cwe), which made safe and vulnerable routes of the same CWE in one file
indistinguishable.

Both datasets are DEVELOPMENT data. Neither is a held-out test set: see
targets/*/manifest.json. Numbers from this script must not be reported as
generalisation results.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from src.analyzer.llm_analyzer import run_llm_analysis
from src.analyzer.semgrep_runner import run_semgrep
from src.models import ExperimentMetrics, SecurityFinding, ValidationStatus
from src.validator.anchors import anchor_for
from src.validator.web_validator import validate_findings

DATASETS = ("dev_fastapi", "dev_flask")

Key = Tuple[str, str, str]


def _cwe_code(cwe_str: str) -> str:
    return cwe_str.split(":")[0].strip().upper()


def _key(f: SecurityFinding) -> Key:
    anchor = f.anchor or anchor_for(Path(f.file), f.line)
    return (Path(f.file).name, anchor, _cwe_code(f.cwe))


def _predicted(findings: List[SecurityFinding], accept: Set[ValidationStatus]) -> Set[Key]:
    return {_key(f) for f in findings if f.validation_status in accept}


def _score(pred: Set[Key], gt_cases: List[dict], arm: str, dataset: str, elapsed: float,
           validated: Optional[List[SecurityFinding]] = None, notes: str = "") -> ExperimentMetrics:
    gt_keys = {(c["file"], c["anchor"], _cwe_code(c["cwe"])): bool(c["is_vulnerable"]) for c in gt_cases}
    tp = fp = fn = tn = 0
    for k, actual in gt_keys.items():
        p = k in pred
        tp += actual and p
        fp += (not actual) and p
        fn += actual and not p
        tn += (not actual) and not p
    unlabeled = len(pred - set(gt_keys))
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    rem_rate = reg_rate = None
    if validated is not None:
        fixes = [f.fix_validation for f in validated if f.fix_validation.startswith(("PASS", "FAIL"))]
        regs = [f.regression_result for f in validated if f.regression_result in ("PASS", "FAIL")]
        rem_rate = round(sum(x.startswith("PASS") for x in fixes) / len(fixes), 4) if fixes else None
        reg_rate = round(regs.count("PASS") / len(regs), 4) if regs else None

    return ExperimentMetrics(
        arm=arm, dataset=dataset, total_cases=len(gt_keys),
        true_positives=tp, false_positives=fp, false_negatives=fn, true_negatives=tn,
        precision=round(precision, 4), recall=round(recall, 4), f1=round(f1, 4),
        false_positive_rate=round(fpr, 4), remediation_correct_rate=rem_rate,
        regression_pass_rate=reg_rate, unlabeled_predictions=unlabeled,
        elapsed_seconds=round(elapsed, 3), notes=notes,
    )


FROZEN_FILES = (
    "rules/python_web_security.yaml",
    "src/analyzer/semgrep_runner.py",
    "src/analyzer/llm_analyzer.py",
    "src/validator/anchors.py",
    "src/validator/web_validator.py",
    "src/experiments/run_experiment.py",
    "src/models.py",
)
FREEZE_FILE = "holdout_freeze.json"
HOLDOUT_DATASET = "holdout_v1"
HOLDOUT_RESULT = "results/holdout_v1_run.json"


def _sha256(path: Path) -> str:
    import hashlib

    # Normalise line endings so a git autocrlf checkout does not change the hash.
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def freeze_analyzers(lab_root: Path) -> dict:
    """Record hashes of everything that decides a score. Run BEFORE the held-out set exists."""
    if (lab_root / "targets" / HOLDOUT_DATASET).exists():
        raise RuntimeError("Held-out set already exists; freezing now would not be blind.")
    data = {
        "frozen_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "files": {f: _sha256(lab_root / f) for f in FROZEN_FILES},
    }
    (lab_root / FREEZE_FILE).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return data


def run_holdout_once(lab_root: Path) -> dict:
    """Evaluate the held-out set exactly once, only if every frozen file is unchanged."""
    freeze = json.loads((lab_root / FREEZE_FILE).read_text(encoding="utf-8"))
    changed = [f for f, h in freeze["files"].items() if _sha256(lab_root / f) != h]
    if changed:
        raise RuntimeError(f"Frozen files changed since freeze, refusing held-out run: {changed}")
    out = lab_root / HOLDOUT_RESULT
    if out.exists():
        raise RuntimeError(f"Held-out set was already evaluated ({out}); it may be run only once.")
    res = {
        "run_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "freeze_verified": True,
        HOLDOUT_DATASET: _run_dataset(lab_root, HOLDOUT_DATASET),
    }
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return res


def run_controlled_experiment(lab_root: Path) -> Dict[str, dict]:
    return {ds: _run_dataset(lab_root, ds) for ds in DATASETS}


def _run_dataset(lab_root: Path, ds: str) -> dict:
    rules_path = lab_root / "rules" / "python_web_security.yaml"
    raw_ok = {ValidationStatus.CANDIDATE, ValidationStatus.NEEDS_REVIEW, ValidationStatus.CONFIRMED}
    ds_dir = lab_root / "targets" / ds
    gt_cases = json.loads((ds_dir / "ground_truth.json").read_text(encoding="utf-8"))["cases"]

    t0 = time.perf_counter()
    sast = run_semgrep(ds_dir, rules_path, allowed_root=lab_root)
    t_a = time.perf_counter() - t0

    t0 = time.perf_counter()
    heur = run_llm_analysis(ds_dir, allowed_root=lab_root)
    t_b = time.perf_counter() - t0

    dedup: Dict[Key, SecurityFinding] = {}
    for f in sast + heur:
        dedup.setdefault(_key(f), f)
    combined = list(dedup.values())

    t0 = time.perf_counter()
    validated = validate_findings(combined, ds_dir)
    t_v = time.perf_counter() - t0

    metrics = [
        _score(_predicted(sast, raw_ok), gt_cases, "A: SAST (Semgrep custom rules)", ds, t_a,
               notes="All raw Semgrep findings counted positive."),
        _score(_predicted(heur, raw_ok), gt_cases, "B: Keyword/AST heuristic (NOT an LLM)", ds, t_b,
               notes="Heuristic keywords were written with knowledge of the two dev datasets."),
        _score(_predicted(combined, raw_ok), gt_cases, "A+B union, no validation", ds, t_a + t_b),
        _score(_predicted(validated, {ValidationStatus.CONFIRMED}), gt_cases,
               "C strict: A+B + validation (Confirmed only)", ds, t_a + t_b + t_v, validated,
               notes="Needs Review counted negative."),
        _score(_predicted(validated, {ValidationStatus.CONFIRMED, ValidationStatus.NEEDS_REVIEW}), gt_cases,
               "C lenient: A+B + validation (Confirmed + Needs Review)", ds, t_a + t_b + t_v, validated,
               notes="Only probe-refuted findings removed."),
    ]
    return {
        "metrics": [m.model_dump() for m in metrics],
        "validated_findings": [
            {"key": list(_key(f)), "status": f.validation_status.value, "source": f.source_arm,
             "probe": f.security_test_result, "fix_validation": f.fix_validation,
             "regression": f.regression_result}
            for f in sorted(validated, key=_key)
        ],
    }
