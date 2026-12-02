from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Dict, List, Set, Tuple

from src.analyzer.llm_analyzer import run_llm_analysis
from src.analyzer.semgrep_runner import run_semgrep
from src.models import ExperimentMetrics, SecurityFinding, ValidationStatus
from src.validator.web_validator import validate_findings


def _cwe_code(cwe_str: str) -> str:
    return cwe_str.split(":")[0].strip().upper()


def _score_against_ground_truth(
    findings: List[SecurityFinding],
    gt_cases: List[dict],
    arm_name: str,
    dataset_name: str,
    elapsed: float,
    count_only_confirmed: bool = False,
    notes: str = "",
) -> ExperimentMetrics:
    # Map (filename, cwe) -> predicted positive
    predicted_positive: Set[Tuple[str, str]] = set()
    reg_passes = 0
    reg_total = 0

    for f in findings:
        if count_only_confirmed and f.validation_status != ValidationStatus.CONFIRMED:
            continue
        if f.validation_status == ValidationStatus.FALSE_POSITIVE:
            continue
        fname = Path(f.file).name
        predicted_positive.add((fname, _cwe_code(f.cwe)))

    for f in findings:
        if f.regression_result in ("PASS", "FAIL"):
            reg_total += 1
            if f.regression_result == "PASS":
                reg_passes += 1

    tp = fp = fn = tn = 0
    for case in gt_cases:
        key = (case["file"], _cwe_code(case["cwe"]))
        pred = key in predicted_positive
        actual = bool(case["is_vulnerable"])
        if actual and pred:
            tp += 1
        elif not actual and pred:
            fp += 1
        elif actual and not pred:
            fn += 1
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    rem_rate = (reg_passes / reg_total) if reg_total > 0 else None
    reg_rate = (reg_passes / reg_total) if reg_total > 0 else None

    return ExperimentMetrics(
        arm=arm_name,
        dataset=dataset_name,
        total_cases=len(gt_cases),
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        true_negatives=tn,
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1=round(f1, 4),
        false_positive_rate=round(fpr, 4),
        remediation_correct_rate=round(rem_rate, 4) if rem_rate is not None else None,
        regression_pass_rate=round(reg_rate, 4) if reg_rate is not None else None,
        elapsed_seconds=round(elapsed, 3),
        notes=notes,
    )


def run_controlled_experiment(lab_root: Path) -> Dict[str, List[ExperimentMetrics]]:
    """Run Arm A (SAST), Arm B (LLM Offline Baseline), and Arm C (SAST+LLM+Validation)
    on both dev_set and holdout_set.
    """
    rules_path = lab_root / "rules" / "python_web_security.yaml"
    results: Dict[str, List[ExperimentMetrics]] = {}

    datasets = [
        (
            "dev_set",
            lab_root / "targets" / "dev_set",
            lab_root / "targets" / "dev_set" / "vuln_fastapi_app.py",
            lab_root / "targets" / "dev_set" / "patched_fastapi_app.py",
            "fastapi",
        ),
        (
            "holdout_set",
            lab_root / "targets" / "holdout_set",
            lab_root / "targets" / "holdout_set" / "holdout_flask_app.py",
            lab_root / "targets" / "holdout_set" / "holdout_flask_patched.py",
            "flask",
        ),
    ]

    for ds_name, ds_dir, vuln_file, patched_file, framework in datasets:
        gt_data = json.loads((ds_dir / "ground_truth.json").read_text(encoding="utf-8"))
        gt_cases = gt_data["cases"]

        # Arm A: Traditional SAST (Semgrep custom rules)
        t0 = time.perf_counter()
        arm_a_findings = run_semgrep(ds_dir, rules_path, allowed_root=lab_root)
        t_a = time.perf_counter() - t0
        m_a = _score_against_ground_truth(
            arm_a_findings,
            gt_cases,
            arm_name="Arm A: Traditional SAST (Semgrep)",
            dataset_name=ds_name,
            elapsed=t_a,
            notes="Raw Semgrep findings; no runtime validation.",
        )

        # Arm B: LLM Source Analysis (Local Offline Semantic Baseline)
        t0 = time.perf_counter()
        arm_b_findings = run_llm_analysis(ds_dir, allowed_root=lab_root)
        t_b = time.perf_counter() - t0
        m_b = _score_against_ground_truth(
            arm_b_findings,
            gt_cases,
            arm_name="Arm B: LLM Source Analysis (Offline Baseline)",
            dataset_name=ds_name,
            elapsed=t_b,
            notes="Deterministic offline semantic/AST baseline (no external LLM upload).",
        )

        # Arm C: SAST + LLM + Independent Evidence Validation
        t0 = time.perf_counter()
        combined_raw = arm_a_findings + arm_b_findings
        # Deduplicate by (filename, cwe) keeping first candidate before validation
        deduped: List[SecurityFinding] = []
        seen = set()
        for item in combined_raw:
            k = (Path(item.file).name, _cwe_code(item.cwe))
            if k not in seen:
                seen.add(k)
                deduped.append(item)

        # Validate findings from vuln_file + benign files (exclude patched_file from vuln probing)
        to_validate = [f for f in deduped if Path(f.file).name != patched_file.name]
        validated = validate_findings(to_validate, vuln_file, patched_file, framework=framework)
        t_c = t_a + t_b + (time.perf_counter() - t0)

        m_c = _score_against_ground_truth(
            validated,
            gt_cases,
            arm_name="Arm C: SAST + LLM + Evidence Validation",
            dataset_name=ds_name,
            elapsed=t_c,
            count_only_confirmed=True,
            notes="Only findings confirmed by controlled in-process security probes are counted positive.",
        )

        results[ds_name] = [m_a, m_b, m_c]

    return results
