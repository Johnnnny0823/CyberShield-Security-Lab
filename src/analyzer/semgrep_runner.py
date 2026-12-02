from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import List

from src.models import SecurityFinding, ValidationStatus

MAX_TARGET_FILE_BYTES = 1_000_000  # 1 MB limit for untrusted input


def win_to_wsl_path(path: Path) -> str:
    resolved = path.resolve()
    drive = resolved.drive.rstrip(":").lower()
    rest = resolved.as_posix().split(":", 1)[-1]
    return f"/mnt/{drive}{rest}"


def validate_scan_target(target_path: Path, allowed_root: Path) -> Path:
    """Execution-layer control: ensure target is inside allowed_root and bounded in size."""
    resolved = target_path.resolve()
    root_resolved = allowed_root.resolve()
    if not resolved.is_relative_to(root_resolved):
        raise ValueError(f"Security policy violation: {resolved} is outside allowed root {root_resolved}")
    if not resolved.exists():
        raise FileNotFoundError(f"Target not found: {resolved}")
    if resolved.is_file() and resolved.stat().st_size > MAX_TARGET_FILE_BYTES:
        raise ValueError(f"Target exceeds max allowed size ({MAX_TARGET_FILE_BYTES} bytes)")
    return resolved


def run_semgrep(
    target_path: Path,
    rules_path: Path,
    allowed_root: Path,
    timeout_seconds: int = 60,
) -> List[SecurityFinding]:
    """Run Semgrep offline in WSL2 against target_path using custom rules.

    All raw findings are marked Candidate (never Confirmed).
    """
    safe_target = validate_scan_target(target_path, allowed_root)
    safe_rules = rules_path.resolve()
    if not safe_rules.exists():
        raise FileNotFoundError(f"Semgrep rules file not found: {safe_rules}")

    rel_target = safe_target.relative_to(allowed_root.resolve()).as_posix()
    rel_rules = safe_rules.relative_to(allowed_root.resolve()).as_posix()
    # Mount only the rules file and the scan target (read-only) at the same container paths as before.
    # Mounting the whole lab root made Semgrep take 130-240 s instead of ~15 s once the root grew
    # (virtualenv, caches); findings are identical (results/semgrep_mount_equivalence.json).
    mounts = ["-v", f"{safe_rules.as_posix()}:/workspace/{rel_rules}:ro",
              "-v", f"{safe_target.as_posix()}:/workspace/{rel_target}:ro"]

    cmd = [
        "docker",
        "run",
        "--rm",
        "--network=none",
        "--cpus=1",
        "--memory=1g",
        "-e",
        "SEMGREP_SEND_METRICS=off",
        "-e",
        "SEMGREP_ENABLE_VERSION_CHECK=0",
        *mounts,
        "cybershield-worker:0.1.0",
        "semgrep",
        "--config",
        f"/workspace/{rel_rules}",
        "--json",
        "--no-git-ignore",
        "--metrics=off",
        f"/workspace/{rel_target}",
    ]

    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_seconds,
    )

    if proc.returncode not in (0, 1):
        raise RuntimeError(
            f"Semgrep exited with code {proc.returncode}: {proc.stderr.strip()}"
        )

    data = json.loads(proc.stdout or "{}")
    results = data.get("results", [])

    findings: List[SecurityFinding] = []
    for idx, item in enumerate(results, start=1):
        extra = item.get("extra", {})
        meta = extra.get("metadata", {})
        start = item.get("start", {})
        container_file = item.get("path", "")
        rel_file = container_file
        if container_file.startswith("/workspace/"):
            rel_file = str((allowed_root.resolve() / container_file[len("/workspace/"):]).resolve())

        findings.append(
            SecurityFinding(
                finding_id=f"SAST-{idx:03d}",
                rule_id=item.get("check_id", "unknown-rule"),
                title=extra.get("message", "Static analysis finding"),
                cwe=meta.get("cwe", "CWE-Unknown"),
                severity=extra.get("severity", "WARNING"),
                file=rel_file,
                line=int(start.get("line", 0)),
                evidence=extra.get("lines", "").strip(),
                security_preconditions=meta.get(
                    "scope", "Static pattern match; runtime preconditions not yet verified."
                ),
                validation_status=ValidationStatus.CANDIDATE,
                remediation=meta.get("remediation", "Review and apply secure coding pattern."),
                regression_result="Not Run",
                limitations=meta.get(
                    "limitations",
                    "Static pattern match only; false positives possible: "
                    + meta.get("false_positive_conditions", "unspecified"),
                ),
                source_arm="SAST",
            )
        )

    return findings
