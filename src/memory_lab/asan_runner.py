from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any, Dict

from src.analyzer.semgrep_runner import win_to_wsl_path


def run_asan_case(c_source: Path, allowed_lab_dir: Path, timeout_seconds: int = 15) -> Dict[str, Any]:
    """Compile and run a self-written C test program with AddressSanitizer in WSL2.

    Execution-layer control: only files inside allowed_lab_dir are permitted.
    """
    resolved = c_source.resolve()
    lab_root = allowed_lab_dir.resolve()
    if not resolved.is_relative_to(lab_root):
        raise ValueError(f"Security policy violation: {resolved} is outside {lab_root}")
    if not resolved.is_file() or resolved.suffix != ".c":
        raise ValueError(f"Expected a .c source file: {resolved}")

    wsl_src = win_to_wsl_path(resolved)
    bin_name = f"/tmp/cybersc_asan_{resolved.stem}"

    compile_cmd = [
        "wsl",
        "-d",
        "Ubuntu",
        "--",
        "bash",
        "-c",
        f"gcc -fsanitize=address -fno-omit-frame-pointer -g -O0 '{wsl_src}' -o '{bin_name}'",
    ]
    c_proc = subprocess.run(compile_cmd, capture_output=True, text=True, timeout=timeout_seconds)
    if c_proc.returncode != 0:
        raise RuntimeError(f"GCC ASan compile failed: {c_proc.stderr}")

    run_cmd = [
        "wsl",
        "-d",
        "Ubuntu",
        "--",
        "bash",
        "-c",
        f"ASAN_OPTIONS=detect_leaks=0 '{bin_name}'; rc=$?; rm -f '{bin_name}'; exit $rc",
    ]
    r_proc = subprocess.run(
        run_cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_seconds,
    )

    combined = (r_proc.stdout or "") + "\n" + (r_proc.stderr or "")
    asan_match = re.search(r"ERROR:\s*AddressSanitizer:\s*([^\n]+)", combined)
    loc_match = re.search(r"#0\s+0x[0-9a-fA-F]+\s+in\s+([^\n]+)", combined)

    return {
        "source_file": resolved.name,
        "exit_code": r_proc.returncode,
        "asan_detected": asan_match is not None,
        "asan_error": asan_match.group(1).strip() if asan_match else None,
        "fault_location": loc_match.group(1).strip() if loc_match else None,
        "output_excerpt": combined.strip()[:1200],
    }
