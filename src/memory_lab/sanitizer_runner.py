"""Memory-safety lab V2: compile self-written C cases with ASan + UBSan in WSL and classify the report.

Only .c files inside the lab directory are accepted. Programs take no input (constants only), are
built in /tmp inside WSL, run with a timeout, and deleted. No exploit, no shellcode: a case passes
when the sanitizer reports the expected error class, and its fixed twin passes when it runs clean.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any, Dict

from src.analyzer.semgrep_runner import win_to_wsl_path

FLAGS = "-fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer -g -O0"


def classify(output: str) -> Dict[str, Any]:
    asan = re.search(r"ERROR: AddressSanitizer: ([\w-]+)", output)
    ubsan = re.search(r"runtime error: ([^\n]+)", output)
    loc = re.search(r"#[01] 0x[0-9a-f]+ in (\w+) [^\n]*?([\w.]+\.c:\d+)", output)
    kind = None
    if asan:
        kind = asan.group(1)  # heap-buffer-overflow, stack-buffer-overflow, attempting double-free, ...
        if "double-free" in output:
            kind = "double-free"
    elif ubsan:
        kind = "ubsan: " + ubsan.group(1)
    return {"detected": kind is not None, "kind": kind, "location": loc.group(2) if loc else None,
            "function": loc.group(1) if loc else None}


def run_case(c_source: Path, lab_dir: Path, timeout: int = 30) -> Dict[str, Any]:
    src = c_source.resolve()
    if not src.is_relative_to(lab_dir.resolve()) or src.suffix != ".c":
        raise ValueError(f"refusing {src}: only .c files inside {lab_dir}")
    binary = f"/tmp/cs_san_{src.stem}"
    script = (f"gcc {FLAGS} '{win_to_wsl_path(src)}' -o '{binary}' 2>&1 || exit 97; "
              f"ASAN_OPTIONS=detect_leaks=0 timeout 10 '{binary}' 2>&1; rc=$?; rm -f '{binary}'; exit $rc")
    # The script goes in on stdin: `wsl -- bash -c "<script>"` re-parses the command line in an outer
    # shell, which expands $? before bash sees it, so every exit code read as 0.
    p = subprocess.run(["wsl", "-d", "Ubuntu", "--", "bash", "-s"], input=script, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout)
    out = (p.stdout or "") + (p.stderr or "")
    if p.returncode == 97:
        return {"file": src.name, "compiled": False, "error": out[-800:]}
    return {"file": src.name, "compiled": True, "exit_code": p.returncode, **classify(out), "excerpt": out[:900]}
