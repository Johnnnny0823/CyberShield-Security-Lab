"""Host-side controller for the validation sandbox.

Every dynamic check runs target code inside a container started with:
  --network=none, --read-only root FS, tmpfs work dir (64 MB), --memory=512m, --cpus=1,
  --pids-limit=128, --cap-drop=ALL, --security-opt=no-new-privileges, --user 65534 (nobody),
  dataset mounted read-only and copied into the tmpfs.
The controller only exchanges JSON lines with the container; it never imports target code.
Each request has a timeout; the whole session has a wall-clock limit.
"""
from __future__ import annotations

import json
import queue
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional

LAB_ROOT = Path(__file__).resolve().parents[2]
IMAGE = "cybersc-lab-sandbox:0.1"
HARNESS_DIR = LAB_ROOT / "sandbox"

DOCKER_FLAGS = [
    "--rm", "-i",
    "--network=none",
    "--read-only",
    "--tmpfs", "/work:rw,size=64m,mode=1777",
    "--tmpfs", "/tmp:rw,size=16m,mode=1777",
    "--memory=512m", "--memory-swap=512m",
    "--cpus=1",
    "--pids-limit=128",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--user", "65534:65534",
    "-e", "PYTHONDONTWRITEBYTECODE=1",
    "-e", "HOME=/tmp",
]


class SandboxError(RuntimeError):
    pass


class Sandbox:
    """Context manager: one container per dataset validation session."""

    def __init__(self, dataset_dir: Path, request_timeout: float = 15.0, session_timeout: float = 300.0):
        self.dataset_dir = dataset_dir.resolve()
        self.request_timeout = request_timeout
        self.deadline = time.monotonic() + session_timeout
        self.proc: Optional[subprocess.Popen] = None
        self._q: "queue.Queue[str]" = queue.Queue()

    def __enter__(self) -> "Sandbox":
        cmd = ["docker", "run", *DOCKER_FLAGS,
               "-v", f"{self.dataset_dir.as_posix()}:/target:ro",
               "-v", f"{HARNESS_DIR.as_posix()}:/harness:ro",
               IMAGE, "sh", "-c", "cp -r /target/. /work/ && cd /work && exec python -I /harness/harness.py"]
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     text=True, encoding="utf-8", errors="replace", bufsize=1)
        threading.Thread(target=self._pump, daemon=True).start()
        return self

    def _pump(self) -> None:
        assert self.proc and self.proc.stdout
        for line in self.proc.stdout:
            self._q.put(line)
        self._q.put("")  # EOF marker

    def call(self, msg: Dict[str, Any], timeout: Optional[float] = None) -> Dict[str, Any]:
        if self.proc is None or self.proc.poll() is not None:
            raise SandboxError("sandbox not running")
        if time.monotonic() > self.deadline:
            raise SandboxError("sandbox session time limit exceeded")
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        try:
            line = self._q.get(timeout=timeout or self.request_timeout)
        except queue.Empty:
            self.close()
            raise SandboxError(f"sandbox request timed out: {msg.get('op')} {msg.get('path', '')}")
        if not line:
            err = self.proc.stderr.read()[-2000:] if self.proc.stderr else ""
            raise SandboxError(f"sandbox exited: {err}")
        return json.loads(line)

    def load(self, app_id: str, file: str, framework: str, env: Optional[dict] = None) -> Dict[str, Any]:
        # First load also absorbs container start-up time.
        return self.call({"op": "load", "id": app_id, "file": file, "framework": framework, "env": env or {}},
                         timeout=90)

    def request(self, app_id: str, method: str, path: str, **kw: Any) -> Dict[str, Any]:
        return self.call({"op": "request", "id": app_id, "method": method, "path": path, **kw})

    def write_file(self, path: str, content: str) -> Dict[str, Any]:
        return self.call({"op": "write_file", "path": path, "content": content})

    def close(self) -> None:
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.stdin.close()
                self.proc.wait(timeout=10)
            except Exception:
                self.proc.kill()

    def __exit__(self, *exc: Any) -> None:
        self.close()
