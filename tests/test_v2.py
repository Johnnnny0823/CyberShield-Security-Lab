"""V2 tests: PyFlow regression on development corpora, and sandbox isolation properties."""
from __future__ import annotations

import ast
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

LAB_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LAB_ROOT / "scripts"))

from score_pyflow import score  # noqa: E402
from src.analyzer.v2.pyflow import ModuleAnalyzer  # noqa: E402


# ---------------------------------------------------------------- PyFlow (dev data: regression only)
@pytest.mark.parametrize("ds", ["idioms_v2", "dev_fastapi", "holdout_v1"])
def test_pyflow_dev_regression_no_fp_full_recall(ds):
    res = score(LAB_ROOT / "targets" / ds, "medium")
    assert res["fp"] == 0, res["false_positives"]
    assert res["fn"] == 0, res["false_negatives"]


def test_pyflow_never_imports_target(tmp_path_factory):
    # A module whose import would have a visible side effect: PyFlow must only parse it.
    d = LAB_ROOT / "labs" / "pyflow_noimport"
    d.mkdir(parents=True, exist_ok=True)
    marker = d / "IMPORTED"
    marker.unlink(missing_ok=True)
    f = d / "evil_app.py"
    f.write_text(
        "from pathlib import Path\n"
        f"Path(r'{marker}').write_text('x')\n"
        "from flask import Flask, request\napp = Flask(__name__)\n"
        "@app.route('/q')\ndef q():\n    return '<b>' + request.args.get('x', '') + '</b>'\n",
        encoding="utf-8")
    findings = ModuleAnalyzer(f).run()
    assert not marker.exists()
    assert any(x.cwe == "CWE-79" for x in findings)


def test_pyflow_rules_do_not_reference_dataset_names():
    """The analyzer source must not contain dataset file names or labelled anchors."""
    src = "\n".join(p.read_text(encoding="utf-8") for p in (LAB_ROOT / "src" / "analyzer" / "v2").glob("*.py"))
    forbidden = set()
    for ds in ("idioms_v2", "dev_fastapi", "dev_flask", "holdout_v1"):
        for f in (LAB_ROOT / "targets" / ds).glob("*.py"):
            forbidden.add(f.stem)
    tree_strings = {n.value for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    hits = sorted(s for s in forbidden if any(s in t for t in tree_strings))
    assert not hits, hits


# ---------------------------------------------------------------- Sandbox (needs Docker + image)
def _docker_ready() -> bool:
    if not shutil.which("docker"):
        return False
    r = subprocess.run(["docker", "image", "inspect", "cybersc-lab-sandbox:0.1"], capture_output=True)
    return r.returncode == 0


needs_docker = pytest.mark.skipif(not _docker_ready(), reason="docker or cybersc-lab-sandbox:0.1 image not available")


@needs_docker
def test_sandbox_runs_target_out_of_process_and_isolated():
    from src.sandbox.runner import Sandbox

    probe = LAB_ROOT / "labs" / "sandbox_probe"
    probe.mkdir(parents=True, exist_ok=True)
    (probe / "probe_app.py").write_text(
        "import os, socket\nfrom flask import Flask\napp = Flask(__name__)\n"
        "@app.route('/env')\ndef env():\n"
        "    out = {'uid': os.getuid()}\n"
        "    try:\n        socket.create_connection(('1.1.1.1', 53), timeout=2); out['net'] = 'open'\n"
        "    except OSError:\n        out['net'] = 'blocked'\n"
        "    try:\n        open('/usr/pwned', 'w'); out['rootfs'] = 'writable'\n"
        "    except OSError:\n        out['rootfs'] = 'readonly'\n"
        "    return out\n", encoding="utf-8")
    with Sandbox(probe) as sb:
        sb.load("p", "probe_app.py", "flask")
        r = sb.request("p", "GET", "/env")
    assert r["status"] == 200
    assert '"net":"blocked"' in r["text"].replace(" ", "")
    assert '"rootfs":"readonly"' in r["text"].replace(" ", "")
    assert '"uid":65534' in r["text"].replace(" ", "")
    assert "probe_app" not in sys.modules


@needs_docker
def test_validator_v2_dev_fastapi_content_oracles():
    """Dev regression: every dynamically testable vuln confirmed, no safe case confirmed."""
    import json
    from src.validator.v2.validator import CONFIRMED, STATIC_ONLY, ValidatorV2

    ds = LAB_ROOT / "targets" / "dev_fastapi"
    cases = json.loads((ds / "ground_truth.json").read_text(encoding="utf-8"))["cases"]
    cases = [c for c in cases if not c["anchor"].startswith("func:")]
    verdicts = ValidatorV2(ds).validate(cases)
    for c, v in zip(cases, verdicts):
        if c["is_vulnerable"] and c["cwe"] not in STATIC_ONLY:
            assert v.verdict == CONFIRMED, (c, v.evidence)
            assert v.patch and v.patch["verdict"] == "Fix Validated", (c, v.patch)
        if not c["is_vulnerable"]:
            assert v.verdict != CONFIRMED, (c, v.evidence)
