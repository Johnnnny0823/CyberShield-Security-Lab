"""Freeze the V2 pipeline and run holdout_v2 exactly once.

  python scripts/holdout_v2.py freeze      -> holdout_v2_freeze.json (commit it BEFORE the holdout exists)
  python scripts/holdout_v2.py run         -> refuses unless every frozen hash matches, the dataset exists,
                                              and results/holdout_v2_run.json does not exist yet.

Frozen: analyzer, LLM prompt/module, validator, sandbox harness + image, fusion, evaluator, Semgrep rules,
the Ollama model digest, the Docker image ids, and the Python package versions that matter.
"""
import hashlib
import json
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
FREEZE = LAB / "holdout_v2_freeze.json"
DATASET = LAB / "targets" / "holdout_v2"
RESULT = LAB / "results" / "holdout_v2_run.json"
FROZEN_FILES = [
    "src/analyzer/v2/routes.py", "src/analyzer/v2/pyflow.py", "src/analyzer/v2/llm.py",
    "src/analyzer/semgrep_runner.py", "rules/python_web_security.yaml",
    "src/validator/v2/validator.py", "src/sandbox/runner.py", "sandbox/harness.py", "sandbox/Dockerfile",
    "src/fusion/fuse.py", "scripts/experiment_v2.py", "scripts/run_llm_v2.py", "scripts/holdout_v2.py",
]
IMAGES = ["cybersc-lab-sandbox:0.1", "cybershield-worker:0.1.0"]


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def environment() -> dict:
    tags = json.loads(urllib.request.urlopen("http://127.0.0.1:11434/api/tags", timeout=10).read())
    model = next(m for m in tags["models"] if m["name"] == "qwen2.5:7b")
    imgs = {i: subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", i], capture_output=True,
                              text=True).stdout.strip() for i in IMAGES}
    import capstone, fastapi, flask, sklearn  # noqa: E401
    return {"ollama_model": "qwen2.5:7b", "ollama_digest": model["digest"], "docker_images": imgs,
            "python": sys.version.split()[0], "packages": {"fastapi": fastapi.__version__, "flask": flask.__version__,
                                                          "scikit-learn": sklearn.__version__,
                                                          "capstone": capstone.__version__}}


def freeze():
    if DATASET.exists():
        sys.exit("refusing to freeze: targets/holdout_v2 already exists (freeze must precede the dataset)")
    data = {"frozen_at": time.strftime("%Y-%m-%dT%H:%M:%S"), "files": {f: sha(LAB / f) for f in FROZEN_FILES},
            "environment": environment()}
    FREEZE.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(json.dumps(data, indent=2))


def run():
    frozen = json.loads(FREEZE.read_text(encoding="utf-8"))
    bad = [f for f, h in frozen["files"].items() if sha(LAB / f) != h]
    env = environment()
    if env["ollama_digest"] != frozen["environment"]["ollama_digest"]:
        bad.append("ollama model digest")
    if env["docker_images"] != frozen["environment"]["docker_images"]:
        bad.append("docker images")
    if bad:
        sys.exit(f"refusing: frozen items changed: {bad}")
    if not (DATASET / "ground_truth.json").exists():
        sys.exit("refusing: dataset missing")
    if RESULT.exists():
        sys.exit("refusing: holdout_v2 was already run once (results/holdout_v2_run.json exists)")
    RESULT.write_text(json.dumps({"status": "started", "at": time.strftime("%Y-%m-%dT%H:%M:%S")}), encoding="utf-8")
    t0 = time.time()
    subprocess.run([sys.executable, str(LAB / "scripts" / "run_llm_v2.py"), str(DATASET)], check=True)
    sys.path.insert(0, str(LAB / "scripts"))
    sys.path.insert(0, str(LAB))
    import experiment_v2  # noqa: E402

    res = experiment_v2.run(DATASET)
    RESULT.write_text(json.dumps({"status": "complete", "freeze": frozen, "elapsed_s": round(time.time() - t0, 1),
                                  "result": res}, indent=2), encoding="utf-8")
    for name, s in res["arms"].items():
        e = s["exact"]
        print(f"{name:42} P={e['precision']} R={e['recall']} F1={e['f1']} TP={e['tp']} FP={e['fp']} FN={e['fn']} "
              f"unl={e['unlabeled']}")


if __name__ == "__main__":
    {"freeze": freeze, "run": run}[sys.argv[1]]()
