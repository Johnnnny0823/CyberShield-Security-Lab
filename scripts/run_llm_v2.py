"""Run the local-LLM analyzer over datasets; write results/v2_llm_<dataset>.json.

Usage: python scripts/run_llm_v2.py <dataset_dir> [...]
"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.analyzer.v2.llm import PROMPT_VERSION, OllamaAnalyzer, to_dicts  # noqa: E402

LAB = Path(__file__).resolve().parents[1]

a = OllamaAnalyzer()
for arg in sys.argv[1:]:
    ds = Path(arg)
    manifest = json.loads((ds / "manifest.json").read_text(encoding="utf-8"))
    units = []
    t0 = time.time()
    for app in manifest["apps"]:
        res = a.analyze_file(ds / app["file"])
        units += to_dicts(res)
        print(f"{ds.name}/{app['file']}: {sum(len(r.findings) for r in res)} findings, "
              f"{sum(r.seconds for r in res if not r.cached):.0f}s", flush=True)
    out = {"dataset": ds.name, "model": a.model, "prompt_version": PROMPT_VERSION, "options": a.options,
           "wall_seconds": round(time.time() - t0, 1), "units": units}
    (LAB / "results" / f"v2_llm_{ds.name}.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
