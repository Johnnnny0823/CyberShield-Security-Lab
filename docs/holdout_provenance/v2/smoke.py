"""Sanity check of generated holdout apps: load each in the sandbox and run the manifest functional checks.
Reads only manifest.json (no labels, no detectors)."""
import json, sys
from pathlib import Path
sys.path.insert(0, "D:/CyberSC-Security-Lab")
from src.validator.v2.validator import ValidatorV2
from src.sandbox.runner import Sandbox
ds = Path(sys.argv[1])
m = json.loads((ds / "manifest.json").read_text(encoding="utf-8"))
v = ValidatorV2(ds)
with Sandbox(ds) as sb:
    v.sb = sb
    for a in m["apps"]:
        r = sb.load("smoke-" + a["file"], a["file"], a["framework"])
        print("load", a["file"], a["framework"], r.get("ok", r))
    res = {}
    for fc in m.get("functional_checks", []):
        f = fc.get("file")
        out = v.functional(f, fc["anchor"])
        res[(f, fc["anchor"])] = out["passed"]
    bad = [k for k, ok in res.items() if not ok]
    print("functional checks:", len(res), "failed:", bad)
