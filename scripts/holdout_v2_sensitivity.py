"""Rescore the single holdout_v2 run against the author's original labels (no pipeline rerun).

The reported sets are reconstructed from the stored run: TP = positives - FN, plus FP and unlabeled items.
Writes results/holdout_v2_sensitivity.json.
"""
import json
import shutil
import sys
import tempfile
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "scripts"))
sys.path.insert(0, str(LAB))
import experiment_v2 as x  # noqa: E402

ds = LAB / "targets" / "holdout_v2"
r = json.loads((LAB / "results" / "holdout_v2_run.json").read_text(encoding="utf-8"))["result"]
gt = json.loads((ds / "ground_truth.json").read_text(encoding="utf-8"))["cases"]
pos = {(c["file"], c["anchor"], c["cwe"]) for c in gt if c["is_vulnerable"]}
tmp = Path(tempfile.mkdtemp())
shutil.copy(ds / "ground_truth_author.json", tmp / "ground_truth.json")
out = {}
for arm, s in r["arms"].items():
    e = s["exact"]
    rep = (pos - {tuple(k) for k in e["fn_items"]}) | {tuple(k) for k in e["fp_items"]} | \
        {tuple(k) for k in e["unlabeled_items"]}
    assert x.score(ds, rep)["exact"]["tp"] == e["tp"], "reconstruction mismatch"
    a = x.score(tmp, rep)["exact"]
    keys = ("precision", "recall", "f1", "tp", "fp", "fn")
    out[arm] = {"adjudicated": {k: e[k] for k in keys}, "author_labels": {k: a[k] for k in keys},
                "family_adjudicated": {k: s["family"][k] for k in ("precision", "recall", "f1")}}
    print(f"{arm:42} adjudicated P={e['precision']} R={e['recall']} | author P={a['precision']} "
          f"R={a['recall']} | family P={s['family']['precision']} R={s['family']['recall']}")
(LAB / "results" / "holdout_v2_sensitivity.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
