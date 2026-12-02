"""Run PyFlow on a dataset, validate every candidate in the sandbox, print verdicts next to labels.

Usage: python scripts/validate_v2.py <dataset_dir> [--json out.json]
Labels are read only for the printed comparison, after all verdicts are computed.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.analyzer.v2.pyflow import ModuleAnalyzer  # noqa: E402
from src.validator.v2.validator import ValidatorV2, to_dicts  # noqa: E402


def candidates(ds: Path):
    manifest = json.loads((ds / "manifest.json").read_text(encoding="utf-8"))
    out = []
    for app in manifest["apps"]:
        for x in ModuleAnalyzer(ds / app["file"]).run():
            out.append({"file": app["file"], "anchor": x.anchor, "cwe": x.cwe, "confidence": x.confidence})
    return out


def main(argv):
    ds = Path(argv[0])
    out = argv[argv.index("--json") + 1] if "--json" in argv else None
    if "--all-labels" in argv:
        # Oracle specificity check: probe every labelled case (vulnerable AND safe), not only
        # PyFlow's candidates. Labels choose what is probed; they never enter the verdict.
        cands = [{**c, "confidence": "label"} for c in
                 json.loads((ds / "ground_truth.json").read_text(encoding="utf-8"))["cases"]]
    else:
        cands = candidates(ds)
    verdicts = ValidatorV2(ds).validate(cands)
    labels = {}
    gt = ds / "ground_truth.json"
    if gt.exists():
        labels = {(c["file"], c["anchor"], c["cwe"]): c["is_vulnerable"]
                  for c in json.loads(gt.read_text(encoding="utf-8"))["cases"]}
    for c, v in zip(cands, verdicts):
        lab = labels.get((v.file, v.anchor, v.cwe))
        lab_s = {True: "VULN", False: "safe", None: "----"}[lab]
        patch = f"  patch={v.patch['verdict']}" if v.patch else ""
        print(f"{lab_s} {v.verdict:15} {c['confidence']:6} {v.cwe:8} {v.file:22} {v.anchor:34} {v.evidence[:70]}{patch}")
    if out:
        Path(out).write_text(json.dumps(to_dicts(verdicts), indent=2), encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1:])
