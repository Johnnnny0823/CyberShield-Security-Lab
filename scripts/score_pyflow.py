"""Score PyFlow v2 against a dataset's ground_truth.json at (file, anchor, cwe).

Usage: python scripts/score_pyflow.py <dataset_dir> [...] [--min low|medium|high] [--json out.json]

A finding counts as reported when its confidence >= --min (default medium). Labelled negatives that
are reported are false positives; reported keys with no label are listed as 'unlabeled' and are not
counted either way (they need a human look).
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.analyzer.v2.pyflow import ModuleAnalyzer  # noqa: E402

RANK = {"low": 0, "medium": 1, "high": 2}


def score(ds: Path, min_conf: str):
    gt = json.loads((ds / "ground_truth.json").read_text(encoding="utf-8"))
    labels = {(c["file"], c["anchor"], c["cwe"]): c["is_vulnerable"] for c in gt["cases"]}
    reported = set()
    for f in sorted(ds.glob("*.py")):
        for x in ModuleAnalyzer(f).run():
            if RANK[x.confidence] >= RANK[min_conf]:
                reported.add((f.name, x.anchor, x.cwe))
    tp = sorted(k for k in reported if labels.get(k) is True)
    fp = sorted(k for k in reported if labels.get(k) is False)
    fn = sorted(k for k, v in labels.items() if v and k not in reported)
    unl = sorted(k for k in reported if k not in labels)
    p = len(tp) / (len(tp) + len(fp)) if tp or fp else None
    r = len(tp) / (len(tp) + len(fn)) if tp or fn else None
    return {"dataset": ds.name, "min_conf": min_conf, "tp": len(tp), "fp": len(fp), "fn": len(fn),
            "precision": p, "recall": r, "false_positives": fp, "false_negatives": fn, "unlabeled": unl}


def main(argv):
    min_conf, out, dirs = "medium", None, []
    it = iter(argv)
    for a in it:
        if a == "--min":
            min_conf = next(it)
        elif a == "--json":
            out = next(it)
        else:
            dirs.append(Path(a))
    results = [score(d, min_conf) for d in dirs]
    for res in results:
        fmt = lambda v: "n/a" if v is None else f"{v:.2f}"
        print(f"{res['dataset']:14} min={min_conf:6} TP={res['tp']:2} FP={res['fp']:2} FN={res['fn']:2} "
              f"P={fmt(res['precision'])} R={fmt(res['recall'])}")
        for k in ("false_positives", "false_negatives", "unlabeled"):
            for item in res[k]:
                print(f"   {k[:-1]:15} {item}")
    if out:
        Path(out).write_text(json.dumps(results, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1:])
