"""V2 experiment: Semgrep / PyFlow / local LLM / union / fused (+sandbox validator).

Usage: python scripts/experiment_v2.py <dataset_dir> [...]   -> results/v2_experiment.json + .md
Requires results/v2_llm_<dataset>.json (scripts/run_llm_v2.py). Labels are read only in score().
"""
import json
import sys
import time
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from src.analyzer.semgrep_runner import run_semgrep  # noqa: E402
from src.analyzer.v2.pyflow import ModuleAnalyzer  # noqa: E402
from src.fusion.fuse import REPORTED, AnchorMapper, Evidence, family, fuse, norm_cwe  # noqa: E402
from src.validator.v2.validator import STATIC_ONLY, ValidatorV2  # noqa: E402

RANK = {"low": 0, "medium": 1, "high": 2}


def collect(ds: Path):
    manifest = json.loads((ds / "manifest.json").read_text(encoding="utf-8"))
    files = [a["file"] for a in manifest["apps"]]
    amap = AnchorMapper(ds)
    ev, cost = {"semgrep": [], "pyflow": [], "llm": []}, {}

    t = time.time()
    for f in run_semgrep(ds, LAB / "rules" / "python_web_security.yaml", LAB, timeout_seconds=180):
        name = Path(f.file).name
        if name in files:
            ev["semgrep"].append(Evidence("semgrep", name, amap(name, f.line), norm_cwe(f.cwe), f.line, "medium",
                                          f.rule_id))
    cost["semgrep_s"] = round(time.time() - t, 2)

    t = time.time()
    for name in files:
        for x in ModuleAnalyzer(ds / name).run():
            ev["pyflow"].append(Evidence("pyflow", name, x.anchor, x.cwe, x.line, x.confidence, x.evidence[:200]))
    cost["pyflow_s"] = round(time.time() - t, 2)

    llm = json.loads((LAB / "results" / f"v2_llm_{ds.name}.json").read_text(encoding="utf-8"))
    cost["llm_s"] = round(sum(u["seconds"] for u in llm["units"]), 1)
    cost["llm_tokens"] = sum(u["prompt_tokens"] + u["output_tokens"] for u in llm["units"])
    cost["llm_units"] = len(llm["units"])
    cost["llm_errors"] = sum(1 for u in llm["units"] if u["error"])
    cost["llm_dropped"] = sum(len(u["dropped"]) for u in llm["units"])
    for u in llm["units"]:
        for f in u["findings"]:
            if f["file"] in files:
                ev["llm"].append(Evidence("llm", f["file"], f["anchor"], f["cwe"], f["line"], f["confidence"],
                                          f["evidence"][:200]))
    return ev, cost


def keys(evs, min_conf="low"):
    return {(e.file, e.anchor, e.cwe) for e in evs if RANK.get(e.confidence, 1) >= RANK[min_conf]}


def score(ds: Path, reported: set):
    cases = json.loads((ds / "ground_truth.json").read_text(encoding="utf-8"))["cases"]
    lab = {(c["file"], c["anchor"], c["cwe"]): c["is_vulnerable"] for c in cases}
    fam = {}
    for (f, a, c), v in lab.items():
        fam.setdefault((f, a, family(c)), []).append(v)
    out = {}
    for mode in ("exact", "family"):
        if mode == "exact":
            hit = lambda k: lab.get(k)
            pos = {k for k, v in lab.items() if v}
            rep = reported
        else:
            hit = lambda k: (True if any(fam.get(k, [])) else (False if k in fam else None))
            pos = {k for k, v in fam.items() if any(v)}
            rep = {(f, a, family(c)) for f, a, c in reported}
        tp = {k for k in rep if hit(k) is True}
        fp = {k for k in rep if hit(k) is False}
        fn = pos - tp
        unl = {k for k in rep if hit(k) is None}
        p = len(tp) / (len(tp) + len(fp)) if tp or fp else 0.0
        r = len(tp) / len(pos) if pos else 0.0
        out[mode] = {"tp": len(tp), "fp": len(fp), "fn": len(fn), "unlabeled": len(unl),
                     "precision": round(p, 3), "recall": round(r, 3),
                     "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0,
                     "fp_items": sorted(map(list, fp)), "fn_items": sorted(map(list, fn)),
                     "unlabeled_items": sorted(map(list, unl))}
    return out


def run(ds: Path):
    ev, cost = collect(ds)
    union = ev["semgrep"] + ev["pyflow"] + ev["llm"]
    cand = sorted({(e.file, e.anchor, e.cwe) for e in union})
    t = time.time()
    verdicts = ValidatorV2(ds).validate([{"file": f, "anchor": a, "cwe": c} for f, a, c in cand])
    cost["validator_s"] = round(time.time() - t, 1)
    vev = [Evidence("validator", v.file, v.anchor, v.cwe, verdict=v.verdict, text=v.evidence[:200]) for v in verdicts]
    fused = fuse(union + vev, STATIC_ONLY)
    arms = {
        "A Semgrep (all findings)": keys(ev["semgrep"]),
        "B PyFlow (>= medium)": keys(ev["pyflow"], "medium"),
        "C LLM qwen2.5:7b (all)": keys(ev["llm"]),
        "C' LLM qwen2.5:7b (>= medium)": keys(ev["llm"], "medium"),
        "D Union A+B+C, no validation": keys(ev["semgrep"]) | keys(ev["pyflow"], "medium") | keys(ev["llm"]),
        "E Fused + validator (reported statuses)": {(x.file, x.anchor, x.cwe) for x in fused if x.status in REPORTED},
        "F Fused + validator (Confirmed only)": {(x.file, x.anchor, x.cwe) for x in fused if x.status == "Confirmed"},
    }
    fixes = [v.patch for v in verdicts if v.patch]
    return {
        "dataset": ds.name, "cost": cost,
        "arms": {name: score(ds, rep) for name, rep in arms.items()},
        "fix_validation": {k: sum(1 for p in fixes if p["verdict"] == k)
                           for k in ("Fix Validated", "Fix Failed", "Fix Inconclusive")},
        "fused": [x.__dict__ for x in fused],
        "verdicts": [{"file": v.file, "anchor": v.anchor, "cwe": v.cwe, "verdict": v.verdict, "oracle": v.oracle,
                      "evidence": v.evidence, "patch": v.patch} for v in verdicts],
    }


def main(argv):
    results = [run(Path(a)) for a in argv]
    (LAB / "results" / "v2_experiment.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    md = ["| dataset | arm | P | R | F1 | TP | FP | FN | unlabeled | family P/R |", "|---|---|---|---|---|---|---|---|---|---|"]
    for r in results:
        for name, s in r["arms"].items():
            e, f = s["exact"], s["family"]
            md.append(f"| {r['dataset']} | {name} | {e['precision']} | {e['recall']} | {e['f1']} | {e['tp']} | "
                      f"{e['fp']} | {e['fn']} | {e['unlabeled']} | {f['precision']}/{f['recall']} |")
        md.append(f"| {r['dataset']} | cost | {json.dumps(r['cost'])} | fixes {json.dumps(r['fix_validation'])} |||||||")
    (LAB / "results" / "v2_experiment.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main(sys.argv[1:])
