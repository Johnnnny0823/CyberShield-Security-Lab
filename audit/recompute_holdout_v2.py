"""Final evidence audit: recompute holdout_v2 counts from the stored run, independently of experiment_v2.score.

Read-only. Does not import the pipeline and does not rerun detection. Inputs:
  results/holdout_v2_run.json (stored fused evidence + the scorer's own item lists)
  targets/holdout_v2/ground_truth.json (adjudicated) and ground_truth_author.json (author labels)
Prediction sets are rebuilt from the per-source evidence kept inside each fused record, then cross-checked
against the scorer's stored tp/fp/fn/unlabeled item lists.
Writes audit/holdout_v2_recount.json.
"""
import json
from collections import Counter
from fractions import Fraction
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
DS = LAB / "targets" / "holdout_v2"
RUN = json.loads((LAB / "results" / "holdout_v2_run.json").read_text(encoding="utf-8"))
R = RUN["result"]
RANK = {"low": 1, "medium": 2, "high": 3}
REPORTED = {"Confirmed", "Needs Review (corroborated)", "Needs Review", "Needs Review (conflict)"}


def labels(name):
    cases = json.loads((DS / name).read_text(encoding="utf-8"))["cases"]
    return {(c["file"], c["anchor"], c["cwe"]): bool(c["is_vulnerable"]) for c in cases}


def sets_from_evidence():
    ev = {"semgrep": [], "pyflow": [], "llm": []}
    for f in R["fused"]:
        for e in f["evidence"]:
            if e["source"] in ev:
                ev[e["source"]].append(e)
    k = lambda es, m="low": {(e["file"], e["anchor"], e["cwe"]) for e in es
                             if RANK.get(e.get("confidence") or "low", 1) >= RANK[m]}
    A, B, C, C2 = k(ev["semgrep"]), k(ev["pyflow"], "medium"), k(ev["llm"]), k(ev["llm"], "medium")
    E = {(f["file"], f["anchor"], f["cwe"]) for f in R["fused"] if f["status"] in REPORTED}
    F = {(f["file"], f["anchor"], f["cwe"]) for f in R["fused"] if f["status"] == "Confirmed"}
    return {"A Semgrep (all findings)": A, "B PyFlow (>= medium)": B, "C LLM qwen2.5:7b (all)": C,
            "C' LLM qwen2.5:7b (>= medium)": C2, "D Union A+B+C, no validation": A | B | C,
            "E Fused + validator (reported statuses)": E, "F Fused + validator (Confirmed only)": F}


def count(pred, lab):
    pos = {k for k, v in lab.items() if v}
    neg = {k for k, v in lab.items() if not v}
    tp, fp = pred & pos, pred & neg
    unl = pred - set(lab)
    fn = pos - pred
    tn = neg - pred  # labelled-negative cases that were not reported; NOT a population TN
    P = Fraction(len(tp), len(tp) + len(fp)) if tp or fp else None
    Rr = Fraction(len(tp), len(pos))
    F1 = 2 * P * Rr / (P + Rr) if P and (P + Rr) else Fraction(0)
    Ps = Fraction(len(tp), len(pred)) if pred else None  # strict: unlabeled counted as wrong
    F1s = 2 * Ps * Rr / (Ps + Rr) if Ps and (Ps + Rr) else Fraction(0)
    f = lambda x: None if x is None else {"exact": f"{x.numerator}/{x.denominator}", "dec4": round(float(x), 4)}
    # Ratios of counts are written unreduced (e.g. 12/33, not 4/11) so the counts stay visible.
    raw = lambda a, b: {"exact": f"{a}/{b}", "dec4": round(a / b, 4)} if b else None
    nt, nf, nu, nr = len(tp), len(fp), len(unl), len(pred)
    return {"reported": nr, "tp": nt, "fp": nf, "fn": len(fn), "tn_labelled_negatives": len(tn),
            "unlabeled": nu, "precision_labelled": raw(nt, nt + nf), "recall": raw(nt, len(pos)), "f1_labelled": f(F1),
            "precision_strict_unlabeled_as_fp": raw(nt, nr), "f1_strict": f(F1s),
            "evaluation_coverage": raw(nt + nf, nr), "unlabeled_rate": raw(nu, nr),
            "overall_precision": "unknown" if nu else raw(nt, nt + nf),
            "tp_items": sorted(map(list, tp)), "fp_items": sorted(map(list, fp)), "fn_items": sorted(map(list, fn)),
            "unlabeled_items": sorted(map(list, unl))}


def main():
    adj, aut = labels("ground_truth.json"), labels("ground_truth_author.json")
    out = {"labels": {}, "arms": {}, "crosscheck": {}}
    for name, lab in (("adjudicated", adj), ("author", aut)):
        pos = [k for k, v in lab.items() if v]
        out["labels"][name] = {"cases": len(lab), "positives": len(pos), "negatives": len(lab) - len(pos),
                               "cwes_in_positives": sorted({k[2] for k in pos}),
                               "n_cwes": len({k[2] for k in pos})}
    out["labels"]["diff"] = [list(k) for k in set(adj) | set(aut) if adj.get(k) != aut.get(k)]
    sets = sets_from_evidence()
    for arm, pred in sets.items():
        out["arms"][arm] = {"adjudicated": count(pred, adj), "author": count(pred, aut)}
        s = R["arms"][arm]["exact"]
        stored = {"tp": s["tp"], "fp": s["fp"], "fn": s["fn"], "unlabeled": s["unlabeled"]}
        mine = {x: out["arms"][arm]["adjudicated"][x] for x in stored}
        items_ok = (sorted(map(list, map(tuple, s["fp_items"]))) == out["arms"][arm]["adjudicated"]["fp_items"]
                    and sorted(map(list, map(tuple, s["fn_items"]))) == out["arms"][arm]["adjudicated"]["fn_items"]
                    and sorted(map(list, map(tuple, s["unlabeled_items"]))) ==
                    out["arms"][arm]["adjudicated"]["unlabeled_items"])
        out["crosscheck"][arm] = {"stored": stored, "recomputed": mine, "counts_match": stored == mine,
                                  "items_match": items_ok, "stored_rounded": {x: s[x] for x in
                                                                              ("precision", "recall", "f1")}}
    # Family mode: sets are not rebuilt (the family map lives in the pipeline); fractions are recomputed from the
    # stored integer counts so that rounding happens once.
    fr = lambda a, b: {"exact": f"{a}/{b}", "dec4": round(a / b, 4)} if b else None
    out["family_from_stored_counts"] = {
        arm: {"tp": s["family"]["tp"], "fp": s["family"]["fp"], "fn": s["family"]["fn"],
              "unlabeled": s["family"]["unlabeled"],
              "precision_labelled": fr(s["family"]["tp"], s["family"]["tp"] + s["family"]["fp"]),
              "precision_strict": fr(s["family"]["tp"], s["family"]["tp"] + s["family"]["fp"] + s["family"]["unlabeled"]),
              "recall": fr(s["family"]["tp"], s["family"]["tp"] + s["family"]["fn"]),
              "stored_rounded": {x: s["family"][x] for x in ("precision", "recall", "f1")}}
        for arm, s in R["arms"].items()}
    # Dev sets (results/v2_experiment.json): same disclosure from stored integer counts.
    dev = json.loads((LAB / "results" / "v2_experiment.json").read_text(encoding="utf-8"))
    out["dev_sets_from_stored_counts"] = {
        d["dataset"]: {arm: {"tp": v["exact"]["tp"], "fp": v["exact"]["fp"], "fn": v["exact"]["fn"],
                             "unlabeled": v["exact"]["unlabeled"],
                             "precision_labelled": fr(v["exact"]["tp"], v["exact"]["tp"] + v["exact"]["fp"]),
                             "precision_strict": fr(v["exact"]["tp"], v["exact"]["tp"] + v["exact"]["fp"]
                                                    + v["exact"]["unlabeled"]),
                             "recall": fr(v["exact"]["tp"], v["exact"]["tp"] + v["exact"]["fn"])}
                       for arm, v in d["arms"].items()} for d in dev}
    out["status_counts"] = Counter(f["status"] for f in R["fused"])
    out["validator_verdicts"] = Counter(v["verdict"] for v in R["verdicts"])
    out["fix_validation"] = R["fix_validation"]
    (LAB / "audit" / "holdout_v2_recount.json").write_text(json.dumps(out, indent=1, ensure_ascii=False),
                                                            encoding="utf-8")
    print("labels:", {k: (v if k == "diff" else {x: v[x] for x in ("cases", "positives", "n_cwes")})
                      for k, v in out["labels"].items()})
    for arm, d in out["arms"].items():
        a = d["adjudicated"]
        print(f"{arm[:40]:40} rep={a['reported']:2} TP={a['tp']:2} FP={a['fp']:2} FN={a['fn']:2} "
              f"TNlab={a['tn_labelled_negatives']:2} UNL={a['unlabeled']:2} "
              f"P={a['precision_labelled']['exact'] if a['precision_labelled'] else '-'}"
              f"({a['precision_labelled']['dec4'] if a['precision_labelled'] else '-'}) "
              f"R={a['recall']['exact']}({a['recall']['dec4']}) F1={a['f1_labelled']['dec4']} "
              f"Pstrict={a['precision_strict_unlabeled_as_fp']['dec4'] if a['precision_strict_unlabeled_as_fp'] else '-'}"
              f" | author P={d['author']['precision_labelled']['dec4'] if d['author']['precision_labelled'] else '-'}"
              f" R={d['author']['recall']['dec4']} | match={out['crosscheck'][arm]['counts_match']}"
              f"/{out['crosscheck'][arm]['items_match']}")
    print("statuses:", dict(out["status_counts"]), "verdicts:", dict(out["validator_verdicts"]))
    for arm, a in out["arms"].items():
        a = a["adjudicated"]
        if a["unlabeled"]:
            print(f"  {arm[:40]:40} coverage={a['evaluation_coverage']['exact']} ({a['evaluation_coverage']['dec4']}) "
                  f"unlabeled_rate={a['unlabeled_rate']['dec4']} overall_precision={a['overall_precision']}")
    for arm, a in out["family_from_stored_counts"].items():
        print(f"  family {arm[:30]:30} P={a['precision_labelled']['exact']}({a['precision_labelled']['dec4']}) "
              f"Pstrict={a['precision_strict']['dec4']} R={a['recall']['exact']}({a['recall']['dec4']}) "
              f"stored={a['stored_rounded']}")
    u = out["arms"]["E Fused + validator (reported statuses)"]["adjudicated"]["unlabeled_items"]
    print("E unlabeled by location:", {"patched (_fixed)": sum("_fixed" in x[0] for x in u),
                                       "decoy (ops_console.py)": sum(x[0] == "ops_console.py" for x in u),
                                       "other": sum("_fixed" not in x[0] and x[0] != "ops_console.py" for x in u)})


if __name__ == "__main__":
    main()
