"""Build the integration bundle from REAL lab outputs (no invented numbers):
results/v2_experiment.json, results/elf_crosscheck.json (+ rebuilt binaries), results/memory_lab_v2.json,
results/federation_study_v2.json, results/analytics_study.json.

Writes results/integration_bundle.json, results/lab_findings.sarif, results/federation_signals.stix.json.
"""
import json
import subprocess
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from src.elf_analyzer.v2 import analyze_elf_v2  # noqa: E402
from src.federation_bridge.study_v2 import EVENT_TYPES, SharedSum, _tune, gen  # noqa: E402
from src.integration.export import sarif_selfcheck, stix_selfcheck, to_sarif, to_stix  # noqa: E402
from src.integration.schema import (decide, from_analytics, from_elf, from_federation_alert,  # noqa: E402
                                    from_fused, from_memory)

R = LAB / "results"


def git_rev() -> str:
    return subprocess.run(["git", "-c", f"safe.directory={LAB.as_posix()}", "-C", str(LAB), "rev-parse", "--short",
                           "HEAD"], capture_output=True, text=True).stdout.strip()


def federation_round_events():
    """One synthetic consortium day (10 orgs, seed 200) through real secret-sharing rounds."""
    n, strength = 10, 4.0
    tune = [w for s in range(0, 10) for w in gen(s, n, 48, strength)]
    th = {t: _tune([sum(w["counts"][o][ti] for o in range(n)) for w in tune], [w["campaign"] == t for w in tune])
          for ti, t in enumerate(EVENT_TYPES)}
    day = gen(200, n, 48, strength)
    ss = SharedSum(n)
    events, timeline = [], []
    for wi, w in enumerate(day):
        total = ss.round(f"bundle-w{wi}", {f"org{o}": w["counts"][o] for o in range(n)})
        timeline.append({"window": wi, "totals": dict(zip(EVENT_TYPES, total)), "true_campaign": w["campaign"]})
        for ti, t in enumerate(EVENT_TYPES):
            if total[ti] >= th[t]:
                events.append(from_federation_alert(t, {"window": f"w{wi}", "total": total[ti], "threshold": th[t],
                                                        "true_campaign_type": w["campaign"]}))
    return events, {"timeline": timeline, "thresholds": th, "orgs": n, "strength": strength,
                    "ms_per_round": round(1000 * ss.seconds / len(day), 3), "bytes_total": ss.bytes}


def main():
    exp = json.loads((R / "v2_experiment.json").read_text(encoding="utf-8"))
    events = []
    for ds in exp:
        for f in ds["fused"]:
            events.append(from_fused(f, ds["dataset"]))
    for b in sorted((LAB / "labs" / "elf" / "v2" / "build").glob("*")):
        events += from_elf(analyze_elf_v2(b))
    mem = json.loads((R / "memory_lab_v2.json").read_text(encoding="utf-8"))
    by = {m["file"]: m for m in mem}
    for m in mem:
        if m["file"].endswith("_fixed.c"):
            continue
        twin = by.get(m["file"].replace(".c", "_fixed.c"))
        ev = from_memory(m, None if twin is None else (twin.get("detected") is False))
        if ev:
            events.append(ev)
    fed_events, fed_detail = federation_round_events()
    events += fed_events
    ana = json.loads((R / "analytics_study.json").read_text(encoding="utf-8"))
    for name, d in ana["detectors"].items():
        events.append(from_analytics(d, name))
    fed_cats = {e.category for e in fed_events}
    events = [decide(e, fed_cats).to_dict() for e in events]
    events.sort(key=lambda e: -e["priority"])
    rev = git_rev()
    bundle = {
        "generated_from_commit": rev, "data_origin_note": "All events come from synthetic or fixture lab data.",
        "events": events,
        "studies": {
            "code_experiment": [{"dataset": d["dataset"], "cost": d["cost"], "fix_validation": d["fix_validation"],
                                 "arms": {k: {m: {x: v[m][x] for x in ("precision", "recall", "f1", "tp", "fp", "fn",
                                                                        "unlabeled")} for m in ("exact", "family")}
                                          for k, v in d["arms"].items()}} for d in exp],
            "elf_crosscheck": json.loads((R / "elf_crosscheck.json").read_text(encoding="utf-8")),
            "memory_lab": mem,
            "federation_study": json.loads((R / "federation_study_v2.json").read_text(encoding="utf-8")),
            "federation_round": fed_detail,
            "analytics": ana,
        },
    }
    sarif, stix = to_sarif(events, rev), to_stix(events)
    bundle["export_checks"] = {"sarif_results": len(sarif["runs"][0]["results"]), "sarif_errors": sarif_selfcheck(sarif),
                               "stix_objects": len(stix["objects"]), "stix_errors": stix_selfcheck(stix)}
    (R / "integration_bundle.json").write_text(json.dumps(bundle, indent=1), encoding="utf-8")
    (R / "lab_findings.sarif").write_text(json.dumps(sarif, indent=1), encoding="utf-8")
    (R / "federation_signals.stix.json").write_text(json.dumps(stix, indent=1), encoding="utf-8")
    from collections import Counter
    print("events:", len(events), Counter(e["source_module"] for e in events))
    print("export checks:", bundle["export_checks"])


if __name__ == "__main__":
    main()
