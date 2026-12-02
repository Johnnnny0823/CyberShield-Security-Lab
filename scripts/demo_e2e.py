"""Four end-to-end demos that run the real lab code on small synthetic inputs.

  python scripts/demo_e2e.py code|binary|federation|integration|all

Each demo prints what happened at every stage and writes results/demos/<name>.json.
Nothing here is mocked. The inputs are synthetic or fixtures, and no exploit is generated.
"""
import json
import sys
import time
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
OUT = LAB / "results" / "demos"


def _save(name, data):
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"{name}.json").write_text(json.dumps(data, indent=1, default=str), encoding="utf-8")
    print(f"-> results/demos/{name}.json\n")


def demo_code():
    """Static evidence (PyFlow + cached local-LLM output) -> sandbox validation -> fusion -> decision -> SARIF."""
    from src.analyzer.v2.pyflow import ModuleAnalyzer
    from src.fusion.fuse import REPORTED, Evidence, fuse
    from src.integration.export import sarif_selfcheck, to_sarif
    from src.integration.schema import decide, from_fused
    from src.validator.v2.validator import STATIC_ONLY, ValidatorV2

    ds = LAB / "targets" / "dev_flask"
    files = [a["file"] for a in json.loads((ds / "manifest.json").read_text(encoding="utf-8"))["apps"]]
    print(f"[1] dataset {ds.name}: {files}")
    ev = []
    for f in files:
        for x in ModuleAnalyzer(ds / f).run():  # AST only; the target is never imported here
            if x.confidence in ("medium", "high"):
                ev.append(Evidence("pyflow", f, x.anchor, x.cwe, x.line, x.confidence, x.evidence[:200]))
    print(f"[2] PyFlow (>= medium): {len(ev)} findings")
    llm = json.loads((LAB / "results" / f"v2_llm_{ds.name}.json").read_text(encoding="utf-8"))
    n_llm = 0
    for u in llm["units"]:
        for f in u["findings"]:
            if f["file"] in files:
                ev.append(Evidence("llm", f["file"], f["anchor"], f["cwe"], f["line"], f["confidence"], f["evidence"][:200]))
                n_llm += 1
    print(f"[3] local LLM qwen2.5:7b (cached responses, prompt {llm.get('prompt_version', '?')}): {n_llm} candidates")
    cand = sorted({(e.file, e.anchor, e.cwe) for e in ev})
    t = time.time()
    verdicts = ValidatorV2(ds).validate([{"file": f, "anchor": a, "cwe": c} for f, a, c in cand])
    print(f"[4] sandbox validation of {len(cand)} candidates in {time.time() - t:.1f}s "
          f"(Docker, no network, read-only, uid 65534):")
    for v in verdicts:
        print(f"      {v.verdict:15} {v.cwe:8} {v.file}:{v.anchor}  oracle={v.oracle}")
    fused = fuse(ev + [Evidence("validator", v.file, v.anchor, v.cwe, verdict=v.verdict, text=v.evidence[:200])
                       for v in verdicts], STATIC_ONLY)
    events = [decide(from_fused(x.__dict__, ds.name)).to_dict() for x in fused if x.status in REPORTED]
    events.sort(key=lambda e: -e["priority"])
    print(f"[5] fusion -> {len(events)} reported events; top 3 by priority:")
    for e in events[:3]:
        print(f"      p={e['priority']:<4} {e['title']}  ({e['confidence']})")
    sarif = to_sarif(events, "demo")
    print(f"[6] SARIF 2.1.0: {len(sarif['runs'][0]['results'])} results, self-check errors: {sarif_selfcheck(sarif)}")
    _save("code", {"candidates": len(cand), "verdicts": [v.__dict__ for v in verdicts], "events": events})


def demo_binary():
    """ELF hardening (pyelftools + Capstone, readelf cross-check) and a sanitizer run with its fixed twin."""
    from src.elf_analyzer.v2 import analyze_elf_v2
    from src.integration.schema import decide, from_elf, from_memory
    from src.memory_lab.sanitizer_runner import run_case

    build = LAB / "labs" / "elf" / "v2" / "build"
    out = {"elf": [], "memory": []}
    for name in ("default", "execstack", "no_pie"):
        r = analyze_elf_v2(build / name)
        evs = [decide(e).to_dict() for e in from_elf(r)]
        print(f"[ELF] {name:10} nx={r['protections']['nx']} pie={r['protections']['pie']} "
              f"relro={r['protections']['relro']} -> {[e['rule_id'] for e in evs] or 'no hardening events'}")
        out["elf"].append({"binary": name, "protections": r["protections"], "events": evs})
    xc = json.loads((LAB / "results" / "elf_crosscheck.json").read_text(encoding="utf-8"))
    print(f"[ELF] readelf cross-check over all variants: {xc['total_field_mismatches']} field mismatches")
    lab = LAB / "labs" / "memory_safety"
    vuln = run_case(lab / "v2" / "heap_overflow.c", lab)
    fixed = run_case(lab / "v2" / "heap_overflow_fixed.c", lab)
    ev = from_memory(vuln, fixed.get("detected") is False)
    print(f"[MEM] heap_overflow.c: detected={vuln.get('detected')} kind={vuln.get('kind')} exit={vuln.get('exit_code')}")
    print(f"[MEM] heap_overflow_fixed.c: detected={fixed.get('detected')} exit={fixed.get('exit_code')}")
    if ev:
        e = decide(ev).to_dict()
        print(f"[MEM] event {e['rule_id']} status={e['status']} priority={e['priority']}")
        out["memory"].append(e)
    _save("binary", out)


def demo_federation():
    """3 synthetic organisations share counts with real additive secret sharing; the total feeds an alert."""
    from src.federation_bridge.study_v2 import EVENT_TYPES, SharedSum
    from src.integration.schema import decide, from_federation_alert

    orgs = {"org0": [1, 2, 0, 1, 3, 0], "org1": [0, 3, 1, 0, 2, 1], "org2": [2, 4, 0, 1, 2, 0]}
    print("[1] local counts per event type (never leave the organisation in clear):")
    for o, v in orgs.items():
        print(f"      {o}: {dict(zip(EVENT_TYPES, v))}")
    ss = SharedSum(3)
    total = ss.round("demo-round-1", orgs)
    print(f"[2] reconstructed total (only the sum is revealed): {dict(zip(EVENT_TYPES, total))}")
    print(f"    cost: {ss.seconds * 1000:.2f} ms, {ss.bytes} bytes on the wire")
    expected = [sum(v[i] for v in orgs.values()) for i in range(len(EVENT_TYPES))]
    assert total == expected, "secret-sharing total differs from the plaintext sum"
    print("[3] total equals the plaintext sum: OK")
    again = ss.round("demo-round-2", orgs, replay_from="org1")  # org1's submission is sent a second time
    replay = f"{ss.replays_rejected}/{ss.replays_attempted} replayed shares rejected by the nodes"
    assert again == expected, "a replay changed the total"
    print(f"[4] replaying org1's submission in round 2: {replay}; total unchanged")
    del again
    threshold = 9
    events = [decide(from_federation_alert(t, {"window": "demo", "total": total[i], "threshold": threshold}),
                     {t}).to_dict() for i, t in enumerate(EVENT_TYPES) if total[i] >= threshold]
    print(f"[5] alerts at threshold {threshold}: {[e['category'] for e in events]}")
    _save("federation", {"orgs": list(orgs), "total": total, "replay": replay, "events": events})


def demo_integration():
    """Unified bundle -> SARIF/STIX with self-checks; the same file feeds the dashboard /lab pages."""
    import collections

    from src.integration.export import sarif_selfcheck, stix_selfcheck
    b = json.loads((LAB / "results" / "integration_bundle.json").read_text(encoding="utf-8"))
    sarif = json.loads((LAB / "results" / "lab_findings.sarif").read_text(encoding="utf-8"))
    stix = json.loads((LAB / "results" / "federation_signals.stix.json").read_text(encoding="utf-8"))
    c = collections.Counter(e["source_module"] for e in b["events"])
    print(f"[1] integration_bundle.json from commit {b['generated_from_commit']}: {len(b['events'])} events {dict(c)}")
    fps = [e["fingerprint"] for e in b["events"]]
    print(f"[2] fingerprints unique: {len(set(fps)) == len(fps)}")
    print(f"[3] SARIF results {len(sarif['runs'][0]['results'])}, errors {sarif_selfcheck(sarif)}; "
          f"STIX objects {len(stix['objects'])}, errors {stix_selfcheck(stix)}")
    print("[4] top 5 by decision-engine priority:")
    for e in b["events"][:5]:
        print(f"      p={e['priority']:<4} [{e['source_module']}] {e['title']}  <- {e['decision_reasons'][0]}")
    print("[5] dashboard: copy results/integration_bundle.json to frontend/public/lab/ and open /lab")
    _save("integration", {"events": len(b["events"]), "by_module": dict(c),
                          "export_checks": b["export_checks"], "top5": b["events"][:5]})


DEMOS = {"code": demo_code, "binary": demo_binary, "federation": demo_federation, "integration": demo_integration}

if __name__ == "__main__":
    names = list(DEMOS) if sys.argv[1:] in ([], ["all"]) else sys.argv[1:]
    for n in names:
        print(f"===== demo: {n} =====")
        DEMOS[n]()
