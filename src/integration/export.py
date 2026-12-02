"""Exporters: SARIF 2.1.0 (code/binary/memory findings) and STIX 2.1 (federation signals).

Fit assessment (recorded in docs/V2_INTEGRATION.md):
- SARIF fits static and validated code findings well (rule, location, level, properties for
  confidence/status/evidence). It has no natural place for organisation-level aggregates.
- STIX 2.1 fits indicators (domains, URLs) and reports. Aggregated campaign counts have no native
  object; they are carried in a Report with custom x_ properties, which other tools will ignore.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
NS = uuid.UUID("6f1c1f0e-8a8e-4c3e-9f5e-2c1d7b6a5e40")


def to_sarif(events: List[Dict[str, Any]], tool_version: str) -> Dict[str, Any]:
    rules, results = {}, []
    for e in events:
        if e["source_module"] not in ("code_lab", "binary", "memory"):
            continue
        rules.setdefault(e["rule_id"], {"id": e["rule_id"], "shortDescription": {"text": e["title"][:120]},
                                        **({"properties": {"cwe": e["cwe"]}} if e.get("cwe") else {})})
        line = next((ev.get("line") for ev in e["evidence"] if ev.get("line")), None)
        loc = {"physicalLocation": {"artifactLocation": {"uri": e["asset"]}}}
        if line:
            loc["physicalLocation"]["region"] = {"startLine": int(line)}
        if e.get("location"):
            loc["logicalLocations"] = [{"name": e["location"]}]
        results.append({
            "ruleId": e["rule_id"], "level": LEVEL[e["severity"]], "message": {"text": e["title"]},
            "locations": [loc], "partialFingerprints": {"cybershield/v1": e["fingerprint"]},
            "properties": {"confidence": e["confidence"], "status": e["status"], "priority": e["priority"],
                           "data_origin": e["data_origin"], "decision_reasons": e["decision_reasons"],
                           "evidence_sources": sorted({ev.get("source", "") for ev in e["evidence"]})},
        })
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "CyberShield Security Lab", "version": tool_version,
                                          "rules": list(rules.values())}}, "results": results}]}


def sarif_selfcheck(doc: Dict[str, Any]) -> List[str]:
    """Structural checks of the SARIF 2.1.0 required properties (no network schema fetch)."""
    errs = []
    if doc.get("version") != "2.1.0":
        errs.append("version")
    for run in doc.get("runs", []):
        if not run.get("tool", {}).get("driver", {}).get("name"):
            errs.append("tool.driver.name")
        ids = {r["id"] for r in run["tool"]["driver"].get("rules", [])}
        for r in run.get("results", []):
            if not r.get("message", {}).get("text"):
                errs.append("result.message.text")
            if r.get("ruleId") not in ids:
                errs.append(f"ruleId {r.get('ruleId')} not in rules")
            if r.get("level") not in ("none", "note", "warning", "error"):
                errs.append("level")
    return errs


def to_stix(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    ident = {"type": "identity", "spec_version": "2.1", "id": f"identity--{uuid.uuid5(NS, 'cybershield-lab')}",
             "created": now, "modified": now, "name": "CyberShield Security Lab (synthetic consortium)",
             "identity_class": "system"}
    objs = [ident]
    for e in events:
        if e["source_module"] != "federation":
            continue
        rid = f"report--{uuid.uuid5(NS, e['fingerprint'])}"
        objs.append({
            "type": "report", "spec_version": "2.1", "id": rid, "created": now, "modified": now,
            "created_by_ref": ident["id"], "name": e["title"], "published": now,
            "report_types": ["threat-report"], "object_refs": [ident["id"]],
            "description": "Aggregate count over a secret-shared round; no organisation-level data. SYNTHETIC.",
            "x_cybershield_category": e["category"], "x_cybershield_evidence": e["evidence"],
            "x_cybershield_data_origin": e["data_origin"], "confidence": 50,
        })
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objs}


def stix_selfcheck(doc: Dict[str, Any]) -> List[str]:
    errs = []
    for o in doc.get("objects", []):
        for k in ("type", "spec_version", "id", "created", "modified"):
            if k not in o:
                errs.append(f"{o.get('id')}: missing {k}")
        if not str(o.get("id", "")).startswith(o.get("type", "?") + "--"):
            errs.append(f"{o.get('id')}: id prefix")
        if o.get("type") == "report" and not o.get("object_refs"):
            errs.append(f"{o['id']}: report needs object_refs")
    return errs
