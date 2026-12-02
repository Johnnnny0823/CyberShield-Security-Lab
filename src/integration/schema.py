"""Shared Security Event Schema and Unified Decision Engine.

Field names and value sets follow the CyberShield Finding model (D:\\CyberSC backend/app/models.py:
severity, confidence, status, data_origin, source_module, rule_id, fingerprint) so lab events can be
imported there without remapping. Lab-specific evidence goes in `evidence` and `validation`.

Decision engine rules (deterministic, explainable; every decision lists its reasons):
- confidence "confirmed" ONLY when a reproducible check confirmed it (sandbox oracle, sanitizer
  report). Static/LLM agreement can reach "likely", a single source "possible".
- status: confirmed issues -> open; candidates needing review -> needs_confirmation; issues a
  validated fix removed -> remediated; dynamic Not Reproduced with weak static evidence -> kept
  as needs_confirmation with low priority (never auto false_positive).
- priority = severity weight x confidence weight x exposure weight, plus +1 when a federation
  alert covers the same category. Synthetic data is labelled, never presented as real.
"""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

SEVERITIES = ("critical", "high", "medium", "low", "info")
CONFIDENCES = ("confirmed", "likely", "possible", "unknown")
STATUSES = ("open", "needs_confirmation", "accepted_risk", "remediated", "false_positive")
DATA_ORIGINS = ("authorized_real", "synthetic", "fixture", "demo")
MODULES = ("code_lab", "binary", "memory", "ai_guard", "threat_intel", "federation", "analytics")

CWE_SEVERITY = {"CWE-89": "high", "CWE-22": "high", "CWE-79": "medium", "CWE-306": "high", "CWE-862": "high",
                "CWE-352": "medium", "CWE-942": "medium", "CWE-644": "medium", "CWE-798": "high",
                "CWE-327": "medium", "CWE-328": "medium", "CWE-916": "medium", "CWE-330": "medium",
                "CWE-121": "high", "CWE-122": "high", "CWE-415": "high", "CWE-416": "high", "CWE-190": "medium",
                "CWE-787": "high"}
CWE_CATEGORY = {"CWE-798": "credential_exposure"}


@dataclass
class SecurityEvent:
    source_module: str
    rule_id: str
    title: str
    severity: str
    confidence: str
    status: str
    data_origin: str
    asset: str                       # file / binary / organisation set / series
    location: str = ""               # anchor, function, line, window
    cwe: Optional[str] = None
    category: str = "code_vuln"      # aligns with federation categories where possible
    exposure: str = "unknown"
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    validation: Dict[str, Any] = field(default_factory=dict)
    priority: float = 0.0
    decision_reasons: List[str] = field(default_factory=list)
    fingerprint: str = ""

    def finalize(self) -> "SecurityEvent":
        assert self.severity in SEVERITIES and self.confidence in CONFIDENCES
        assert self.status in STATUSES and self.data_origin in DATA_ORIGINS and self.source_module in MODULES
        self.fingerprint = hashlib.sha256("|".join(
            [self.source_module, self.rule_id, self.asset, self.location, self.cwe or "", self.category]
        ).encode()).hexdigest()[:32]
        return self

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


W_SEV = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
W_CONF = {"confirmed": 1.0, "likely": 0.7, "possible": 0.4, "unknown": 0.2}
W_EXP = {"internet": 1.0, "internal": 0.7, "unknown": 0.8}


def decide(ev: SecurityEvent, federation_categories: Optional[set] = None) -> SecurityEvent:
    reasons = [f"severity {ev.severity} (x{W_SEV[ev.severity]})", f"confidence {ev.confidence} (x{W_CONF[ev.confidence]})"]
    p = W_SEV[ev.severity] * W_CONF[ev.confidence] * W_EXP[ev.exposure]
    if federation_categories and ev.category in federation_categories:
        p += 1
        reasons.append(f"federation alert on category {ev.category} (+1)")
    if ev.status == "remediated":
        p *= 0.1
        reasons.append("validated fix (x0.1)")
    if ev.data_origin != "authorized_real":
        reasons.append(f"data_origin={ev.data_origin}: not a real deployment")
    ev.priority = round(p, 2)
    ev.decision_reasons = reasons + ev.decision_reasons
    return ev.finalize()


# ------------------------------------------------------------------ adapters
def from_fused(f: Dict[str, Any], dataset: str) -> SecurityEvent:
    status_map = {
        "Confirmed": ("confirmed", "open"),
        "Needs Review (corroborated)": ("likely", "needs_confirmation"),
        "Needs Review (conflict)": ("likely", "needs_confirmation"),
        "Needs Review": ("possible", "needs_confirmation"),
        "Candidate": ("possible", "needs_confirmation"),
        "Not Reproduced": ("unknown", "needs_confirmation"),
    }
    conf, status = status_map[f["status"]]
    reasons = [f"fusion: {f['status']} - {f['rationale']}"] + [f"conflict: {c}" for c in f["conflicts"]]
    sev = CWE_SEVERITY.get(f["cwe"], "medium")
    if f["status"] == "Not Reproduced":
        sev = "low"
        reasons.append("dynamic check did not reproduce; kept for review at low priority")
    return SecurityEvent("code_lab", f"FUSED-{f['cwe']}", f"{f['cwe']} at {f['anchor']}", sev, conf, status,
                         "synthetic", f"{dataset}/{f['file']}", f["anchor"], f["cwe"],
                         CWE_CATEGORY.get(f["cwe"], "code_vuln"), "unknown",
                         [{"source": e["source"], "cwe": e["cwe"], "line": e["line"], "confidence": e["confidence"],
                           "verdict": e.get("verdict"), "text": e["text"][:160]} for e in f["evidence"]],
                         {"sources": f["sources"]}, decision_reasons=reasons)


def from_elf(r: Dict[str, Any]) -> List[SecurityEvent]:
    out = []
    p = r["protections"]
    checks = [("nx", not p["nx"], "Executable stack (NX disabled)", "high"),
              ("pie", not p["pie"] and r["header"]["type"] == "ET_EXEC", "Not position independent (no PIE)", "medium"),
              ("relro", p["relro"] != "Full", f"RELRO {p['relro']}", "low"),
              ("canary", not p["canary"], "No stack canary", "medium")]
    for key, bad, title, sev in checks:
        if bad:
            out.append(SecurityEvent("binary", f"ELF-{key.upper()}", title, sev, "confirmed", "open", "fixture",
                                     r["file"], key, None, "binary_hardening",
                                     evidence=[{"source": "pyelftools", "field": key, "value": p[key]}],
                                     validation={"crosscheck": "readelf/objdump agree"},
                                     decision_reasons=["read from ELF headers; equals readelf output"]))
    for imp in r.get("dangerous_imports", []):
        out.append(SecurityEvent("binary", "ELF-DANGEROUS-IMPORT", f"Imports {imp}", "low", "possible",
                                 "needs_confirmation", "fixture", r["file"], imp, None, "binary_hardening",
                                 evidence=[{"source": "pyelftools", "import": imp}],
                                 decision_reasons=["an import alone does not show misuse"]))
    return out


MEM_CWE = {"stack-buffer-overflow": "CWE-121", "heap-buffer-overflow": "CWE-122", "double-free": "CWE-415",
           "heap-use-after-free": "CWE-416"}


def from_memory(r: Dict[str, Any], fixed_clean: Optional[bool]) -> Optional[SecurityEvent]:
    if not r.get("detected"):
        return None
    cwe = MEM_CWE.get(r["kind"], "CWE-190" if "integer overflow" in (r["kind"] or "") else "CWE-787")
    status = "remediated" if fixed_clean else "open"
    return SecurityEvent("memory", f"SAN-{cwe}", r["kind"], CWE_SEVERITY.get(cwe, "high"), "confirmed", status,
                         "fixture", r["file"], r.get("location") or r.get("function") or "", cwe, "code_vuln",
                         evidence=[{"source": "ASan/UBSan", "kind": r["kind"], "exit_code": r["exit_code"]}],
                         validation={"fixed_twin_runs_clean": fixed_clean},
                         decision_reasons=["sanitizer report from a deterministic run"])


def from_federation_alert(category: str, detail: Dict[str, Any]) -> SecurityEvent:
    return SecurityEvent("federation", "FED-CAMPAIGN", f"Cross-organisation campaign signal: {category}", "medium",
                         "likely", "needs_confirmation", "synthetic", "synthetic-consortium", detail.get("window", ""),
                         None, category, evidence=[detail],
                         decision_reasons=["aggregate total over threshold; no single organisation's data seen"])


def from_analytics(detector: Dict[str, Any], name: str) -> SecurityEvent:
    return SecurityEvent("analytics", f"ANOM-{name.upper()}", f"Anomaly detector {name}", "low", "possible",
                         "needs_confirmation", "synthetic", "synthetic-api-telemetry", "test seeds", None,
                         "api_anomaly", evidence=[{k: detector[k] for k in ("event_recall", "false_alarms_per_day")}],
                         decision_reasons=["statistical anomaly; needs analyst triage"])
