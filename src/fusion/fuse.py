"""Multi-source evidence fusion: Semgrep, PyFlow (AST/data flow), local LLM, sandbox validator.

Every source contributes Evidence(source, file, anchor, cwe, line, confidence, text). Fusion:
1. Locates each item on a route anchor (Semgrep lines are mapped with the same anchor index the
   analyzer uses; the LLM reviews one anchor at a time; PyFlow reports anchors directly).
2. Groups items by (file, anchor, CWE family). Families join CWEs that tools use interchangeably for
   the same root cause (306/862/285/639 access control; 327/328/916 weak crypto). Items in one group
   with different CWE ids are kept and the mismatch is recorded as a conflict.
3. Picks the group's CWE: the validator-confirmed one if any, else PyFlow's, else the most frequent.
4. Decides a status with explicit rules (below); nothing is dropped silently, and every decision
   lists the evidence and conflicts it used.

Status rules (in order):
- validator Confirmed                                  -> Confirmed
- class has no dynamic oracle (Static Only):
    >= 2 independent static sources, or one at high    -> Needs Review (corroborated)
    otherwise                                          -> Candidate
- validator Inconclusive / no validation               -> Needs Review
- validator Not Reproduced:
    >= 2 sources and one at high confidence            -> Needs Review (conflict: static vs dynamic)
    otherwise                                          -> Not Reproduced (kept, not reported)
"""
from __future__ import annotations

import ast
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.analyzer.v2.routes import anchor_index, discover_routes

FAMILIES = [{"CWE-306", "CWE-862", "CWE-285", "CWE-639", "CWE-284"}, {"CWE-327", "CWE-328", "CWE-916"}]
RANK = {"low": 0, "medium": 1, "high": 2}
REPORTED = {"Confirmed", "Needs Review (corroborated)", "Needs Review", "Needs Review (conflict)"}


def norm_cwe(c: str) -> str:
    m = re.search(r"CWE-(\d+)", str(c))
    return f"CWE-{m.group(1)}" if m else "CWE-Unknown"


def family(cwe: str) -> str:
    for i, f in enumerate(FAMILIES):
        if cwe in f:
            return f"family:{i}"
    return cwe


@dataclass
class Evidence:
    source: str  # semgrep | pyflow | llm | validator
    file: str
    anchor: str
    cwe: str
    line: int = 0
    confidence: str = "medium"
    text: str = ""
    verdict: Optional[str] = None  # validator only


@dataclass
class FusedFinding:
    file: str
    anchor: str
    cwe: str
    status: str
    sources: List[str]
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    conflicts: List[str] = field(default_factory=list)
    rationale: str = ""


class AnchorMapper:
    def __init__(self, dataset_dir: Path):
        self.ds = dataset_dir
        self._idx: Dict[str, Any] = {}

    def __call__(self, file: str, line: int) -> str:
        if file not in self._idx:
            tree = ast.parse((self.ds / file).read_text(encoding="utf-8"))
            self._idx[file] = anchor_index(tree, discover_routes(tree))
        return self._idx[file](line)


def fuse(items: List[Evidence], static_only: set) -> List[FusedFinding]:
    groups: Dict[tuple, List[Evidence]] = defaultdict(list)
    for e in items:
        groups[(e.file, e.anchor, family(e.cwe))].append(e)
    out = []
    for (file, anchor, _fam), evs in sorted(groups.items()):
        static = [e for e in evs if e.source != "validator"]
        val = [e for e in evs if e.source == "validator"]
        conflicts = []
        cwes = Counter(e.cwe for e in static)
        if len(cwes) > 1:
            conflicts.append("CWE mismatch: " + ", ".join(f"{s}={e.cwe}" for e in static for s in [e.source]))
        confirmed = [v for v in val if v.verdict == "Confirmed"]
        pick = (confirmed[0].cwe if confirmed else
                next((e.cwe for e in static if e.source == "pyflow"), None) or
                (cwes.most_common(1)[0][0] if cwes else val[0].cwe))
        srcs = sorted({e.source for e in static})
        best = max((RANK.get(e.confidence, 0) for e in static), default=0)
        lines = {e.line for e in static if e.line}
        if len(lines) > 1 and max(lines) - min(lines) > 15:
            conflicts.append(f"locations differ: lines {sorted(lines)}")
        verdict = next((v.verdict for v in val if v.cwe == pick), val[0].verdict if val else None)
        if confirmed:
            status, why = "Confirmed", "sandbox oracle reproduced it"
        elif pick in static_only:
            if len(srcs) >= 2 or best == 2:
                status, why = "Needs Review (corroborated)", f"no dynamic oracle; {len(srcs)} source(s), best={best}"
            else:
                status, why = "Candidate", "no dynamic oracle; single weak source"
        elif verdict in (None, "Inconclusive", "Static Only"):
            status, why = "Needs Review", f"validator: {verdict or 'not run'}"
        elif verdict == "Not Reproduced":
            if len(srcs) >= 2 and best == 2:
                status, why = "Needs Review (conflict)", "static sources agree at high confidence; dynamic check did not reproduce"
                conflicts.append("static evidence vs dynamic Not Reproduced")
            else:
                status, why = "Not Reproduced", "dynamic check did not reproduce; static evidence weak"
        else:
            status, why = "Needs Review", f"validator: {verdict}"
        if not static and val:
            conflicts.append("missing static evidence (validator-only item)")
        out.append(FusedFinding(file, anchor, pick, status, srcs + (["validator"] if val else []),
                                [asdict(e) for e in evs], conflicts, why))
    return out
