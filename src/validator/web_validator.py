"""Route-driven evidence validation for web findings (rewritten 2026-12-02).

What changed vs. the Antigravity version, and why:
- Probes are chosen from the finding's own location (file + line -> route anchor),
  not from a hard-coded endpoint per CWE. A finding on a safe route is probed on that
  safe route.
- No decision is taken from a file name. The old version marked any file containing
  "benign" as False Positive and skipped the patched file by name; both leaked labels.
- Nothing is Confirmed unconditionally. CWE-798 (hardcoded secret) has no dynamic
  probe and stays Needs Review.
- Authentication/authorisation cannot be judged without knowing intended behaviour,
  so CWE-306/862 probes need the dataset's declared security policy (manifest.json).
  Without a policy entry the finding stays Needs Review.

Execution boundary: targets are imported and run IN-PROCESS (no container). This is
acceptable only for self-authored synthetic apps, so the validator refuses any file
that is not listed in a manifest with "trusted_synthetic": true under LAB_ROOT/targets.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.models import SecurityFinding, ValidationStatus
from src.validator.anchors import RouteInfo, anchor_for, index_file, route_by_anchor

LAB_ROOT = Path(__file__).resolve().parents[2]
TARGETS_ROOT = (LAB_ROOT / "targets").resolve()

EVIL_ORIGIN = "https://evil.example"
EVIL_HOST = "evil-host.example"
SQL_TRUE = "zz' OR '1'='1"
SQL_FALSE = "zz' OR '1'='2"  # same length as SQL_TRUE, so echoing endpoints do not differ
STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}


@dataclass
class Resp:
    status: int
    text: str
    headers: Dict[str, str]


@dataclass
class Probe:
    outcome: str  # "evidence" | "blocked" | "not_applicable"
    detail: str


class _Client:
    def __init__(self, module: Any, framework: str):
        self.framework = framework
        if framework == "fastapi":
            from fastapi.testclient import TestClient

            self._c = TestClient(module.app, raise_server_exceptions=False)
        elif framework == "flask":
            self._c = module.app.test_client()
        else:
            raise ValueError(f"Unsupported framework: {framework}")

    def request(self, method: str, path: str, params: Optional[dict] = None,
                headers: Optional[dict] = None, cookies: Optional[dict] = None) -> Resp:
        hdrs = dict(headers or {})
        if cookies:
            hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        if self.framework == "fastapi":
            r = self._c.request(method, path, params=params or {}, headers=hdrs)
            return Resp(r.status_code, r.text, {k.lower(): v for k, v in r.headers.items()})
        r = self._c.open(path, method=method, query_string=params or {}, headers=hdrs)
        return Resp(r.status_code, r.get_data(as_text=True), {k.lower(): v for k, v in r.headers.items()})


# ---------------------------------------------------------------- dataset loading

def load_manifest(dataset_dir: Path) -> dict:
    d = dataset_dir.resolve()
    if not d.is_relative_to(TARGETS_ROOT):
        raise ValueError(f"Refusing to validate outside {TARGETS_ROOT}: {d}")
    manifest = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("trusted_synthetic") is not True:
        raise ValueError("Manifest is not marked trusted_synthetic; dynamic validation refused.")
    return manifest


def _load_module(path: Path, name: str):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load module from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------- request helpers

def _fill_path(route: RouteInfo, policy: dict, overrides: Optional[dict] = None) -> str:
    path = route.path
    samples = policy.get("param_samples", {})
    for p in route.path_params:
        val = (overrides or {}).get(p, samples.get(p, "1"))
        path = path.replace("{" + p + "}", str(val))
    return path


def _base_params(route: RouteInfo, policy: dict) -> dict:
    samples = policy.get("param_samples", {})
    return {q: samples.get(q, "test") for q in route.query_params}


def _first_plain_get(file_path: Path) -> Optional[RouteInfo]:
    for r in index_file(str(file_path.resolve())).routes:
        if r.method == "GET" and not r.path_params:
            return r
    return None


def _source_marker(file_path: Path) -> str:
    for line in file_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("def "):
            return line.strip()
    return "from __future__ import annotations"


# ---------------------------------------------------------------- probes

def _probe_sqli(c: _Client, route: Optional[RouteInfo], policy: dict, _f: Path) -> Probe:
    if route is None or not route.query_params:
        return Probe("not_applicable", "No HTTP route with query parameters at this location.")
    path = _fill_path(route, policy)
    for q in route.query_params:
        base = _base_params(route, policy)
        r_t = c.request(route.method, path, params={**base, q: SQL_TRUE})
        r_f = c.request(route.method, path, params={**base, q: SQL_FALSE})
        if r_t.status == 200 and len(r_t.text) > len(r_f.text):
            return Probe("evidence", f"{route.anchor} param '{q}': always-true payload returned {len(r_t.text)} bytes vs {len(r_f.text)} for equal-length always-false payload.")
    return Probe("blocked", f"{route.anchor}: boolean payload pair produced no response difference.")


def _probe_path_traversal(c: _Client, route: Optional[RouteInfo], policy: dict, f: Path) -> Probe:
    if route is None or not route.query_params:
        return Probe("not_applicable", "No HTTP route with query parameters at this location.")
    marker = _source_marker(f)
    path = _fill_path(route, policy)
    for q in route.query_params:
        for depth in (1, 2, 3):
            val = "../" * depth + f.name
            r = c.request(route.method, path, params={**_base_params(route, policy), q: val})
            if r.status == 200 and marker in r.text:
                return Probe("evidence", f"{route.anchor} param '{q}'='{val}' returned the application's own source ({r.status}).")
    return Probe("blocked", f"{route.anchor}: traversal payloads did not return files outside the base directory.")


def _probe_host(c: _Client, route: Optional[RouteInfo], policy: dict, _f: Path) -> Probe:
    if route is None:
        return Probe("not_applicable", "Host-header probe needs a route.")
    r = c.request(route.method, _fill_path(route, policy), params=_base_params(route, policy), headers={"Host": EVIL_HOST})
    if 200 <= r.status < 300 and EVIL_HOST in r.text:
        return Probe("evidence", f"{route.anchor}: attacker Host '{EVIL_HOST}' reflected in response body ({r.status}).")
    return Probe("blocked", f"{route.anchor}: attacker Host not reflected (status {r.status}).")


def _probe_cors(c: _Client, route: Optional[RouteInfo], policy: dict, f: Path) -> Probe:
    target = route if (route is not None and route.method == "GET") else _first_plain_get(f)
    if target is None:
        return Probe("not_applicable", "No GET route available for a CORS probe.")
    r = c.request("GET", _fill_path(target, policy), params=_base_params(target, policy),
                  headers={"Origin": EVIL_ORIGIN}, cookies={policy.get("session_cookie", "session"): "probe"})
    acao, acac = r.headers.get("access-control-allow-origin"), r.headers.get("access-control-allow-credentials")
    if acao == EVIL_ORIGIN and acac == "true":
        return Probe("evidence", f"{target.anchor}: untrusted Origin reflected with Allow-Credentials=true.")
    return Probe("blocked", f"{target.anchor}: ACAO={acao!r}, ACAC={acac!r} (credentialed cross-origin read not granted).")


def _probe_csrf(c: _Client, route: Optional[RouteInfo], policy: dict, f: Path) -> Probe:
    if route is not None:
        candidates = [route] if route.method in STATE_CHANGING else []
    else:
        candidates = [r for r in index_file(str(f.resolve())).routes
                      if r.method in STATE_CHANGING and ("cookies" in r.source or "session" in r.source)]
    if not candidates:
        return Probe("not_applicable", "No cookie-authenticated state-changing route found to probe; CSRF impact unverified.")
    user = (policy.get("users") or ["alice"])[0]
    for rt in candidates:
        r = c.request(rt.method, _fill_path(rt, policy), params=_base_params(rt, policy),
                      headers={"Origin": EVIL_ORIGIN}, cookies={policy.get("session_cookie", "session"): user})
        if 200 <= r.status < 300:
            return Probe("evidence", f"{rt.anchor}: cross-origin request with session cookie and no CSRF token succeeded ({r.status}).")
    return Probe("blocked", "State-changing cookie request without CSRF token was rejected.")


def _probe_missing_auth(c: _Client, route: Optional[RouteInfo], policy: dict, _f: Path) -> Probe:
    if route is None or route.anchor not in policy.get("protected_routes", []):
        return Probe("not_applicable", "Route is not declared protected in the dataset policy; cannot judge whether authentication is required.")
    r = c.request(route.method, _fill_path(route, policy), params=_base_params(route, policy))
    if 200 <= r.status < 300:
        return Probe("evidence", f"{route.anchor}: request without any identity succeeded ({r.status}).")
    return Probe("blocked", f"{route.anchor}: unauthenticated request rejected ({r.status}).")


def _probe_idor(c: _Client, route: Optional[RouteInfo], policy: dict, _f: Path) -> Probe:
    spec = policy.get("owned_resources", {}).get(route.anchor) if route is not None else None
    if spec is None:
        return Probe("not_applicable", "No ownership policy declared for this route; cannot judge authorisation.")
    owners = list(spec["owners"].items())
    (user_a, _), (_, res_b) = owners[0], owners[1]
    path = _fill_path(route, policy, {spec["param"]: res_b})
    r = c.request(route.method, path, params=_base_params(route, policy),
                  headers={policy.get("identity_header", "X-User"): user_a})
    if 200 <= r.status < 300:
        return Probe("evidence", f"{route.anchor}: '{user_a}' read another user's resource {res_b} ({r.status}).")
    return Probe("blocked", f"{route.anchor}: cross-user access rejected ({r.status}).")


def _probe_static_only(*_a) -> Probe:
    return Probe("not_applicable", "Static-only evidence (literal value in source); no dynamic probe exists. Requires human review.")


PROBES = {
    "CWE-89": _probe_sqli,
    "CWE-22": _probe_path_traversal,
    "CWE-644": _probe_host,
    "CWE-942": _probe_cors,
    "CWE-352": _probe_csrf,
    "CWE-306": _probe_missing_auth,
    "CWE-862": _probe_idor,
    "CWE-798": _probe_static_only,
}

_STATUS = {
    "evidence": ValidationStatus.CONFIRMED,
    "blocked": ValidationStatus.FALSE_POSITIVE,
    "not_applicable": ValidationStatus.NEEDS_REVIEW,
}


def _run_functional(c: _Client, checks: List[dict]) -> str:
    if not checks:
        return "Not Run"
    for chk in checks:
        r = c.request(chk["method"], chk["path"], params=chk.get("params"),
                      headers=chk.get("headers"), cookies=chk.get("cookies"))
        if r.status != chk.get("expect_status", 200):
            return "FAIL"
        if chk.get("expect_contains") and chk["expect_contains"] not in r.text:
            return "FAIL"
    return "PASS"


def validate_findings(findings: List[SecurityFinding], dataset_dir: Path) -> List[SecurityFinding]:
    """Validate findings against the dataset's trusted synthetic apps."""
    dataset_dir = dataset_dir.resolve()
    manifest = load_manifest(dataset_dir)
    framework = manifest.get("framework", "fastapi")
    policy = manifest.get("policy", {})
    apps = {a["file"]: a for a in manifest["apps"]}
    clients: Dict[str, _Client] = {}

    def client_for(fname: str) -> _Client:
        if fname not in clients:
            mod = _load_module(dataset_dir / fname, f"labtarget_{manifest['dataset']}_{Path(fname).stem}")
            # An app entry may override the dataset-level framework (mixed datasets).
            clients[fname] = _Client(mod, apps[fname].get("framework", framework))
        return clients[fname]

    out: List[SecurityFinding] = []
    for f in findings:
        fpath = Path(f.file).resolve()
        cwe = f.cwe.split(":")[0].strip().upper()
        if fpath.parent != dataset_dir or fpath.name not in apps:
            out.append(f.model_copy(update={"validation_status": ValidationStatus.NEEDS_REVIEW,
                                            "evidence": f"{f.evidence} | Validator: not a trusted lab target; not executed."}))
            continue
        anchor = anchor_for(fpath, f.line)
        route = route_by_anchor(fpath, anchor)
        probe_fn = PROBES.get(cwe)
        if probe_fn is None:
            out.append(f.model_copy(update={"anchor": anchor, "validation_status": ValidationStatus.NEEDS_REVIEW,
                                            "evidence": f"{f.evidence} | Validator: no probe for {cwe}."}))
            continue
        res = probe_fn(client_for(fpath.name), route, policy, fpath)
        update: Dict[str, Any] = {
            "anchor": anchor,
            "validation_status": _STATUS[res.outcome],
            "security_test_result": res.detail,
            "evidence": f"{f.evidence} | Validator: {res.detail}",
        }
        patched = apps[fpath.name].get("patched")
        if res.outcome == "evidence" and patched:
            ppath = dataset_dir / patched
            proute = route_by_anchor(ppath, anchor) if route is not None else None
            if route is not None and proute is None:
                update["fix_validation"] = "Not Run (route missing in patched version)"
            else:
                pres = probe_fn(client_for(patched), proute, policy, ppath)
                update["fix_validation"] = ("PASS: " if pres.outcome == "blocked" else "FAIL: ") + pres.detail
                # A check may name its target file; unnamed checks apply to any app (single-app datasets).
                checks = [c for c in manifest.get("functional_checks", [])
                          if c["anchor"] == anchor and c.get("file", patched) == patched]
                update["regression_result"] = _run_functional(client_for(patched), checks)
        out.append(f.model_copy(update=update))
    return out
