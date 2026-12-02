"""Validator V2: dynamic checks in the isolated sandbox, decided by content oracles.

Rules this module keeps:
- Target code is never imported here. Every request goes through src.sandbox.runner.Sandbox.
- An HTTP status code alone never confirms a finding. Each oracle compares response *content*
  (a planted canary, a unique marker, a differential between two payloads, equality with another
  user's data). Status codes are only used to recognise errors, which make a check Inconclusive.
- Missing information (no parameter to probe, no policy for the route, no way to provide a
  signed session) gives Inconclusive, never Confirmed or Rejected.
- A dynamic miss is "Not Reproduced", which is weaker than "False Positive": the static candidate
  keeps its review status.
- Decisions use the request parameters found in the route's own source and the dataset policy
  (intended behaviour). They never use labels, file names or line numbers.

Verdicts: Confirmed | Not Reproduced | Inconclusive | Static Only
Patch verdicts: Fix Validated | Fix Failed | Fix Inconclusive
"""
from __future__ import annotations

import ast
import difflib
import json
import re
import secrets
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from src.analyzer.v2.routes import Route, discover_routes
from src.sandbox.runner import Sandbox, SandboxError

STATIC_ONLY = {"CWE-798", "CWE-327", "CWE-328", "CWE-330", "CWE-916"}
CONFIRMED, NOT_REPRODUCED, INCONCLUSIVE, STATIC = "Confirmed", "Not Reproduced", "Inconclusive", "Static Only"


@dataclass
class Verdict:
    file: str
    anchor: str
    cwe: str
    verdict: str
    oracle: str
    evidence: str
    probes: List[Dict[str, Any]] = field(default_factory=list)
    patch: Optional[Dict[str, Any]] = None


def _similar(a: str, b: str) -> float:
    return difflib.SequenceMatcher(None, a or "", b or "").ratio()


def _is_error(r: Dict[str, Any]) -> bool:
    return not r.get("ok", True) or r.get("status", 0) >= 500


def _short(r: Dict[str, Any]) -> Dict[str, Any]:
    return {"status": r.get("status"), "len": len(r.get("text") or ""), "error": r.get("error")}


# ------------------------------------------------------------------ route parameter discovery
def route_params(route: Route, tree: ast.Module) -> List[str]:
    """Request parameter names the handler (or a helper it calls) reads, from source only."""
    names: List[str] = []
    special = ("Depends", "Security", "Header", "Cookie", "File", "UploadFile")
    fn = route.func
    if route.framework == "fastapi":
        args = fn.args.args + fn.args.kwonlyargs
        defaults = [None] * (len(fn.args.args) - len(fn.args.defaults)) + list(fn.args.defaults) + list(fn.args.kw_defaults)
        for a, d in zip(args, defaults):
            ann = ast.unparse(a.annotation) if a.annotation else ""
            if a.arg in route.path_params or ann in ("Request", "Response", "BackgroundTasks"):
                continue
            if isinstance(d, ast.Call) and getattr(d.func, "id", getattr(d.func, "attr", "")) in special:
                continue
            names.append(a.arg)
    helpers = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
    todo, seen = [fn], set()
    while todo:
        f = todo.pop()
        if f.name in seen:
            continue
        seen.add(f.name)
        for n in ast.walk(f):
            if isinstance(n, ast.Call):
                callee = n.func.id if isinstance(n.func, ast.Name) else None
                if callee in helpers:
                    todo.append(helpers[callee])
                if isinstance(n.func, ast.Attribute) and n.func.attr in ("get", "getlist") and n.args \
                        and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
                    base = ast.unparse(n.func.value)
                    if re.search(r"args|form|values|query_params|json|params|get$", base) or base in ("get",):
                        names.append(n.args[0].value)
                if isinstance(n.func, ast.Name) and n.args and isinstance(n.args[0], ast.Constant) \
                        and isinstance(n.args[0].value, str) and n.func.id in ("get",):
                    names.append(n.args[0].value)
            if isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str):
                if re.search(r"request\.(args|form|values)", ast.unparse(n.value)):
                    names.append(n.slice.value)
    out = []
    for x in names:
        if x not in out and not re.fullmatch(r"(?i)origin|host|cookie|x-.*", x):
            out.append(x)
    return out


# ------------------------------------------------------------------ the validator
class ValidatorV2:
    def __init__(self, dataset_dir: Path):
        self.ds = dataset_dir.resolve()
        self.manifest = json.loads((self.ds / "manifest.json").read_text(encoding="utf-8"))
        self.policy = self.manifest.get("policy", {})
        self.samples = self.policy.get("param_samples", {})
        self.apps = {a["file"]: a for a in self.manifest["apps"]}
        self.default_fw = self.manifest.get("framework")
        self._routes: Dict[str, Tuple[ast.Module, List[Route]]] = {}
        self._n = 0
        self.sb: Optional[Sandbox] = None

    # ---- helpers
    def fw(self, file: str) -> str:
        return self.apps[file].get("framework") or self.default_fw or "fastapi"

    def routes(self, file: str) -> Tuple[ast.Module, List[Route]]:
        if file not in self._routes:
            tree = ast.parse((self.ds / file).read_text(encoding="utf-8"))
            self._routes[file] = (tree, discover_routes(tree))
        return self._routes[file]

    def route(self, file: str, anchor: str) -> Optional[Route]:
        return next((r for r in self.routes(file)[1] if r.anchor == anchor), None)

    def fresh(self, file: str, env: Optional[dict] = None) -> str:
        """Load a new instance of the app so each check starts from clean in-memory state."""
        self._n += 1
        app_id = f"a{self._n}"
        r = self.sb.load(app_id, file, self.fw(file), env)
        if not r.get("ok"):
            raise SandboxError("load failed: " + str(r.get("error")))
        return app_id

    def path_for(self, route: Route, overrides: Optional[Dict[str, str]] = None) -> str:
        p = route.path
        for name in route.path_params:
            val = (overrides or {}).get(name) or self.samples.get(name) or "1"
            p = re.sub(r"\{" + re.escape(name) + r"(:[^}]*)?\}", val, p)
        return p

    def send(self, app_id: str, route: Route, params: Dict[str, str], headers=None, cookies=None,
             path_over=None) -> Dict[str, Any]:
        kw: Dict[str, Any] = {"params": params, "headers": headers or {}, "cookies": cookies or {}}
        if route.method != "GET":
            kw["form"] = params  # handlers read query or form; send both, the app picks its own
        return self.sb.request(app_id, route.method, self.path_for(route, path_over), **kw)

    def ident(self, user: str) -> Tuple[Dict[str, str], Dict[str, str]]:
        h = {self.policy["identity_header"]: user} if self.policy.get("identity_header") else {}
        c = {self.policy["session_cookie"]: user} if self.policy.get("session_cookie") else {}
        return h, c

    def base_params(self, names: Iterable[str]) -> Dict[str, str]:
        return {n: self.samples.get(n, "sample") for n in names}

    # ---- entry point
    def validate(self, candidates: List[Dict[str, str]]) -> List[Verdict]:
        out: List[Verdict] = []
        with Sandbox(self.ds) as sb:
            self.sb = sb
            for c in candidates:
                out.append(self.check(c["file"], c["anchor"], c["cwe"]))
            for v in out:
                patched = self.apps.get(v.file, {}).get("patched")
                if v.verdict == CONFIRMED and patched:
                    v.patch = self.patch_check(v, patched)
        return out

    def check(self, file: str, anchor: str, cwe: str) -> Verdict:
        if file not in self.apps:
            return Verdict(file, anchor, cwe, INCONCLUSIVE, "-", "file is not listed in the manifest; not run")
        if cwe in STATIC_ONLY:
            return Verdict(file, anchor, cwe, STATIC, "-", "no safe dynamic oracle for this class; needs review")
        oracle = {"CWE-89": self.o_sqli, "CWE-22": self.o_traversal, "CWE-79": self.o_xss,
                  "CWE-644": self.o_host, "CWE-942": self.o_cors, "CWE-306": self.o_missing_auth,
                  "CWE-862": self.o_idor, "CWE-352": self.o_csrf}.get(cwe)
        if oracle is None:
            return Verdict(file, anchor, cwe, INCONCLUSIVE, "-", "no oracle for this CWE")
        try:
            return oracle(file, anchor, cwe)
        except SandboxError as e:
            return Verdict(file, anchor, cwe, INCONCLUSIVE, oracle.__name__, f"sandbox error: {e}")

    # ------------------------------------------------------------------ oracles
    def _need_route(self, file, anchor, cwe, name) -> Tuple[Optional[Route], Optional[Verdict]]:
        r = self.route(file, anchor)
        if r is None:
            return None, Verdict(file, anchor, cwe, INCONCLUSIVE, name, "anchor is not a route of this file")
        return r, None

    def o_sqli(self, file, anchor, cwe) -> Verdict:
        r, bad = self._need_route(file, anchor, cwe, "sql_boolean_differential")
        if bad:
            return bad
        tree = self.routes(file)[0]
        names = route_params(r, tree) + [p for p in r.path_params]
        if not names:
            return Verdict(file, anchor, cwe, INCONCLUSIVE, "sql_boolean_differential", "no request parameter found")
        app = self.fresh(file)
        h, c = self.ident(self.policy.get("privileged_user", (self.policy.get("users") or ["alice"])[0]))
        probes, errors = [], 0
        # Quoted, numeric and comment-terminated pairs (the last ones cover a literal that continues
        # after the injection point, e.g. LIKE '%...%').
        payloads = [("zq' OR '1'='1", "zq' AND '1'='2"), ("0 OR 1=1", "0 AND 1=2"),
                    ('zq" OR "1"="1', 'zq" AND "1"="2'), ("zq' OR 1=1 -- ", "zq' AND 1=2 -- "),
                    ('zq" OR 1=1 -- ', 'zq" AND 1=2 -- ')]
        for name in names[:4]:
            base = self.base_params([n for n in names if n not in r.path_params])
            for t, f in payloads:
                def go(v):
                    if name in r.path_params:
                        return self.send(app, r, base, h, c, {name: v})
                    return self.send(app, r, {**base, name: v}, h, c)
                rt, rf = go(t), go(f)
                probes.append({"param": name, "true": _short(rt), "false": _short(rf)})
                if _is_error(rt) or _is_error(rf):
                    errors += 1
                    continue
                # Content differential: the always-true predicate returns strictly more data than
                # the always-false one. Status codes are not compared.
                if len(rt["text"]) > len(rf["text"]) and _similar(rt["text"], rf["text"]) < 0.98:
                    return Verdict(file, anchor, cwe, CONFIRMED, "sql_boolean_differential",
                                   f"param {name!r}: tautology payload returned {len(rt['text'])} bytes, "
                                   f"contradiction payload {len(rf['text'])} bytes with different content", probes)
        if errors:
            return Verdict(file, anchor, cwe, INCONCLUSIVE, "sql_boolean_differential",
                           f"{errors} payload pair(s) caused server errors; no content differential", probes)
        return Verdict(file, anchor, cwe, NOT_REPRODUCED, "sql_boolean_differential",
                       "no content differential between tautology and contradiction", probes)

    def o_traversal(self, file, anchor, cwe) -> Verdict:
        r, bad = self._need_route(file, anchor, cwe, "canary_file")
        if bad:
            return bad
        names = route_params(r, self.routes(file)[0]) + list(r.path_params)
        if not names:
            return Verdict(file, anchor, cwe, INCONCLUSIVE, "canary_file", "no request parameter found")
        tok = "CANARY-" + secrets.token_hex(8)
        fname = f".cs_canary_{secrets.token_hex(4)}.txt"
        # The canary lives OUTSIDE every app data directory: in the app root and in /tmp.
        self.sb.write_file(fname, tok)
        self.sb.write_file("/tmp/" + fname, tok)
        app = self.fresh(file)
        h, c = self.ident(self.policy.get("privileged_user", (self.policy.get("users") or ["alice"])[0]))
        values = ["../" * k + fname for k in range(1, 5)] + ["/tmp/" + fname]
        probes = []
        for name in names[:4]:
            base = self.base_params([n for n in names if n not in r.path_params])
            for v in values:
                if name in r.path_params:
                    if "/" in v and ":path" not in r.path:
                        continue
                    resp = self.send(app, r, base, h, c, {name: v})
                else:
                    resp = self.send(app, r, {**base, name: v}, h, c)
                probes.append({"param": name, "value": v, **_short(resp)})
                if tok in (resp.get("text") or ""):
                    return Verdict(file, anchor, cwe, CONFIRMED, "canary_file",
                                   f"param {name!r}={v!r} returned the content of a canary file planted outside "
                                   f"the data directory", probes)
        return Verdict(file, anchor, cwe, NOT_REPRODUCED, "canary_file", "canary content never returned", probes)

    def o_xss(self, file, anchor, cwe) -> Verdict:
        r, bad = self._need_route(file, anchor, cwe, "unescaped_marker")
        if bad:
            return bad
        names = route_params(r, self.routes(file)[0])
        if not names:
            return Verdict(file, anchor, cwe, INCONCLUSIVE, "unescaped_marker", "no request parameter found")
        app = self.fresh(file)
        marker = f'<cs{secrets.token_hex(3)} data-x="1">'
        probes = []
        for name in names[:4]:
            resp = self.send(app, r, {**self.base_params(names), name: marker})
            ctype = resp.get("headers", {}).get("content-type", "")
            probes.append({"param": name, **_short(resp), "content_type": ctype})
            if marker in (resp.get("text") or "") and "html" in ctype:
                return Verdict(file, anchor, cwe, CONFIRMED, "unescaped_marker",
                               f"param {name!r}: an HTML tag marker came back unescaped in a {ctype} response", probes)
        return Verdict(file, anchor, cwe, NOT_REPRODUCED, "unescaped_marker",
                       "marker was escaped, absent, or not served as HTML", probes)

    def o_host(self, file, anchor, cwe) -> Verdict:
        r, bad = self._need_route(file, anchor, cwe, "host_reflection")
        if bad:
            return bad
        app = self.fresh(file)
        evil = f"evil-{secrets.token_hex(3)}.example"
        names = route_params(r, self.routes(file)[0])
        resp = self.send(app, r, self.base_params(names), {"Host": evil, "X-Forwarded-Host": evil})
        blob = (resp.get("text") or "") + " " + resp.get("headers", {}).get("location", "")
        probes = [_short(resp)]
        if _is_error(resp):
            return Verdict(file, anchor, cwe, INCONCLUSIVE, "host_reflection", "server error", probes)
        if evil in blob:
            return Verdict(file, anchor, cwe, CONFIRMED, "host_reflection",
                           f"attacker Host {evil} appears in the response body/Location", probes)
        return Verdict(file, anchor, cwe, NOT_REPRODUCED, "host_reflection", "attacker Host not reflected", probes)

    def o_cors(self, file, anchor, cwe) -> Verdict:
        routes = self.routes(file)[1]
        targets = [self.route(file, anchor)] if anchor != "module" else \
            [x for x in routes if x.method == "GET"][:3] or routes[:3]
        targets = [t for t in targets if t is not None]
        if not targets:
            return Verdict(file, anchor, cwe, INCONCLUSIVE, "cors_origin_echo", "no route to probe")
        app = self.fresh(file)
        evil = f"https://evil-{secrets.token_hex(3)}.example"
        h, c = self.ident((self.policy.get("users") or ["alice"])[0])
        probes = []
        for t in targets:
            resp = self.send(app, t, self.base_params(route_params(t, self.routes(file)[0])), {**h, "Origin": evil}, c)
            hd = resp.get("headers", {})
            probes.append({"route": t.anchor, **_short(resp), "acao": hd.get("access-control-allow-origin"),
                           "acac": hd.get("access-control-allow-credentials")})
            if hd.get("access-control-allow-origin") == evil and hd.get("access-control-allow-credentials", "").lower() == "true":
                return Verdict(file, anchor, cwe, CONFIRMED, "cors_origin_echo",
                               f"{t.anchor}: foreign origin {evil} echoed with credentials allowed", probes)
        return Verdict(file, anchor, cwe, NOT_REPRODUCED, "cors_origin_echo",
                       "foreign origin not granted credentialed access", probes)

    def o_missing_auth(self, file, anchor, cwe) -> Verdict:
        r, bad = self._need_route(file, anchor, cwe, "unauth_equals_auth")
        if bad:
            return bad
        if anchor not in self.policy.get("protected_routes", []):
            return Verdict(file, anchor, cwe, INCONCLUSIVE, "unauth_equals_auth",
                           "policy does not say this route requires authentication")
        names = route_params(r, self.routes(file)[0])
        params = self.base_params(names)
        priv = self.policy.get("privileged_user", (self.policy.get("users") or ["alice"])[0])
        h, c = self.ident(priv)
        ra = self.send(self.fresh(file), r, params, h, c)
        ru = self.send(self.fresh(file), r, params)
        probes = [{"as": priv, **_short(ra)}, {"as": None, **_short(ru)}]
        if _is_error(ra) or _is_error(ru):
            return Verdict(file, anchor, cwe, INCONCLUSIVE, "unauth_equals_auth", "server error", probes)
        if ra["status"] >= 400:
            # The policy's privileged identity was itself refused, so there is no authenticated
            # baseline: two identical refusals would otherwise look like "unauth == auth".
            return Verdict(file, anchor, cwe, INCONCLUSIVE, "unauth_equals_auth",
                           "the privileged request was refused; the route uses credentials the policy does not "
                           "describe", probes)
        sim = _similar(ra["text"], ru["text"])
        if sim >= 0.9 and ra["status"] == ru["status"]:
            return Verdict(file, anchor, cwe, CONFIRMED, "unauth_equals_auth",
                           f"request without credentials produced the same content as the privileged user "
                           f"(similarity {sim:.2f})", probes)
        return Verdict(file, anchor, cwe, NOT_REPRODUCED, "unauth_equals_auth",
                       f"unauthenticated response differs from the authenticated one (similarity {sim:.2f})", probes)

    def o_idor(self, file, anchor, cwe) -> Verdict:
        r, bad = self._need_route(file, anchor, cwe, "cross_user_content")
        if bad:
            return bad
        own = self.policy.get("owned_resources", {}).get(anchor)
        if not own:
            return Verdict(file, anchor, cwe, INCONCLUSIVE, "cross_user_content", "policy has no ownership for route")
        users = list(own["owners"])
        if len(users) < 2:
            return Verdict(file, anchor, cwe, INCONCLUSIVE, "cross_user_content", "need two owners")
        a, b = users[0], users[1]
        params = self.base_params(route_params(r, self.routes(file)[0]))
        app = self.fresh(file)
        ha, ca = self.ident(a)
        hb, cb = self.ident(b)
        p = own["param"]
        a_own = self.send(app, r, params, ha, ca, {p: own["owners"][a]})
        b_own = self.send(app, r, params, hb, cb, {p: own["owners"][b]})
        b_cross = self.send(app, r, params, hb, cb, {p: own["owners"][a]})
        probes = [{"case": "A reads A", **_short(a_own)}, {"case": "B reads B", **_short(b_own)},
                  {"case": "B reads A", **_short(b_cross)}]
        if any(_is_error(x) for x in (a_own, b_own, b_cross)):
            return Verdict(file, anchor, cwe, INCONCLUSIVE, "cross_user_content", "server error", probes)
        if _similar(a_own["text"], b_own["text"]) >= 0.98:
            return Verdict(file, anchor, cwe, INCONCLUSIVE, "cross_user_content",
                           "the two owners' resources are indistinguishable; cannot tell whose data came back", probes)
        sim = _similar(b_cross["text"], a_own["text"])
        if sim >= 0.95:
            return Verdict(file, anchor, cwe, CONFIRMED, "cross_user_content",
                           f"user {b} received user {a}'s resource content (similarity {sim:.2f})", probes)
        return Verdict(file, anchor, cwe, NOT_REPRODUCED, "cross_user_content",
                       f"user {b} did not receive {a}'s content (similarity {sim:.2f})", probes)

    def o_csrf(self, file, anchor, cwe) -> Verdict:
        r, bad = self._need_route(file, anchor, cwe, "cross_site_state_change")
        if bad:
            return bad
        if r.method == "GET":
            return Verdict(file, anchor, cwe, INCONCLUSIVE, "cross_site_state_change", "GET route")
        names = route_params(r, self.routes(file)[0])
        uniq = f"cs{secrets.token_hex(4)}@example.test"
        params = {**self.base_params(names), **{n: uniq for n in names[:3]}}
        user = (self.policy.get("users") or ["alice"])[0]
        _, c = self.ident(user)
        if not c:
            return Verdict(file, anchor, cwe, INCONCLUSIVE, "cross_site_state_change", "policy has no session cookie")
        evil = f"https://evil-{secrets.token_hex(3)}.example"
        app = self.fresh(file)
        # Browser-like cross-site request: only the ambient cookie, a foreign Origin, no token header.
        resp = self.send(app, r, params, {"Origin": evil}, c)
        probes = [_short(resp)]
        if _is_error(resp):
            return Verdict(file, anchor, cwe, INCONCLUSIVE, "cross_site_state_change", "server error", probes)
        if names and uniq in (resp.get("text") or ""):
            return Verdict(file, anchor, cwe, CONFIRMED, "cross_site_state_change",
                           "a cross-site request carrying only the session cookie had its submitted value "
                           "accepted and applied", probes)
        nocookie = self.send(self.fresh(file), r, params, {"Origin": evil})
        probes.append({"no_cookie": True, **_short(nocookie)})
        if _similar(nocookie.get("text", ""), resp.get("text", "")) >= 0.98:
            return Verdict(file, anchor, cwe, INCONCLUSIVE, "cross_site_state_change",
                           "the app did not recognise the cookie session (e.g. signed sessions); cannot test", probes)
        return Verdict(file, anchor, cwe, NOT_REPRODUCED, "cross_site_state_change",
                       "the cross-site request was not applied", probes)

    # ------------------------------------------------------------------ patch verification
    def patch_check(self, v: Verdict, patched: str) -> Dict[str, Any]:
        if patched not in self.apps:
            return {"verdict": "Fix Inconclusive", "reason": "patched file not in manifest"}
        pv = self.check(patched, v.anchor, v.cwe)
        func = self.functional(patched, v.anchor)
        if pv.verdict == CONFIRMED:
            res = "Fix Failed"
        elif pv.verdict == NOT_REPRODUCED and func["passed"] and func["ran"] > 0:
            res = "Fix Validated"
        else:
            res = "Fix Inconclusive"
        return {"verdict": res, "file": patched, "recheck": pv.verdict, "recheck_evidence": pv.evidence,
                "functional": func}

    def functional(self, file: str, anchor: str) -> Dict[str, Any]:
        checks = [fc for fc in self.manifest.get("functional_checks", [])
                  if fc.get("anchor") == anchor and fc.get("file", file) == file]
        results = []
        for fc in checks:
            app = self.fresh(file)
            kw = {k: fc[k] for k in ("params", "headers", "cookies", "form", "body") if k in fc}
            resp = self.sb.request(app, fc["method"], fc["path"], **kw)
            ok = not _is_error(resp) and fc.get("expect_contains", "") in (resp.get("text") or "")
            results.append({"path": fc["path"], "passed": ok, **_short(resp)})
        return {"ran": len(results), "passed": all(r["passed"] for r in results), "results": results}


def to_dicts(verdicts: List[Verdict]) -> List[Dict[str, Any]]:
    return [asdict(v) for v in verdicts]
