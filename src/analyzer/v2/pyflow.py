"""PyFlow: static taint / data-flow analyzer for FastAPI and Flask apps (Code Lab V2).

Static only (ast). Never imports or executes the target. Findings are Candidates with a
source -> sink trace; they are not confirmations.

Model
- Taint values carry source kinds (query, path, body, header:<name>, cookie, session), flags
  (ident = identity-bearing, str = string-built, norm = path-normalised) and the sink classes for
  which they have been sanitised ("sql", "path", "xss", "host", "origin", "all").
- Propagation through assignment, tuple unpacking, aug-assign, for/with targets, string building,
  containers, attribute/subscript access and unknown calls (conservative union).
- Aliases: `request`, `request.args`, `request.args.get`, header/cookie getters bound to names.
- Inter-procedural: module-level functions are analysed context-sensitively with the caller's
  argument taints (depth-limited); FastAPI Depends/Security chains are followed.
- Guards: early-exit `if` tests (`not p.is_relative_to(b)`, `x not in ALLOWED`, regex fullmatch,
  commonpath/startswith on normalised paths) and `try: p.relative_to(b) except: exit` clear taint
  after the guard; positive guards clear inside the body.
Semantic rules (not taint): CORS configuration, hardcoded secrets (usage-based), insecure crypto,
missing authentication, missing object-level authorisation, CSRF on cookie-authenticated routes.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple

from src.analyzer.v2.routes import STATE_CHANGING, Route, anchor_index, discover_routes, module_consts

IDENT_HEADER = re.compile(r"user|auth|token|session|api[-_]?key|identity|account|login", re.I)
CSRF_NAME = re.compile(r"csrf|xsrf|x-requested-with", re.I)
SECRET_NAME = re.compile(r"secret|passw|pwd|token|api[-_]?key|private[-_]?key|credential|signing", re.I)
TOKENISH_NAME = re.compile(r"token|secret|passw|otp|nonce|salt|session|reset|code|key", re.I)
PRIV_PATH = re.compile(r"/(admin|internal|manage|management|config|settings|debug|maintenance|ops|"
                       r"promot\w*|publish\w*|reindex|purge|flush|shutdown|role|roles|grant|impersonate)(/|$|\{)", re.I)
OWNER_KEYS = ("owner", "user", "user_id", "username", "owner_id", "created_by", "author", "tenant")
REJECT_CODES = {401, 403}
FULL_SANITIZERS = {"int", "float", "bool", "len", "UUID", "abs", "round", "hash", "isdigit", "isalnum",
                   "isnumeric", "startswith", "endswith", "count", "compare_digest"}
PATH_SANITIZERS = {"basename", "secure_filename"}
XSS_SANITIZERS = {"escape", "clean", "quote_plus", "urlencode"}
SQL_SINK_ATTRS = {"execute", "executemany", "executescript", "raw", "read_sql", "read_sql_query"}
PATH_SINK_FUNCS = {"open", "send_file", "FileResponse", "remove", "unlink", "rmtree", "listdir", "scandir",
                   "copyfile", "copy", "move", "rename"}
PATH_SINK_METHODS = {"read_text", "read_bytes", "open", "write_text", "write_bytes", "unlink", "rmdir", "iterdir"}
RESPONSE_FUNCS = {"jsonify", "JSONResponse", "RedirectResponse", "redirect", "make_response", "Response",
                  "HTMLResponse", "PlainTextResponse", "render_template", "send_mail", "send_email"}
WEAK_HASHES = {"md5", "sha1"}
FAST_HASHES = {"sha256", "sha512", "sha224", "sha384", "blake2b", "blake2s"}
INSECURE_RANDOM = {"random", "randint", "choice", "choices", "getrandbits", "randrange", "sample", "uniform"}


@dataclass(frozen=True)
class Taint:
    kinds: FrozenSet[str] = frozenset()
    flags: FrozenSet[str] = frozenset()
    cleared: FrozenSet[str] = frozenset()
    line: int = 0

    def union(self, other: Optional["Taint"]) -> "Taint":
        if other is None:
            return self
        return Taint(self.kinds | other.kinds, self.flags | other.flags,
                     self.cleared & other.cleared, self.line or other.line)

    def clear(self, *classes: str) -> "Taint":
        return Taint(self.kinds, self.flags, self.cleared | frozenset(classes), self.line)

    def flag(self, *flags: str) -> "Taint":
        return Taint(self.kinds, self.flags | frozenset(flags), self.cleared, self.line)

    def live_for(self, cls: str) -> bool:
        return bool(self.kinds) and "all" not in self.cleared and cls not in self.cleared

    @property
    def ident(self) -> bool:
        return "ident" in self.flags


def _u(a: Optional[Taint], b: Optional[Taint]) -> Optional[Taint]:
    if a is None:
        return b
    return a.union(b)


@dataclass
class SourceObj:
    kind: str  # request | query | body | header | cookie | session | path


@dataclass
class Facts:
    """Per-route facts gathered while analysing the handler and its callees."""
    ident_read: bool = False
    cookie_ident: bool = False
    auth_enforced: bool = False
    csrf_defense: bool = False
    origin_compared: bool = False
    ownership_check: bool = False
    lookups: List[int] = field(default_factory=list)
    state_mutation: bool = False
    origin_reflect: List[int] = field(default_factory=list)
    cred_true: bool = False


@dataclass
class RawFinding:
    cwe: str
    line: int
    anchor: str
    title: str
    evidence: str
    confidence: str
    trace: List[int] = field(default_factory=list)


CWE_TITLES = {
    "CWE-89": "SQL Injection", "CWE-22": "Path Traversal", "CWE-644": "Host Header Injection",
    "CWE-79": "Cross-site Scripting", "CWE-942": "Permissive CORS", "CWE-352": "CSRF",
    "CWE-306": "Missing Authentication", "CWE-862": "Missing Authorization (IDOR)",
    "CWE-798": "Hardcoded Credentials", "CWE-327": "Broken Cryptographic Algorithm",
    "CWE-328": "Weak Hash", "CWE-330": "Insufficiently Random Values", "CWE-916": "Weak Password Hash",
}


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _full(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return _full(node.value) + "." + node.attr
    if isinstance(node, ast.Call):
        return _full(node.func) + "()"
    return ""


def _const_str(node: Optional[ast.AST]) -> Optional[str]:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _exits(body: List[ast.stmt]) -> bool:
    for st in body:
        if isinstance(st, (ast.Raise, ast.Return, ast.Continue, ast.Break)):
            return True
        if isinstance(st, ast.Expr) and isinstance(st.value, ast.Call) and _name(st.value.func) in ("abort", "exit"):
            return True
    return False


def _names_in(node: ast.AST) -> Set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _regex_rejects_attacks(pattern: str) -> bool:
    try:
        rx = re.compile(pattern)
    except re.error:
        return False
    probes = ["../x", "..\\x", "x' OR '1'='1", "<script>", "a/b", "evil.example"]
    return not any(rx.fullmatch(p) for p in probes[:5])


class ModuleAnalyzer:
    def __init__(self, path: Path):
        self.path = path
        self.source = path.read_text(encoding="utf-8", errors="replace")
        self.tree = ast.parse(self.source, filename=str(path))
        self.lines = self.source.splitlines()
        self.consts = module_consts(self.tree)
        self.routes = discover_routes(self.tree)
        self.anchor_of = anchor_index(self.tree, self.routes)
        self.funcs: Dict[str, ast.FunctionDef] = {
            n.name: n for n in self.tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        self.globals: Set[str] = set()
        for n in self.tree.body:
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    self.globals |= {x.id for x in ast.walk(t) if isinstance(x, ast.Name)}
        self.request_aliases, self.session_aliases = self._import_aliases()
        self.owned_tables = self._owned_tables()
        self.owned_containers = self._owned_containers()
        self.findings: List[RawFinding] = []
        self._seen: Set[Tuple[str, int, str]] = set()

    # ------------------------------------------------------------ module facts
    def _import_aliases(self) -> Tuple[Set[str], Set[str]]:
        req, sess = set(), set()
        for n in ast.walk(self.tree):
            if isinstance(n, ast.ImportFrom) and n.module and n.module.split(".")[0] in ("flask", "quart"):
                for a in n.names:
                    if a.name == "request":
                        req.add(a.asname or a.name)
                    if a.name == "session":
                        sess.add(a.asname or a.name)
        return req, sess

    def _owned_tables(self) -> Set[str]:
        out = set()
        for m in re.finditer(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(\w+)\s*\(([^)]*)\)", self.source, re.I):
            cols = m.group(2).lower()
            if any(re.search(rf"\b{k}\b", cols) for k in OWNER_KEYS):
                out.add(m.group(1).lower())
        return out

    def _owned_containers(self) -> Set[str]:
        out = set()
        for n in self.tree.body:
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Dict):
                for v in n.value.values:
                    if isinstance(v, ast.Dict) and any(_const_str(k) in OWNER_KEYS for k in v.keys):
                        out |= {t.id for t in n.targets if isinstance(t, ast.Name)}
        return out

    def add(self, cwe: str, line: int, anchor: str, evidence: str, confidence: str = "medium",
            trace: Optional[List[int]] = None) -> None:
        key = (cwe, line, anchor)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(RawFinding(cwe, line, anchor, CWE_TITLES.get(cwe, cwe), evidence, confidence,
                                        trace or [line]))

    def src(self, line: int) -> str:
        return self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""

    # ------------------------------------------------------------ entry point
    def run(self) -> List[RawFinding]:
        for r in self.routes:
            facts = Facts()
            fa = FuncAnalysis(self, r, facts)
            fa.analyze_entry(r.func)
            self._route_semantics(r, facts)
        self._config_rules()
        return self.findings

    # ------------------------------------------------------------ semantic route rules
    def _route_semantics(self, r: Route, f: Facts) -> None:
        line = r.func.lineno
        dec_auth = any(re.search(r"login|auth|admin|require|permission|role", _full(d), re.I)
                       for d in r.func.decorator_list if not (isinstance(d, ast.Call) and _name(d.func).lower()
                                                               in ("get", "post", "put", "delete", "patch", "route")))
        enforced = f.auth_enforced or dec_auth
        priv_path = bool(PRIV_PATH.search(r.path))
        changes_state = r.method in STATE_CHANGING and (f.state_mutation or priv_path)
        privileged = priv_path or (r.method in STATE_CHANGING and f.state_mutation)
        if privileged and not enforced:
            # A privileged-looking path on a read-only route is weaker evidence than a state change,
            # and so is a state change on an ordinary path (sign-up, public forms are unauthenticated
            # by design).
            conf = "medium" if changes_state and priv_path else "low"
            self.add("CWE-306", line, r.anchor,
                     f"{r.anchor} looks privileged ({'path' if PRIV_PATH.search(r.path) else 'mutates state'}) "
                     f"and no authentication check was found in the handler, its dependencies or decorators.", conf)
        if f.lookups and not f.ownership_check and r.path_params:
            self.add("CWE-862", f.lookups[0], r.anchor,
                     f"{r.anchor} looks up a per-user object by a client-supplied id (line {f.lookups[0]}) with no "
                     f"comparison against the caller's identity.",
                     # an auth decorator also gives the handler a known caller (e.g. g.user)
                     "medium" if f.ident_read or dec_auth else "low",
                     [line, f.lookups[0]])
        if r.method in STATE_CHANGING and f.cookie_ident and not f.csrf_defense and not f.origin_compared:
            self.add("CWE-352", line, r.anchor,
                     f"{r.anchor} changes state, authenticates by cookie/session, and checks no CSRF token, "
                     f"custom header or Origin.", "medium")
        if f.origin_reflect and f.cred_true:
            self.add("CWE-942", f.origin_reflect[0], r.anchor,
                     "Request Origin is reflected into Access-Control-Allow-Origin together with "
                     "Access-Control-Allow-Credentials: true.", "high")

    # ------------------------------------------------------------ module-level configuration rules
    def _config_rules(self) -> None:
        tree = self.tree
        csrf_protect = any(isinstance(n, ast.Call) and _name(n.func) in ("CSRFProtect", "CsrfProtect")
                           for n in ast.walk(tree))
        for n in ast.walk(tree):
            if isinstance(n, ast.Call) and _name(n.func) == "add_middleware" and n.args \
                    and _name(n.args[0]) == "CORSMiddleware":
                self._fastapi_cors(n)
            if isinstance(n, ast.Call) and _name(n.func) == "CORS":
                kw = {k.arg: k.value for k in n.keywords}
                creds = isinstance(kw.get("supports_credentials"), ast.Constant) and kw["supports_credentials"].value
                origins = kw.get("origins") or kw.get("resources")
                if creds and (origins is None or "*" in ast.unparse(origins)):
                    self.add("CWE-942", n.lineno, self.anchor_of(n.lineno),
                             "flask_cors CORS(...) allows any origin with supports_credentials=True.", "high")
            if isinstance(n, ast.Assign):
                self._secret_assign(n)
                for t in n.targets:
                    if isinstance(t, ast.Subscript) and _const_str(t.slice) == "WTF_CSRF_ENABLED" \
                            and isinstance(n.value, ast.Constant) and n.value.value is False and csrf_protect:
                        self.add("CWE-352", n.lineno, self.anchor_of(n.lineno),
                                 "CSRFProtect is used but WTF_CSRF_ENABLED is False.", "medium")
            if isinstance(n, ast.Call):
                self._crypto_call(n)
            if isinstance(n, ast.Attribute) and n.attr in ("MODE_ECB",) or \
                    (isinstance(n, ast.Attribute) and n.attr in ("DES", "ARC4", "Blowfish") and _name(n.value) in ("algorithms", "Cipher")):
                self.add("CWE-327", n.lineno, self.anchor_of(n.lineno), f"Use of {n.attr}.", "medium")
            if isinstance(n, ast.ImportFrom) and n.module and re.search(r"Crypto\.Cipher", n.module):
                for a in n.names:
                    if a.name in ("DES", "ARC4", "Blowfish", "DES3"):
                        self.add("CWE-327", n.lineno, "module", f"Imports weak cipher {a.name}.", "medium")

    def _fastapi_cors(self, n: ast.Call) -> None:
        kw = {k.arg: k.value for k in n.keywords}
        creds = isinstance(kw.get("allow_credentials"), ast.Constant) and kw["allow_credentials"].value is True
        if not creds:
            return
        origins = self.consts_eval(kw.get("allow_origins"))
        regex = self.consts_eval(kw.get("allow_origin_regex"))
        bad = isinstance(origins, list) and "*" in origins
        if isinstance(regex, str):
            try:
                bad = bad or bool(re.fullmatch(regex, "https://evil.example"))
            except re.error:
                pass
        if bad:
            self.add("CWE-942", n.lineno, self.anchor_of(n.lineno),
                     "CORSMiddleware accepts arbitrary origins "
                     f"({'allow_origins=*' if isinstance(origins, list) and '*' in origins else 'allow_origin_regex matches any origin'}) "
                     "with allow_credentials=True.", "high")

    def consts_eval(self, node: Optional[ast.AST]) -> Any:
        from src.analyzer.v2.routes import ConstEval

        return ConstEval(self.consts).eval(node) if node is not None else None

    def _secret_uses(self, name: str) -> List[str]:
        uses = []
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Call):
                fn = _name(n.func)
                args = list(n.args) + [k.value for k in n.keywords]
                if any(name in _names_in(a) for a in args):
                    if fn in ("compare_digest", "new", "encode", "decode", "URLSafeTimedSerializer", "Serializer",
                              "login", "connect", "HMAC", "sign", "verify"):
                        uses.append(f"passed to {fn}()")
                    elif fn in WEAK_HASHES | FAST_HASHES | {"blake2b", "blake2s", "pbkdf2_hmac"}:
                        uses.append(f"keys a {fn}() digest")
            if isinstance(n, ast.Compare) and name in _names_in(n):
                uses.append("compared with another value")
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Name) and n.value.id == name:
                for t in n.targets:
                    tt = ast.unparse(t)
                    if "secret_key" in tt or "SECRET_KEY" in tt or "JWT" in tt.upper():
                        uses.append(f"assigned to {tt}")
        return uses

    def _secret_assign(self, n: ast.Assign) -> None:
        val = n.value
        literal = _const_str(val)
        fallback = None
        if literal is None and isinstance(val, ast.Call) and _name(val.func) in ("get", "getenv") \
                and len(val.args) >= 2:
            fallback = _const_str(val.args[1])
        if isinstance(val, ast.BoolOp) and isinstance(val.op, ast.Or):
            fallback = next((_const_str(v) for v in val.values if _const_str(v)), None)
        text = literal or fallback
        if not text or len(text) < 6:
            return
        for t in n.targets:
            tname = ast.unparse(t)
            simple = t.id if isinstance(t, ast.Name) else None
            is_cfg = bool(re.search(r"secret_key|SECRET_KEY|JWT_SECRET|config\[[\"'](SECRET|JWT|API)", tname))
            uses = self._secret_uses(simple) if simple else []
            if re.search(r"public|label|example|placeholder|description|title|name$", tname, re.I) and not uses:
                continue
            if is_cfg or uses:
                how = "framework secret configuration" if is_cfg else ", ".join(sorted(set(uses)))
                self.add("CWE-798", n.lineno, self.anchor_of(n.lineno),
                         f"String literal {'fallback ' if fallback else ''}used as a credential: {tname} ({how}).",
                         "high" if literal else "medium")
            elif SECRET_NAME.search(tname):
                self.add("CWE-798", n.lineno, self.anchor_of(n.lineno),
                         f"Secret-like name {tname} holds a string literal; no credential use was found.", "low")

    def _password_vars(self) -> set:
        """Local names whose value is read from a password-named field (pw = form.get("password"))."""
        if getattr(self, "_pw_cache", None) is None:
            out = set()
            for a in ast.walk(self.tree):
                if isinstance(a, ast.Assign) and len(a.targets) == 1 and isinstance(a.targets[0], ast.Name):
                    keys = [_const_str(c.args[0]) for c in ast.walk(a.value)
                            if isinstance(c, ast.Call) and c.args and _name(c.func) in ("get", "pop", "getlist")]
                    keys += [_const_str(s.slice) for s in ast.walk(a.value) if isinstance(s, ast.Subscript)]
                    if any(k and re.search(r"pass|pwd", k, re.I) for k in keys):
                        out.add(a.targets[0].id)
            self._pw_cache = out
        return self._pw_cache

    def _crypto_call(self, n: ast.Call) -> None:
        fn = _name(n.func)
        argtxt = " ".join(ast.unparse(a) for a in n.args)
        owner = _name(n.func.value) if isinstance(n.func, ast.Attribute) else ""
        if owner == "hashlib" and fn in WEAK_HASHES | FAST_HASHES or (owner == "hashlib" and fn == "new"):
            algo = fn if fn != "new" else (_const_str(n.args[0]) if n.args else "")
            pw = re.search(r"pass|pwd", argtxt, re.I) or \
                any(a in self._password_vars() for arg in n.args for a in _names_in(arg))
            if algo in WEAK_HASHES and (pw or re.search(r"token|secret", argtxt, re.I)):
                self.add("CWE-328", n.lineno, self.anchor_of(n.lineno), f"{algo} used on {argtxt[:60]}.", "medium")
            elif algo in FAST_HASHES and pw:
                self.add("CWE-916", n.lineno, self.anchor_of(n.lineno),
                         f"Fast unsalted {algo} used for a password ({argtxt[:60]}).", "medium")
        if owner == "random" and fn in INSECURE_RANDOM:
            parent_targets = self._assign_target_for(n)
            if parent_targets and TOKENISH_NAME.search(parent_targets):
                self.add("CWE-330", n.lineno, self.anchor_of(n.lineno),
                         f"random.{fn}() generates {parent_targets}; not a CSPRNG.", "medium")

    def _assign_target_for(self, call: ast.Call) -> str:
        for n in ast.walk(self.tree):
            if isinstance(n, (ast.Assign, ast.AnnAssign, ast.Return)) and n.value is not None \
                    and any(c is call for c in ast.walk(n.value)):
                if isinstance(n, ast.Return):
                    fn = next((f for f in ast.walk(self.tree) if isinstance(f, ast.FunctionDef)
                               and any(c is n for c in ast.walk(f))), None)
                    return fn.name if fn else ""
                tg = n.targets if isinstance(n, ast.Assign) else [n.target]
                return " ".join(ast.unparse(t) for t in tg)
        return ""


class FuncAnalysis:
    MAX_DEPTH = 4

    def __init__(self, mod: ModuleAnalyzer, route: Route, facts: Facts):
        self.m = mod
        self.route = route
        self.facts = facts
        self.anchor = route.anchor
        self.stack: List[str] = []
        self.memo: Dict[Tuple, Optional[Taint]] = {}

    # ------------------------------------------------------------ params
    def _param_env(self, fn: ast.FunctionDef, entry: bool, args: Optional[List[Optional[Taint]]] = None,
                   kwargs: Optional[Dict[str, Optional[Taint]]] = None) -> Dict[str, Any]:
        env: Dict[str, Any] = {}
        a = fn.args
        params = a.posonlyargs + a.args + a.kwonlyargs
        defaults = [None] * (len(a.posonlyargs + a.args) - len(a.defaults)) + list(a.defaults) + list(a.kw_defaults)
        for i, (p, d) in enumerate(zip(params, defaults)):
            ann = ast.unparse(p.annotation) if p.annotation is not None else ""
            if "Request" in ann or "WebSocket" in ann:
                env[p.arg] = SourceObj("request")
                continue
            if args is not None or kwargs is not None:  # local helper called with values
                v = None
                if args is not None and i < len(args):
                    v = args[i]
                if kwargs and p.arg in kwargs:
                    v = kwargs[p.arg]
                env[p.arg] = v
                continue
            dname = _name(d.func) if isinstance(d, ast.Call) else ""
            if dname in ("Depends", "Security"):
                dep = d.args[0] if d.args else None
                env[p.arg] = self._dependency(dep)
                continue
            if self.route.framework == "fastapi" or entry:
                if dname == "Header":
                    alias = next((_const_str(k.value) for k in d.keywords if k.arg == "alias"), None)
                    hname = (alias or p.arg.replace("_", "-")).lower()
                    env[p.arg] = self._header_taint(hname, fn.lineno)
                elif dname == "Cookie":
                    env[p.arg] = Taint(frozenset({"cookie"}), frozenset({"ident"}), frozenset(), fn.lineno)
                    self.facts.cookie_ident = self.facts.ident_read = True
                elif entry or dname in ("Query", "Path", "Body", "Form", "File"):
                    kind = "path" if p.arg in self.route.path_params else "query"
                    if self.route.framework == "flask" and p.arg not in self.route.path_params:
                        continue
                    env[p.arg] = Taint(frozenset({kind}), frozenset({"param:" + p.arg}), frozenset(), fn.lineno)
        return env

    def _header_taint(self, hname: str, line: int) -> Taint:
        flags = set()
        if hname in ("authorization",) or IDENT_HEADER.search(hname):
            flags.add("ident")
            self.facts.ident_read = True
        if CSRF_NAME.search(hname):
            self.facts.csrf_defense = True
        return Taint(frozenset({"header", "header:" + hname}), frozenset(flags), frozenset(), line)

    def _dependency(self, dep: Optional[ast.expr]) -> Optional[Taint]:
        if isinstance(dep, ast.Name) and dep.id in self.m.funcs:
            return self.call_local(self.m.funcs[dep.id], None, None, as_dependency=True)
        return None

    # ------------------------------------------------------------ function analysis
    def analyze_entry(self, fn: ast.FunctionDef) -> None:
        for d in fn.decorator_list:  # dependencies=[Depends(f)] on the decorator
            for k in getattr(d, "keywords", []):
                if k.arg == "dependencies" and isinstance(k.value, (ast.List, ast.Tuple)):
                    for e in k.value.elts:
                        if isinstance(e, ast.Call) and _name(e.func) in ("Depends", "Security") and e.args:
                            self._dependency(e.args[0])
        self._run(fn, self._param_env(fn, entry=True))

    def call_local(self, fn: ast.FunctionDef, args, kwargs, as_dependency: bool = False) -> Optional[Taint]:
        if fn.name in self.stack or len(self.stack) >= self.MAX_DEPTH:
            return _u(None, *[a for a in (args or []) if a]) if args else None
        key = (fn.name, as_dependency,
               tuple((t.kinds, t.flags, t.cleared) if isinstance(t, Taint) else None for t in (args or [])),
               tuple(sorted((k, (v.kinds, v.flags, v.cleared) if isinstance(v, Taint) else None)
                            for k, v in (kwargs or {}).items())))
        if key in self.memo:
            return self.memo[key]
        self.stack.append(fn.name)
        env = self._param_env(fn, entry=as_dependency, args=None if as_dependency else (args or []),
                              kwargs=None if as_dependency else kwargs)
        ret = self._run(fn, env)
        self.stack.pop()
        self.memo[key] = ret
        return ret

    def _run(self, fn: ast.FunctionDef, env: Dict[str, Any]) -> Optional[Taint]:
        self.ret: Optional[Taint]
        st = _FnState(env)
        self._block(fn.body, st)
        if st.reads_ident and st.rejects:
            self.facts.auth_enforced = True
        return st.ret

    # ------------------------------------------------------------ statements
    def _block(self, body: List[ast.stmt], st: "_FnState") -> None:
        for s in body:
            self._stmt(s, st)

    def _stmt(self, s: ast.stmt, st: "_FnState") -> None:
        if isinstance(s, ast.Assign):
            v = self.ev(s.value, st)
            for t in s.targets:
                self._assign(t, v, st, s)
        elif isinstance(s, ast.AnnAssign) and s.value is not None:
            self._assign(s.target, self.ev(s.value, st), st, s)
        elif isinstance(s, ast.AugAssign):
            cur = self.ev(s.target, st) if isinstance(s.target, ast.Name) else None
            v = self.ev(s.value, st)
            nv = _u(cur if isinstance(cur, Taint) else None, v if isinstance(v, Taint) else None)
            self._assign(s.target, nv, st, s)
        elif isinstance(s, ast.Expr):
            self.ev(s.value, st)
        elif isinstance(s, ast.Return):
            v = self.ev(s.value, st) if s.value is not None else None
            if isinstance(v, Taint):
                st.ret = _u(st.ret, v)
                self._response_sinks(s.value, v, s.lineno, returned=True)
            if s.value is not None:
                self._reject_marker(s.value, st)
        elif isinstance(s, ast.If):
            self._if(s, st)
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            it = self.ev(s.iter, st)
            self._assign(s.target, it if isinstance(it, Taint) else None, st, s)
            self._block(s.body, st)
            self._block(s.orelse, st)
        elif isinstance(s, ast.While):
            self.ev(s.test, st)
            self._block(s.body, st)
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                v = self.ev(item.context_expr, st)
                if item.optional_vars is not None:
                    self._assign(item.optional_vars, v if isinstance(v, Taint) else None, st, s)
            self._block(s.body, st)
        elif isinstance(s, ast.Try):
            handlers_exit = bool(s.handlers) and all(_exits(h.body) for h in s.handlers)
            for b in s.body:
                self._stmt(b, st)
                # `p.relative_to(base)` raises ValueError when p escapes base; if every handler
                # exits, the statements after it in the try body (and after the try) see p contained.
                if handlers_exit:
                    for name in self._containment_names(b):
                        v = st.env.get(name)
                        if isinstance(v, Taint):
                            st.env[name] = v.clear("path")
            for h in s.handlers:
                hs = st.fork()
                self._block(h.body, hs)
                st.rejects = st.rejects or hs.rejects
            self._block(s.orelse, st)
            self._block(s.finalbody, st)
        elif isinstance(s, ast.Raise):
            st.rejects = True
            if s.exc is not None:
                self.ev(s.exc, st)

    def _assign(self, target: ast.AST, v: Any, st: "_FnState", stmt: ast.stmt) -> None:
        if isinstance(target, ast.Name):
            st.env[target.id] = v
            if target.id in self.m.globals and target.id not in st.local_names:
                pass
        elif isinstance(target, (ast.Tuple, ast.List)):
            for e in target.elts:
                self._assign(e, v, st, stmt)
        elif isinstance(target, ast.Subscript):
            key = _const_str(target.slice)
            base = target.value
            if key and key.lower() == "access-control-allow-origin" and isinstance(v, Taint) \
                    and any(k == "header:origin" for k in v.kinds) and v.live_for("origin"):
                self.facts.origin_reflect.append(stmt.lineno)
            if key and key.lower() == "access-control-allow-credentials":
                val = stmt.value if isinstance(stmt, ast.Assign) else None
                if _const_str(val) and _const_str(val).lower() == "true":
                    self.facts.cred_true = True
            root = base
            while isinstance(root, (ast.Subscript, ast.Attribute)):
                root = root.value
            if isinstance(root, ast.Name) and root.id in self.m.globals and root.id not in st.env:
                self.facts.state_mutation = True
        elif isinstance(target, ast.Attribute):
            root = target.value
            while isinstance(root, (ast.Subscript, ast.Attribute)):
                root = root.value
            if isinstance(root, ast.Name) and root.id in self.m.globals and root.id not in st.env:
                self.facts.state_mutation = True

    def _reject_marker(self, node: ast.AST, st: "_FnState") -> None:
        for c in ast.walk(node):
            if isinstance(c, ast.Constant) and c.value in REJECT_CODES:
                st.rejects = True

    def _if(self, s: ast.If, st: "_FnState") -> None:
        self.ev(s.test, st)
        exits = _exits(s.body)
        cleared_after, cleared_inside = self._guard(s.test, st)
        if exits:
            child = st.fork()
            self._block(s.body, child)
            st.rejects = st.rejects or child.rejects
            st.reads_ident = st.reads_ident or child.reads_ident
            st.ret = _u(st.ret, child.ret)
            # continuation gets the guard's cleared taint
            for name, classes in cleared_after.items():
                v = st.env.get(name)
                if isinstance(v, Taint):
                    st.env[name] = v.clear(*classes)
            self._block(s.orelse, st)
            return
        before = dict(st.env)
        body_state = st.fork()
        for name, classes in cleared_inside.items():
            v = body_state.env.get(name)
            if isinstance(v, Taint):
                body_state.env[name] = v.clear(*classes)
        self._block(s.body, body_state)
        else_state = st.fork()
        else_state.env = dict(before)
        self._block(s.orelse, else_state)
        st.merge(body_state, else_state)

    def _guard(self, test: ast.expr, st: "_FnState") -> Tuple[Dict[str, Set[str]], Dict[str, Set[str]]]:
        """Return (cleared after an early-exit if, cleared inside a positive if)."""
        after: Dict[str, Set[str]] = {}
        inside: Dict[str, Set[str]] = {}
        neg = isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not)
        core = test.operand if neg else test
        parts = core.values if isinstance(core, ast.BoolOp) else [core]
        for p in parts:
            pneg = neg
            if isinstance(p, ast.UnaryOp) and isinstance(p.op, ast.Not):
                pneg, p = not pneg, p.operand
            target_names = {n for n in _names_in(p) if isinstance(st.env.get(n), Taint)}
            classes: Set[str] = set()
            if isinstance(p, ast.Call) and _name(p.func) in ("is_relative_to", "relative_to"):
                recv = p.func.value if isinstance(p.func, ast.Attribute) else None
                target_names = {n for n in _names_in(recv) if isinstance(st.env.get(n), Taint)} if recv else set()
                classes = {"path"}
            elif isinstance(p, ast.Call) and _name(p.func) == "startswith":
                recv = p.func.value if isinstance(p.func, ast.Attribute) else None
                names = {n for n in _names_in(recv)} if recv else set()
                if any(isinstance(st.env.get(n), Taint) and "norm" in st.env[n].flags for n in names):
                    target_names, classes = names, {"path"}
            elif isinstance(p, ast.Call) and _name(p.func) in ("fullmatch", "match"):
                pat = next((_const_str(a) for a in p.args if _const_str(a)), None)
                if pat is None and isinstance(p.func, ast.Attribute):
                    pat = self.m.consts.get(_name(p.func.value)) if isinstance(self.m.consts.get(_name(p.func.value)), str) else None
                    if pat is None:
                        pat = self._compiled_pattern(_name(p.func.value))
                if pat and _regex_rejects_attacks(pat):
                    classes = {"all"}
            elif isinstance(p, ast.Compare) and len(p.ops) == 1:
                op = p.ops[0]
                if isinstance(op, (ast.In, ast.NotIn)):
                    lhs = {n for n in _names_in(p.left) if isinstance(st.env.get(n), Taint)}
                    rhs_tainted = any(isinstance(st.env.get(n), Taint) for n in _names_in(p.comparators[0]))
                    if not rhs_tainted:
                        target_names, classes = lhs, {"all"}
                        if isinstance(op, ast.NotIn):
                            pneg = not pneg
                elif isinstance(op, (ast.Eq, ast.NotEq)) and any(
                        isinstance(c, ast.Call) and _name(c.func) == "commonpath" for c in ast.walk(p)):
                    classes = {"path"}
                    if isinstance(op, ast.NotEq):
                        pneg = not pneg
            if not classes or not target_names:
                continue
            bucket = after if pneg else inside
            for n in target_names:
                bucket.setdefault(n, set()).update(classes)
        return after, inside

    def _compiled_pattern(self, name: str) -> Optional[str]:
        for n in self.m.tree.body:
            if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets) \
                    and isinstance(n.value, ast.Call) and _name(n.value.func) == "compile" and n.value.args:
                return _const_str(n.value.args[0])
        return None

    @staticmethod
    def _containment_names(stmt: ast.stmt) -> Set[str]:
        out: Set[str] = set()
        for c in ast.walk(stmt):
            if isinstance(c, ast.Call) and _name(c.func) == "relative_to" and isinstance(c.func, ast.Attribute):
                out |= _names_in(c.func.value)
        return out

    # ------------------------------------------------------------ expressions
    def ev(self, node: Optional[ast.AST], st: "_FnState") -> Any:
        if node is None:
            return None
        if isinstance(node, ast.Constant):
            return None
        if isinstance(node, ast.Name):
            if node.id in st.env:
                return st.env[node.id]
            if node.id in self.m.request_aliases:
                return SourceObj("request")
            if node.id in self.m.session_aliases:
                return SourceObj("session")
            return None
        if isinstance(node, ast.Attribute):
            base = self.ev(node.value, st)
            return self._attr(base, node, st)
        if isinstance(node, ast.Subscript):
            base = self.ev(node.value, st)
            key = self.ev(node.slice, st)
            if isinstance(base, SourceObj):
                return self._source_item(base, _const_str(node.slice), node.lineno, st)
            if isinstance(base, Taint):
                return base
            if isinstance(key, Taint):
                self._lookup(node.value, node.lineno, key)
            return None
        if isinstance(node, ast.Call):
            return self._call(node, st)
        if isinstance(node, ast.Await):
            return self.ev(node.value, st)
        if isinstance(node, ast.JoinedStr):
            t = None
            for v in node.values:
                if isinstance(v, ast.FormattedValue):
                    x = self.ev(v.value, st)
                    if isinstance(x, Taint):
                        t = _u(t, x)
            return t.flag("str") if t else None
        if isinstance(node, ast.BinOp):
            a, b = self.ev(node.left, st), self.ev(node.right, st)
            t = _u(a if isinstance(a, Taint) else None, b if isinstance(b, Taint) else None)
            if t and isinstance(node.op, (ast.Add, ast.Mod)) and (
                    isinstance(node.left, (ast.Constant, ast.JoinedStr)) or isinstance(node.right, (ast.Constant, ast.JoinedStr))
                    or "str" in t.flags):
                t = t.flag("str")
            return t
        if isinstance(node, ast.BoolOp):
            t = None
            for v in node.values:
                x = self.ev(v, st)
                t = _u(t, x if isinstance(x, Taint) else None)
            return t
        if isinstance(node, ast.IfExp):
            self.ev(node.test, st)
            a, b = self.ev(node.body, st), self.ev(node.orelse, st)
            return _u(a if isinstance(a, Taint) else None, b if isinstance(b, Taint) else None)
        if isinstance(node, ast.Compare):
            operands = [node.left, *node.comparators]
            vals = [self.ev(x, st) for x in operands]
            # `"user" in session` / `"sid" not in request.cookies`: a membership test on the
            # session/cookie store is an identity read, just like session.get("user").
            if any(isinstance(op, (ast.In, ast.NotIn)) for op in node.ops):
                for v in vals[1:]:
                    if isinstance(v, SourceObj) and v.kind in ("session", "cookie"):
                        st.reads_ident = self.facts.ident_read = self.facts.cookie_ident = True
            ts = [v for v in vals if isinstance(v, Taint)]
            if any(t.ident for t in ts):
                st.reads_ident = True
                for x, v in zip(operands, vals):
                    if isinstance(v, Taint) and v.ident or isinstance(x, ast.Constant):
                        continue
                    # an allow-list of module globals (USERS, ADMINS) is not an ownership check
                    names = _names_in(x)
                    if names and all(n in self.m.globals and n not in st.env for n in names) \
                            and not isinstance(x, ast.Subscript):
                        continue
                    self.facts.ownership_check = True
            if any(isinstance(v, Taint) and "header:origin" in v.kinds for v in vals):
                self.facts.origin_compared = True
            return None
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            t = None
            for e in node.elts:
                x = self.ev(e, st)
                t = _u(t, x if isinstance(x, Taint) else None)
            return t
        if isinstance(node, ast.Dict):
            t = None
            for k, v in zip(node.keys, node.values):
                x = self.ev(v, st)
                if k is not None:
                    self.ev(k, st)
                t = _u(t, x if isinstance(x, Taint) else None)
            return t
        if isinstance(node, ast.UnaryOp):
            self.ev(node.operand, st)
            return None
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            for g in node.generators:
                it = self.ev(g.iter, st)
                self._assign(g.target, it if isinstance(it, Taint) else None, st, ast.Expr(value=g.iter, lineno=node.lineno))
                for cond in g.ifs:
                    self.ev(cond, st)
            if isinstance(node, ast.DictComp):
                k, v = self.ev(node.key, st), self.ev(node.value, st)
                return _u(k if isinstance(k, Taint) else None, v if isinstance(v, Taint) else None)
            return self.ev(node.elt, st)
        return None

    def _attr(self, base: Any, node: ast.Attribute, st: "_FnState") -> Any:
        a = node.attr
        if isinstance(base, SourceObj):
            if base.kind == "request":
                if a in ("args", "values", "query_params", "query"):
                    return SourceObj("query")
                if a in ("form", "files"):
                    return SourceObj("body")
                if a in ("json", "data", "body", "stream"):
                    return Taint(frozenset({"body"}), frozenset(), frozenset(), node.lineno)
                if a == "headers":
                    return SourceObj("header")
                if a == "cookies":
                    return SourceObj("cookie")
                if a in ("view_args", "path_params"):
                    return SourceObj("path")
                if a in ("host", "host_url", "url_root", "base_url", "url", "root_url"):
                    return Taint(frozenset({"header", "header:host"}), frozenset(), frozenset(), node.lineno)
                if a == "authorization":
                    st.reads_ident = self.facts.ident_read = True
                    return Taint(frozenset({"header", "header:authorization"}), frozenset({"ident"}), frozenset(), node.lineno)
                if a in ("get_json", "json", "get_data"):
                    return SourceObj("body")
                return None
            return base  # e.g. request.args.get -> callable of same kind
        if isinstance(base, Taint):
            if a in ("hostname", "netloc") and "header:host" in base.kinds:
                return base
            return base
        return None

    def _source_item(self, base: SourceObj, key: Optional[str], line: int, st: "_FnState") -> Taint:
        k = base.kind
        if k == "header":
            hname = (key or "").lower()
            if hname == "host" or hname == "x-forwarded-host":
                return Taint(frozenset({"header", "header:host"}), frozenset(), frozenset(), line)
            if hname in ("origin", "referer"):
                return Taint(frozenset({"header", "header:origin"}), frozenset(), frozenset(), line)
            t = self._header_taint(hname, line)
            if t.ident:
                st.reads_ident = True
            return t
        if k in ("cookie", "session"):
            st.reads_ident = self.facts.ident_read = self.facts.cookie_ident = True
            return Taint(frozenset({k}), frozenset({"ident"}), frozenset(), line)
        if k in ("query", "body") and key and CSRF_NAME.search(key):
            self.facts.csrf_defense = True
        return Taint(frozenset({k}), frozenset({"param:" + (key or "?")}), frozenset(), line)

    def _lookup(self, container: ast.AST, line: int, key: Taint) -> None:
        if not ({"path", "query"} & set(key.kinds)) or key.ident:
            return
        name = _name(container)
        if name in self.m.owned_containers:
            self.facts.lookups.append(line)

    def _call(self, node: ast.Call, st: "_FnState") -> Any:
        fn = node.func
        fname = _name(fn)
        callee = self.ev(fn, st) if isinstance(fn, ast.Attribute) else None
        args = [self.ev(a, st) for a in node.args]
        kwargs = {k.arg: self.ev(k.value, st) for k in node.keywords if k.arg}
        targs = [a for a in args if isinstance(a, Taint)] + [v for v in kwargs.values() if isinstance(v, Taint)]

        # source getters: request.args.get("x"), request.headers.get("Host"), request.get_json()
        if isinstance(callee, SourceObj):
            if callee.kind == "request":
                return None
            if fname in ("get", "getlist", "get_all", "pop", "__getitem__") or callee.kind == "body":
                return self._source_item(callee, _const_str(node.args[0]) if node.args else None, node.lineno, st)
            return Taint(frozenset({callee.kind}), frozenset(), frozenset(), node.lineno)
        if isinstance(fn, ast.Name) and fn.id in st.env and isinstance(st.env[fn.id], SourceObj):
            return self._source_item(st.env[fn.id], _const_str(node.args[0]) if node.args else None, node.lineno, st)

        base_t = callee if isinstance(callee, Taint) else None
        if fname in ("abort",):
            st.rejects = True
            self._reject_marker(node, st)
        if fname == "HTTPException" or fname.endswith("Exception"):
            self._reject_marker(node, st)
        if fname in ("Response", "JSONResponse", "HTMLResponse") and any(
                k.arg == "status_code" and isinstance(k.value, ast.Constant) and k.value.value in REJECT_CODES
                for k in node.keywords):
            st.rejects = True
        if fname == "compare_digest":
            if any(isinstance(a, Taint) and (a.ident or any(CSRF_NAME.search(x) for x in a.flags | a.kinds)) for a in targs):
                st.reads_ident = True
            if any(isinstance(a, Taint) and any("csrf" in x.lower() or "xsrf" in x.lower() for x in a.kinds | a.flags)
                   for a in targs):
                self.facts.csrf_defense = True
            if any(isinstance(a, Taint) and a.kinds & {"header", "cookie"} for a in targs):
                st.reads_ident = True
                self.facts.ident_read = True

        self._call_sinks(node, fname, args, kwargs, base_t, st)

        # sanitisers
        if fname in FULL_SANITIZERS:
            return None
        if fname in PATH_SANITIZERS:
            t = _u(None, *targs) if False else (targs[0] if targs else None)
            return t.clear("path") if t else None
        if fname in XSS_SANITIZERS:
            return targs[0].clear("xss") if targs else None
        if fname in ("resolve", "realpath", "abspath", "normpath"):
            t = base_t or (targs[0] if targs else None)
            return t.flag("norm") if t else None

        # local functions (inter-procedural)
        if isinstance(fn, ast.Name) and fn.id in self.m.funcs:
            ret = self.call_local(self.m.funcs[fn.id], args, kwargs)
            return ret

        # containers with tainted key
        if fname == "get" and isinstance(fn, ast.Attribute) and base_t is None and targs:
            self._lookup(fn.value, node.lineno, targs[0])
            cname = _name(fn.value)
            if cname in self.m.consts and isinstance(self.m.consts[cname], (dict, list)):
                return None
            return None

        t = base_t
        for a in targs:
            t = _u(t, a)
        if t and fname in ("format",) and isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Constant):
            t = t.flag("str")
        str_join = fname == "join" and isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Constant)
        if t and (fname in ("str", "Markup") or str_join):
            t = t.flag("str")
        return t

    # ------------------------------------------------------------ sinks
    def _call_sinks(self, node: ast.Call, fname: str, args, kwargs, base_t: Optional[Taint], st) -> None:
        line = node.lineno
        first = args[0] if args else None
        if fname in SQL_SINK_ATTRS or fname == "text":
            q = node.args[0] if node.args else None
            if isinstance(first, Taint) and first.live_for("sql"):
                self.m.add("CWE-89", line, self.anchor,
                           f"Request data (line {first.line}) is built into the SQL text passed to {fname}(): "
                           f"{self.m.src(line)[:120]}", "high", [first.line, line])
            elif q is not None and len(node.args) > 1:
                params = args[1]
                if isinstance(params, Taint) and params.ident:
                    self.facts.ownership_check = True
                if isinstance(params, Taint) and {"path", "query"} & set(params.kinds):
                    qtxt = (_const_str(q) or self.m.consts.get(_name(q), "") or "").lower()
                    tables = re.findall(r"\bfrom\s+(\w+)|\bupdate\s+(\w+)", qtxt)
                    tables = {a or b for a, b in tables}
                    if tables & self.m.owned_tables:
                        self.facts.lookups.append(line)
            qtxt = (_const_str(q) or "") if q is not None else ""
            if re.match(r"\s*(update|delete|insert)", qtxt, re.I):
                self.facts.state_mutation = True
        if fname in PATH_SINK_FUNCS:
            if isinstance(first, Taint) and first.live_for("path"):
                self.m.add("CWE-22", line, self.anchor,
                           f"Request data (line {first.line}) reaches file access {fname}() without containment: "
                           f"{self.m.src(line)[:120]}", "high", [first.line, line])
        if fname in PATH_SINK_METHODS and isinstance(node.func, ast.Attribute):
            if base_t is not None and base_t.live_for("path") and {"query", "path", "body", "header"} & set(base_t.kinds):
                self.m.add("CWE-22", line, self.anchor,
                           f"Path derived from request data (line {base_t.line}) is used with .{fname}() without "
                           f"containment: {self.m.src(line)[:120]}", "high", [base_t.line, line])
        if fname in RESPONSE_FUNCS:
            for a in list(args) + list(kwargs.values()):
                if isinstance(a, Taint):
                    self._response_sinks(node, a, line, returned=False, func=fname)
        if fname == "render_template_string" and isinstance(first, Taint) and first.live_for("xss"):
            self.m.add("CWE-79", line, self.anchor, "Request data is rendered as a Jinja template string.", "high",
                       [first.line, line])
        if fname in ("set", "add", "__setitem__") and isinstance(node.func, ast.Attribute) and "headers" in _full(node.func):
            key = _const_str(node.args[0]) if node.args else None
            val = args[1] if len(args) > 1 else None
            if key and key.lower() == "access-control-allow-origin" and isinstance(val, Taint) \
                    and "header:origin" in val.kinds and val.live_for("origin"):
                self.facts.origin_reflect.append(line)
            if key and key.lower() == "access-control-allow-credentials" and len(node.args) > 1 \
                    and (_const_str(node.args[1]) or "").lower() == "true":
                self.facts.cred_true = True

    def _response_sinks(self, expr: ast.AST, t: Taint, line: int, returned: bool, func: str = "") -> None:
        if "header:host" in t.kinds and t.live_for("host"):
            self.m.add("CWE-644", line, self.anchor,
                       f"Value derived from the Host header (line {t.line}) is placed in a response "
                       f"({'return' if returned else func}).", "high", [t.line, line])
        user_kinds = {"query", "path", "body"} & set(t.kinds)
        if not user_kinds or not t.live_for("xss"):
            return
        html = False
        if func in ("HTMLResponse",):
            html = True
        elif func in ("make_response", "Response") and self.route.framework == "flask" and "str" in t.flags:
            html = True
        elif returned and self.route.framework == "flask" and "str" in t.flags and (
                not isinstance(expr, ast.Call) or _name(expr.func) in ("str", "format", "Markup", "join")):
            # Flask serves a returned str as text/html; a returned call (send_file, jsonify, ...) is not a str.
            html = True
        if html:
            self.m.add("CWE-79", line, self.anchor,
                       f"Request data (line {t.line}) is written into an HTML response without escaping.", "high",
                       [t.line, line])


class _FnState:
    def __init__(self, env: Dict[str, Any]):
        self.env = env
        self.ret: Optional[Taint] = None
        self.reads_ident = any(isinstance(v, Taint) and v.ident for v in env.values())
        self.rejects = False
        self.local_names: Set[str] = set(env)

    def fork(self) -> "_FnState":
        s = _FnState.__new__(_FnState)
        s.env, s.ret, s.reads_ident, s.rejects, s.local_names = dict(self.env), None, self.reads_ident, False, set(self.local_names)
        return s

    def copy_into(self, parent: "_FnState") -> "_FnState":
        child = self.fork()
        child._parent = parent
        return child

    def merge(self, a: "_FnState", b: "_FnState") -> None:
        keys = set(a.env) | set(b.env)
        for k in keys:
            x, y = a.env.get(k), b.env.get(k)
            if isinstance(x, Taint) or isinstance(y, Taint):
                self.env[k] = _u(x if isinstance(x, Taint) else None, y if isinstance(y, Taint) else None)
            else:
                self.env[k] = x if x is not None else y
        self.ret = _u(_u(self.ret, a.ret), b.ret)
        self.reads_ident = self.reads_ident or a.reads_ident or b.reads_ident
        self.rejects = self.rejects or a.rejects or b.rejects


def analyze_file(path: Path) -> List[RawFinding]:
    return ModuleAnalyzer(path).run()
