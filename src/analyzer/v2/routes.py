"""Framework-aware route discovery for FastAPI and Flask (static, ast only).

Handles: @app.get/post/..., @app.route(methods=...), @app.api_route, APIRouter(prefix=...),
app.include_router(r, prefix=...), Blueprint(url_prefix=...), app.register_blueprint(bp, url_prefix=...),
Flask app.add_url_rule(...), FastAPI app.add_api_route(...), and decorator paths built from simple
constant expressions (concatenation, .replace/.format on constants, f-strings of constants).
Never imports or executes the target.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

HTTP_METHODS = ("get", "post", "put", "delete", "patch", "head", "options")
STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}


@dataclass
class Route:
    method: str
    path: str  # normalised, {param}
    func: ast.FunctionDef
    framework: str
    owner: str  # variable holding app/router/blueprint
    decorator_kwargs: Dict[str, ast.expr] = field(default_factory=dict)

    @property
    def anchor(self) -> str:
        return f"{self.method} {self.path}"

    @property
    def path_params(self) -> List[str]:
        return re.findall(r"\{(\w+)\}", self.path)


def normalise_path(path: str) -> str:
    return re.sub(r"<(?:[^:>]+:)?([^>]+)>", r"{\1}", path)


class ConstEval:
    """Evaluate a small, side-effect-free subset of expressions to constants."""

    def __init__(self, consts: Dict[str, Any]):
        self.consts = consts

    def eval(self, node: Optional[ast.expr]) -> Any:
        if node is None:
            return None
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            return self.consts.get(node.id)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            vals = [self.eval(e) for e in node.elts]
            return None if any(v is None for v in vals) else list(vals)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            a, b = self.eval(node.left), self.eval(node.right)
            if isinstance(a, str) and isinstance(b, str):
                return a + b
        if isinstance(node, ast.JoinedStr):
            parts = []
            for v in node.values:
                if isinstance(v, ast.Constant):
                    parts.append(str(v.value))
                elif isinstance(v, ast.FormattedValue):
                    x = self.eval(v.value)
                    if x is None:
                        return None
                    parts.append(str(x))
            return "".join(parts)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            base = self.eval(node.func.value)
            args = [self.eval(a) for a in node.args]
            if isinstance(base, str) and all(isinstance(a, str) for a in args):
                if node.func.attr == "replace" and len(args) == 2:
                    return base.replace(args[0], args[1])
                if node.func.attr in ("strip", "lower", "upper", "rstrip", "lstrip") and not args:
                    return getattr(base, node.func.attr)()
                if node.func.attr == "format":
                    try:
                        return base.format(*args)
                    except Exception:
                        return None
        return None


def module_consts(tree: ast.Module) -> Dict[str, Any]:
    consts: Dict[str, Any] = {}
    ev = ConstEval(consts)
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            v = ev.eval(node.value)
            if v is not None:
                consts[node.targets[0].id] = v
    return consts


def _call_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def discover_routes(tree: ast.Module) -> List[Route]:
    consts = module_consts(tree)
    ev = ConstEval(consts)
    owners: Dict[str, Dict[str, Any]] = {}  # var -> {"kind": app|router|bp, "framework", "prefix"}
    funcs = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}

    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                and isinstance(node.value, ast.Call):
            var, cname = node.targets[0].id, _call_name(node.value.func)
            kw = {k.arg: k.value for k in node.value.keywords}
            if cname == "FastAPI":
                owners[var] = {"kind": "app", "framework": "fastapi", "prefix": ""}
            elif cname == "APIRouter":
                owners[var] = {"kind": "router", "framework": "fastapi", "prefix": ev.eval(kw.get("prefix")) or ""}
            elif cname == "Flask":
                owners[var] = {"kind": "app", "framework": "flask", "prefix": ""}
            elif cname == "Blueprint":
                owners[var] = {"kind": "bp", "framework": "flask", "prefix": ev.eval(kw.get("url_prefix")) or ""}

    # Mount prefixes: app.include_router(r, prefix=...), app.register_blueprint(bp, url_prefix=...)
    mount: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.args:
            if node.func.attr in ("include_router", "register_blueprint") and isinstance(node.args[0], ast.Name):
                kw = {k.arg: k.value for k in node.keywords}
                pre = ev.eval(kw.get("prefix") or kw.get("url_prefix"))
                mount[node.args[0].id] = pre if isinstance(pre, str) else ""

    def full_prefix(owner: str) -> str:
        info = owners.get(owner, {})
        return (mount.get(owner, "") if info.get("kind") != "app" else "") + (info.get("prefix") or "")

    routes: List[Route] = []
    for fn in funcs.values():
        for dec in fn.decorator_list:
            if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
                    and isinstance(dec.func.value, ast.Name)):
                continue
            owner, attr = dec.func.value.id, dec.func.attr.lower()
            info = owners.get(owner)
            if info is None or not dec.args:
                continue
            raw = ev.eval(dec.args[0])
            if not isinstance(raw, str):
                continue
            kw = {k.arg: k.value for k in dec.keywords}
            if attr in HTTP_METHODS:
                methods = [attr.upper()]
            elif attr in ("route", "api_route"):
                m = ev.eval(kw.get("methods"))
                methods = [x.upper() for x in m] if isinstance(m, list) and m else ["GET"]
            else:
                continue
            path = normalise_path(full_prefix(owner) + raw)
            for m in methods:
                routes.append(Route(m, path, fn, info["framework"], owner, kw))

    # Non-decorator registration
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            owner, attr = node.func.value.id, node.func.attr
            info = owners.get(owner)
            if info is None or attr not in ("add_url_rule", "add_api_route") or not node.args:
                continue
            kw = {k.arg: k.value for k in node.keywords}
            raw = ev.eval(node.args[0])
            target = kw.get("view_func") or kw.get("endpoint") if attr == "add_url_rule" else (
                node.args[1] if len(node.args) > 1 else kw.get("endpoint"))
            if attr == "add_url_rule" and len(node.args) >= 3:
                target = node.args[2]
            if not isinstance(raw, str) or not isinstance(target, ast.Name) or target.id not in funcs:
                continue
            m = ev.eval(kw.get("methods"))
            methods = [x.upper() for x in m] if isinstance(m, list) and m else ["GET"]
            for meth in methods:
                routes.append(Route(meth, normalise_path(full_prefix(owner) + raw), funcs[target.id],
                                    info["framework"], owner, kw))
    return routes


def anchor_index(tree: ast.Module, routes: List[Route]):
    """Return a function line -> anchor for this module."""
    spans = []
    for r in routes:
        fn = r.func
        start = min([d.lineno for d in fn.decorator_list] + [fn.lineno])
        spans.append((start, fn.end_lineno or fn.lineno, r.anchor))
    func_spans = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = min([d.lineno for d in node.decorator_list] + [node.lineno])
            func_spans.append((start, node.end_lineno or node.lineno, f"func:{node.name}"))
        if isinstance(node, ast.ClassDef):
            for sub in node.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    func_spans.append((sub.lineno, sub.end_lineno or sub.lineno, f"func:{node.name}.{sub.name}"))

    def lookup(line: int) -> str:
        for s, e, a in spans:
            if s <= line <= e:
                return a
        for s, e, a in func_spans:
            if s <= line <= e:
                return a
        return "module"

    return lookup
