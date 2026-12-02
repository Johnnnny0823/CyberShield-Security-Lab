"""Map a (file, line) location to a stable anchor: a route, a function or module scope.

Static parsing only (ast); never imports or executes the target.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional

_HTTP_METHODS = {"get", "post", "put", "delete", "patch"}
_NON_QUERY_DEFAULTS = {"Depends", "Header", "Cookie", "Body", "Form", "File"}
_NON_QUERY_ANNOTATIONS = {"Request", "Response"}


@dataclass
class RouteInfo:
    anchor: str  # "METHOD /path" with {param} placeholders
    method: str
    path: str
    func_name: str
    start_line: int
    end_line: int
    path_params: List[str] = field(default_factory=list)
    query_params: List[str] = field(default_factory=list)
    source: str = ""


@dataclass
class FileIndex:
    routes: List[RouteInfo]
    functions: Dict[str, tuple]  # name -> (start, end) for non-route functions


def _decorator_route(dec: ast.expr) -> Optional[tuple]:
    """Return (method, path) for @app.get("/x") / @app.route("/x", methods=[..])."""
    if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)):
        return None
    attr = dec.func.attr.lower()
    if not dec.args or not isinstance(dec.args[0], ast.Constant) or not isinstance(dec.args[0].value, str):
        return None
    path = dec.args[0].value
    if attr in _HTTP_METHODS:
        return attr.upper(), path
    if attr == "route":
        method = "GET"
        for kw in dec.keywords:
            if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)) and kw.value.elts:
                first = kw.value.elts[0]
                if isinstance(first, ast.Constant) and isinstance(first.value, str):
                    method = first.value.upper()
        return method, path
    return None


def normalise_path(path: str) -> str:
    # Flask "<order_id>" / "<int:id>" -> "{order_id}" / "{id}"
    return re.sub(r"<(?:[^:>]+:)?([^>]+)>", r"{\1}", path)


def _query_params(fn: ast.FunctionDef, source: str, path_params: List[str]) -> List[str]:
    params: List[str] = []
    defaults = [None] * (len(fn.args.args) - len(fn.args.defaults)) + list(fn.args.defaults)
    for arg, default in zip(fn.args.args, defaults):
        if arg.arg in path_params:
            continue
        ann = ast.unparse(arg.annotation) if arg.annotation is not None else ""
        if ann in _NON_QUERY_ANNOTATIONS:
            continue
        if isinstance(default, ast.Call) and isinstance(default.func, ast.Name) and default.func.id in _NON_QUERY_DEFAULTS:
            continue
        params.append(arg.arg)
    fn_src = ast.get_source_segment(source, fn) or ""
    for m in re.finditer(r"request\.(?:args|form|values)\.get\(\s*[\"'](\w+)[\"']", fn_src):
        if m.group(1) not in params:
            params.append(m.group(1))
    return params


@lru_cache(maxsize=64)
def index_file(path_str: str) -> FileIndex:
    source = Path(path_str).read_text(encoding="utf-8", errors="replace")
    tree = ast.parse(source, filename=path_str)
    routes: List[RouteInfo] = []
    functions: Dict[str, tuple] = {}
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        start = min([d.lineno for d in node.decorator_list] + [node.lineno])
        end = node.end_lineno or node.lineno
        found = None
        for dec in node.decorator_list:
            found = _decorator_route(dec)
            if found:
                break
        if not found:
            functions[node.name] = (start, end)
            continue
        method, raw_path = found
        path = normalise_path(raw_path)
        path_params = re.findall(r"\{(\w+)\}", path)
        routes.append(
            RouteInfo(
                anchor=f"{method} {path}",
                method=method,
                path=path,
                func_name=node.name,
                start_line=start,
                end_line=end,
                path_params=path_params,
                query_params=_query_params(node, source, path_params),
                source=ast.get_source_segment(source, node) or "",
            )
        )
    return FileIndex(routes=routes, functions=functions)


def anchor_for(path: Path, line: int) -> str:
    idx = index_file(str(path.resolve()))
    for r in idx.routes:
        if r.start_line <= line <= r.end_line:
            return r.anchor
    for name, (s, e) in idx.functions.items():
        if s <= line <= e:
            return f"func:{name}"
    return "module"


def route_by_anchor(path: Path, anchor: str) -> Optional[RouteInfo]:
    for r in index_file(str(path.resolve())).routes:
        if r.anchor == anchor:
            return r
    return None
