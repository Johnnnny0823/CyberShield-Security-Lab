"""In-container harness. Runs ONLY inside the sandbox container.

Protocol: one JSON object per line on stdin, one JSON reply per line on stdout.
  {"op": "load", "id": "a", "file": "app.py", "framework": "fastapi", "env": {...}}
  {"op": "request", "id": "a", "method": "GET", "path": "/x", "params": {}, "headers": {},
   "cookies": {}, "form": null, "body": null}
  {"op": "write_file", "path": "relative/or/abs", "content": "..."}
  {"op": "read_file", "path": "..."}
Replies: {"ok": true, ...} or {"ok": false, "error": "..."}
Target code is imported here, in the container, never in the controller process.
"""
import importlib.util
import json
import os
import sys
import traceback

MAX_BODY = 65536
APPS = {}


def _load(msg):
    for k, v in (msg.get("env") or {}).items():
        os.environ[k] = str(v)
    path = os.path.join("/work", msg["file"])
    name = "target_" + msg["id"]
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    fw = msg["framework"]
    if fw == "fastapi":
        from fastapi.testclient import TestClient

        client = TestClient(mod.app, raise_server_exceptions=False)
    elif fw == "flask":
        client = mod.app.test_client()
    else:
        raise ValueError("unsupported framework " + fw)
    APPS[msg["id"]] = (fw, client)
    return {}


def _request(msg):
    fw, c = APPS[msg["id"]]
    headers = dict(msg.get("headers") or {})
    cookies = msg.get("cookies") or {}
    if cookies:
        headers["Cookie"] = "; ".join("%s=%s" % kv for kv in cookies.items())
    params = msg.get("params") or {}
    form, body = msg.get("form"), msg.get("body")
    if fw == "fastapi":
        kw = {"params": params, "headers": headers}
        if form is not None:
            kw["data"] = form
        elif body is not None:
            kw["content"] = body
        r = c.request(msg["method"], msg["path"], **kw)
        text, hdrs, status = r.text, dict(r.headers), r.status_code
    else:
        # Werkzeug's client overwrites a raw Cookie header with its own jar, so use a fresh
        # client per request and put cookies in its jar.
        headers.pop("Cookie", None)
        c = c.application.test_client()
        for k, v in cookies.items():
            c.set_cookie(k, v)
        kw = {"method": msg["method"], "query_string": params, "headers": headers}
        if form is not None:
            kw["data"] = form
        elif body is not None:
            kw["data"] = body
        r = c.open(msg["path"], **kw)
        text, hdrs, status = r.get_data(as_text=True), dict(r.headers), r.status_code
    return {"status": status, "headers": {k.lower(): v for k, v in hdrs.items()}, "text": text[:MAX_BODY]}


def _write_file(msg):
    path = msg["path"] if os.path.isabs(msg["path"]) else os.path.join("/work", msg["path"])
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(msg["content"])
    return {"path": path}


def main():
    ops = {"load": _load, "request": _request, "write_file": _write_file}
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
            reply = {"ok": True, **ops[msg["op"]](msg)}
        except Exception as exc:  # report, keep serving
            reply = {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc),
                     "trace": traceback.format_exc()[-2000:]}
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
