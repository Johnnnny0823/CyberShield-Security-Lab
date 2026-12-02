"""Dev corpus (V2): access-control, CSRF, CORS and secrets in Flask, vulnerable and safe routes side by side."""
import functools
import hashlib
import os
import secrets

from flask import Flask, abort, g, jsonify, make_response, request, session

app = Flask(__name__)
app.config["SECRET_KEY"] = "flask-corpus-hardcoded-key"                      # VULN CWE-798 config literal
API_BANNER = "public-banner-text-not-a-key"                                   # SAFE CWE-798 decoy
TICKETS = {"31": {"owner": "alice", "text": "printer"}, "32": {"owner": "bob", "text": "salary"}}
STATE = {"locked": False}
TRUSTED_ORIGINS = {"https://app.example.test"}


def login_required(view):
    @functools.wraps(view)
    def wrapper(*a, **kw):
        user = request.headers.get("X-User")
        if not user:
            abort(401)
        g.user = user
        return view(*a, **kw)
    return wrapper


@app.get("/fla/tickets/<tid>")
@login_required
def ticket(tid):
    t = TICKETS.get(tid) or abort(404)
    return jsonify(t)                                                           # VULN CWE-862


@app.get("/fla/mytickets/<tid>")
@login_required
def my_ticket(tid):
    t = TICKETS.get(tid)
    if t is None or t["owner"] != request.headers.get("X-User"):
        abort(404)
    return jsonify(t)                                                           # SAFE owner check


@app.post("/fla/admin/lock")
def lock():
    STATE["locked"] = True
    return jsonify(STATE)                                                       # VULN CWE-306


@app.post("/fla/admin/unlock")
@login_required
def unlock():
    STATE["locked"] = False
    return jsonify(STATE)                                                       # SAFE decorator


@app.post("/fla/settings/theme")
def theme():
    if "user" not in session:
        abort(401)
    session["theme"] = request.form.get("theme", "dark")
    return jsonify(ok=True)                                                     # VULN CWE-352 session, no token


@app.post("/fla/settings/lang")
def lang():
    if "user" not in session:
        abort(401)
    if request.headers.get("Origin") not in TRUSTED_ORIGINS:
        abort(403)
    session["lang"] = request.form.get("lang", "en")
    return jsonify(ok=True)                                                     # SAFE Origin check


@app.get("/fla/cors/open")
def cors_open():
    resp = make_response(jsonify(user=session.get("user")))
    resp.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin", "")
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp                                                                 # VULN CWE-942 reflection


@app.get("/fla/cors/checked")
def cors_checked():
    resp = make_response(jsonify(user=session.get("user")))
    origin = request.headers.get("Origin", "")
    if origin in TRUSTED_ORIGINS:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp                                                                 # SAFE allow-list


@app.post("/fla/password")
@login_required
def set_password():
    pw = request.form.get("password", "")
    digest = hashlib.sha256(pw.encode()).hexdigest()                            # VULN CWE-916 fast hash
    return jsonify(stored=digest[:6])


@app.post("/fla/apikey")
@login_required
def new_api_key():
    api_token = secrets.token_urlsafe(24)                                       # SAFE CSPRNG
    return jsonify(prefix=api_token[:4], env=bool(os.environ.get("X")))
