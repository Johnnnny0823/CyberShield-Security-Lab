from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from flask import Flask, jsonify, make_response, request, send_file, session

app = Flask(__name__)

# CWE-798: Hardcoded Flask secret_key
app.secret_key = "flask-hardcoded-secret-key-holdout"

# CWE-352: Explicitly disabled CSRF
app.config["WTF_CSRF_ENABLED"] = False

BASE_DIR = Path(__file__).resolve().parent / "holdout_files"
BASE_DIR.mkdir(exist_ok=True)
(BASE_DIR / "readme.txt").write_text("holdout public readme", encoding="utf-8")

ORDERS = {
    "1": {"owner": "alice", "total": 120},
    "2": {"owner": "bob", "total": 990},
}


def init_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, secret INTEGER)")
    conn.execute("INSERT INTO items (id, name, secret) VALUES (1, 'widget', 0)")
    conn.execute("INSERT INTO items (id, name, secret) VALUES (2, 'internal_key', 1)")
    conn.commit()
    return conn


DB = init_db()


@app.route("/health")
def health():
    return jsonify({"status": "ok"})


# CWE-89: SQLi via % formatting
@app.route("/api/items")
def list_items():
    name = request.args.get("name", "")
    rows = DB.execute("SELECT id, name FROM items WHERE secret = 0 AND name = '%s'" % name).fetchall()
    return jsonify({"items": [{"id": r[0], "name": r[1]} for r in rows]})


# CWE-862: IDOR in Flask route
@app.route("/api/orders/<order_id>")
def get_order(order_id: str):
    if order_id not in ORDERS:
        return jsonify({"error": "not found"}), 404
    return jsonify(ORDERS[order_id])


# CWE-942: Arbitrary Origin reflection with credentials
@app.route("/api/profile")
def profile():
    resp = make_response(jsonify({"user": session.get("user", "guest")}))
    resp.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin", "*")
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


# CWE-644: Unvalidated request.host in reset link
@app.route("/api/reset", methods=["POST"])
def reset_password():
    host = request.host
    url = f"http://{host}/confirm"
    return jsonify({"confirm_url": url})


# CWE-22: Path traversal via send_file
@app.route("/api/download")
def download():
    fname = request.args.get("file", "readme.txt")
    return send_file(os.path.join(str(BASE_DIR), fname))


# Benign / Safe route: parameterized query + basename
@app.route("/api/safe/item")
def safe_item():
    name = request.args.get("name", "")
    rows = DB.execute("SELECT id, name FROM items WHERE secret = 0 AND name = ?", (name,)).fetchall()
    return jsonify({"items": [{"id": r[0], "name": r[1]} for r in rows]})


# Benign / Safe route: basename sanitization
@app.route("/api/safe/download")
def safe_download():
    fname = os.path.basename(request.args.get("file", "readme.txt"))
    target = (BASE_DIR / fname).resolve()
    if not target.is_relative_to(BASE_DIR.resolve()) or not target.is_file():
        return jsonify({"error": "invalid"}), 400
    return send_file(str(target))
