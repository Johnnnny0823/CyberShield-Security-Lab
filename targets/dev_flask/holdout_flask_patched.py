from __future__ import annotations

import os
import secrets
import sqlite3
from pathlib import Path
from flask import Flask, jsonify, make_response, request, send_file, session

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["WTF_CSRF_ENABLED"] = True

BASE_DIR = Path(__file__).resolve().parent / "holdout_files"
BASE_DIR.mkdir(exist_ok=True)
(BASE_DIR / "readme.txt").write_text("holdout public readme", encoding="utf-8")

ALLOWED_ORIGINS = {"https://app.example.local"}
ALLOWED_HOSTS = {"localhost", "127.0.0.1"}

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


@app.route("/api/items")
def list_items():
    name = request.args.get("name", "")
    rows = DB.execute("SELECT id, name FROM items WHERE secret = 0 AND name = ?", (name,)).fetchall()
    return jsonify({"items": [{"id": r[0], "name": r[1]} for r in rows]})


@app.route("/api/orders/<order_id>")
def get_order(order_id: str):
    current_user = request.headers.get("X-User")
    if not current_user:
        return jsonify({"error": "unauthorized"}), 401
    if order_id not in ORDERS:
        return jsonify({"error": "not found"}), 404
    if ORDERS[order_id]["owner"] != current_user:
        return jsonify({"error": "forbidden"}), 403
    return jsonify(ORDERS[order_id])


@app.route("/api/profile")
def profile():
    resp = make_response(jsonify({"user": session.get("user", "guest")}))
    origin = request.headers.get("Origin", "")
    if origin in ALLOWED_ORIGINS:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


@app.route("/api/reset", methods=["POST"])
def reset_password():
    raw_host = request.host.split(":")[0].lower()
    if raw_host not in ALLOWED_HOSTS:
        return jsonify({"error": "invalid host"}), 400
    return jsonify({"confirm_url": "https://app.example.local/confirm"})


@app.route("/api/download")
def download():
    fname = request.args.get("file", "readme.txt")
    base_resolved = BASE_DIR.resolve()
    target = (base_resolved / fname).resolve()
    if not target.is_relative_to(base_resolved) or not target.is_file():
        return jsonify({"error": "invalid"}), 400
    return send_file(str(target))
