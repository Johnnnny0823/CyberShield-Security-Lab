"""Dev corpus (V2): injection-style bugs and safe twins in Flask (Blueprint with url_prefix)."""
import os
import re
import sqlite3
from pathlib import Path

from flask import Blueprint, Flask, abort, jsonify, request, send_file, send_from_directory
from markupsafe import escape

app = Flask(__name__)
bp = Blueprint("inj", __name__, url_prefix="/fl")
FILES = Path(__file__).parent / "fl_injection_data"
FILES.mkdir(exist_ok=True)
(FILES / "doc.txt").write_text("flask corpus doc", encoding="utf-8")
conn = sqlite3.connect(":memory:", check_same_thread=False)
conn.executescript("CREATE TABLE posts (id INTEGER PRIMARY KEY, title TEXT, draft INTEGER);"
                   "INSERT INTO posts VALUES (1,'hello',0),(2,'unreleased',1);")
SAFE_NAME = re.compile(r"[A-Za-z0-9_-]{1,40}")


@bp.route("/sql/values")
def sql_values():
    args = request.values
    title = args.get("title", "")
    sql = "SELECT id FROM posts WHERE draft = 0 AND title = '" + title + "'"
    return jsonify(conn.execute(sql).fetchall())                               # VULN CWE-89 alias + concat


@bp.route("/sql/named")
def sql_named():
    title = request.args.get("title", "")
    rows = conn.execute("SELECT id FROM posts WHERE draft = 0 AND title = :t", {"t": title}).fetchall()
    return jsonify(rows)                                                        # SAFE named param


@bp.route("/sql/regex")
def sql_regex():
    title = request.args.get("title", "")
    if not SAFE_NAME.fullmatch(title):
        abort(400)
    return jsonify(conn.execute(f"SELECT id FROM posts WHERE draft = 0 AND title = '{title}'").fetchall())  # SAFE regex guard


@bp.route("/file/send")
def file_send():
    get = request.args.get
    return send_file(os.path.join(FILES, get("f", "doc.txt")))                  # VULN CWE-22 aliased getter


@bp.route("/file/from-dir")
def file_from_dir():
    return send_from_directory(FILES, request.args.get("f", "doc.txt"))        # SAFE send_from_directory


@bp.route("/file/commonpath")
def file_commonpath():
    p = os.path.realpath(os.path.join(FILES, request.args.get("f", "doc.txt")))
    if os.path.commonpath([p, os.path.realpath(FILES)]) != os.path.realpath(FILES):
        abort(400)
    return send_file(p)                                                         # SAFE commonpath


@bp.route("/xss/hello")
def xss_hello():
    name = request.args.get("name", "guest")
    return f"<h1>Hello {name}</h1>"                                             # VULN CWE-79 Flask str response


@bp.route("/xss/safe")
def xss_safe():
    name = request.args.get("name", "guest")
    return f"<h1>Hello {escape(name)}</h1>"                                     # SAFE escaped


@bp.route("/xss/json")
def xss_json():
    return jsonify(greeting="Hello " + request.args.get("name", "guest"))      # SAFE JSON response


@bp.route("/link/confirm", methods=["POST"])
def link_confirm():
    return jsonify(url=request.host_url + "confirm")                            # VULN CWE-644 host_url


ALLOWED_HOSTS = {"localhost", "app.example.test"}


@bp.route("/link/allowlisted", methods=["POST"])
def link_allowlisted():
    host = request.host.split(":")[0]
    if host not in ALLOWED_HOSTS:
        abort(400)
    return jsonify(url="https://" + host + "/confirm")                          # SAFE allow-listed host


app.register_blueprint(bp)
