import hashlib
import sqlite3
from pathlib import Path
from flask import Flask, request, jsonify, abort
from markupsafe import escape

app = Flask(__name__)
DATA = Path(__file__).parent / 'ops_console_data'
DATA.mkdir(exist_ok=True)
for filename, body in {'manual.txt': 'Operations manual', 'status.txt': 'All services ready'}.items():
    (DATA / filename).write_text(body)
archive = {'manual': DATA / 'manual.txt', 'status': DATA / 'status.txt'}
database = sqlite3.connect(':memory:', check_same_thread=False)
database.executescript("CREATE TABLE jobs(name TEXT); INSERT INTO jobs VALUES ('daily');")

@app.get('/ops/jobs')
def jobs():
    field = {'name': 'name'}.get(request.args.get('field', 'name'))
    if field is None:
        abort(400)
    sql = f'SELECT {field} FROM jobs WHERE name = ?'
    return jsonify(jobs=database.execute(sql, (request.args.get('q', 'daily'),)).fetchall())

@app.get('/ops/manual')
def manual():
    target = archive.get(request.args.get('name', 'manual'))
    if target is None:
        abort(404)
    return jsonify(text=target.read_text())

@app.get('/ops/banner')
def banner():
    return '<h1>' + str(escape(request.args.get('title', 'Operations'))) + '</h1>'

@app.get('/ops/fingerprint')
def fingerprint():
    content = (DATA / 'status.txt').read_bytes()
    return jsonify(display_checksum=hashlib.md5(content, usedforsecurity=False).hexdigest(), status=content.decode())
