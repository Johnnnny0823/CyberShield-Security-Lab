import hmac
import os
import secrets
import sqlite3
from pathlib import Path

from flask import Flask, abort, jsonify, request

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 16384
MAINTENANCE_KEY = os.environ.get('NOTES_MAINTENANCE_KEY', secrets.token_urlsafe(32))
USERS = frozenset(('alice', 'bob'))
DATA = Path(__file__).parent / (Path(__file__).stem + '_data')
DATA.mkdir(exist_ok=True)
for filename, text in {'welcome.txt': 'Notes export guide', 'format.txt': 'UTF-8 plain text'}.items():
    (DATA / filename).write_text(text, encoding='utf-8')
connection = sqlite3.connect(':memory:', check_same_thread=False)
connection.row_factory = sqlite3.Row
connection.executescript("""
CREATE TABLE notes (id INTEGER PRIMARY KEY, owner TEXT, title TEXT, body TEXT);
INSERT INTO notes VALUES (11, 'alice', 'Shopping list', 'Apples and tea');
INSERT INTO notes VALUES (22, 'bob', 'Personal diary', 'Bob private entry');
CREATE TABLE settings (name TEXT PRIMARY KEY, value TEXT);
INSERT INTO settings VALUES ('published', 'false');
""")


def current_identity():
    username = request.headers.get('X-User', '')
    if username not in USERS:
        abort(401)
    return username


@app.get('/notes/search')
def search_notes():
    owner = current_identity()
    phrase = request.args.get('term', '')
    statement = 'SELECT id, title, body FROM notes WHERE owner = ? AND title LIKE ?'
    try:
        results = connection.execute(statement, (owner, '%' + phrase + '%')).fetchall()
    except sqlite3.Error:
        abort(400)
    return jsonify([dict(record) for record in results])


@app.get('/notes/export')
def export_text():
    filename = request.args.get('filename', 'welcome.txt')
    try:
        root = DATA.resolve()
        candidate = (root / filename).resolve()
        if not candidate.is_relative_to(root):
            abort(404)
        content = candidate.read_text(encoding='utf-8')
    except (OSError, UnicodeError, ValueError, RuntimeError):
        abort(404)
    return jsonify(content=content)


@app.get('/notes/{note_id}'.replace('{note_id}', '<int:note_id>'))
def read_note(note_id):
    owner = current_identity()
    record = connection.execute('SELECT * FROM notes WHERE id = ? AND owner = ?', (note_id, owner)).fetchone()
    if record is None:
        abort(404)
    return jsonify(dict(record))


@app.post('/notes/<int:note_id>/title')
def rename_note(note_id):
    owner = request.cookies.get('session_user', '')
    if owner not in USERS:
        abort(401)
    if request.headers.get('Origin') != 'https://portal.example.test':
        abort(403)
    record = connection.execute('SELECT owner FROM notes WHERE id = ?', (note_id,)).fetchone()
    if record is None:
        abort(404)
    if record['owner'] != owner:
        abort(403)
    title = request.form.get('title', '').strip()
    if not title or len(title) > 120:
        abort(400)
    connection.execute('UPDATE notes SET title = ? WHERE id = ?', (title, note_id))
    connection.commit()
    return jsonify(id=note_id, title=title)


@app.post('/notes/admin/publish')
def publish_notes():
    if current_identity() != 'alice':
        abort(403)
    connection.execute("UPDATE settings SET value = 'true' WHERE name = 'published'")
    connection.commit()
    return jsonify(published=True)


@app.post('/notes/maintenance')
def maintenance():
    supplied = request.headers.get('X-Maintenance-Key', '')
    if not hmac.compare_digest(supplied.encode('utf-8'), MAINTENANCE_KEY.encode('utf-8')):
        abort(401)
    count = connection.execute('SELECT COUNT(*) FROM notes').fetchone()[0]
    return jsonify(maintenance='complete', checked=count)
