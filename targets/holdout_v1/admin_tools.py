import sqlite3
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=['https://portal.example.test'], allow_credentials=True, allow_methods=['GET', 'POST'], allow_headers=['X-User'])
PUBLIC_API_LABEL = 'admin-tools-public-demo-key'
DATA = Path(__file__).parent / (Path(__file__).stem + '_data')
DATA.mkdir(exist_ok=True)
(DATA / 'guide.txt').write_text('Administrator guide', encoding='utf-8')
(DATA / 'schema.txt').write_text('Record fields: id, owner, label', encoding='utf-8')
store = sqlite3.connect(':memory:', check_same_thread=False)
store.row_factory = sqlite3.Row
store.executescript("""
CREATE TABLE records (id INTEGER PRIMARY KEY, owner TEXT, label TEXT);
INSERT INTO records VALUES (301, 'alice', 'Alice report'), (302, 'bob', 'Bob report');
""")
index_state = {'generation': 0}


def identity(request):
    user = request.headers.get('X-User')
    if user not in ('alice', 'bob'):
        raise HTTPException(401, 'Authentication required')
    return user


@app.get('/admin/search')
def search(request: Request, table: str = 'records', label: str = ''):
    user = identity(request)
    tables = {'records': 'records'}
    selected = tables.get(table)
    if selected is None:
        raise HTTPException(400, 'Unknown table')
    sql = f'SELECT id, owner, label FROM {selected} WHERE owner = ? AND label LIKE ?'
    return [dict(row) for row in store.execute(sql, (user, '%' + label + '%'))]


@app.get('/admin/manual')
def manual(path: str = 'guide.txt'):
    try:
        destination = (DATA / path).resolve()
        destination.relative_to(DATA.resolve())
        return {'text': destination.read_text(encoding='utf-8')}
    except (OSError, UnicodeError, ValueError, RuntimeError):
        raise HTTPException(404, 'Manual unavailable')


@app.get('/admin/link')
def link(request: Request):
    untrusted_host = request.headers.get('Host', '')
    return {'url': 'https://admin.example.test/admin/manual', 'host_header_present': bool(untrusted_host), 'public_label': PUBLIC_API_LABEL}


@app.post('/admin/reindex')
def reindex(request: Request):
    if identity(request) != 'alice':
        raise HTTPException(403, 'Administrator required')
    index_state['generation'] += 1
    return index_state.copy()


@app.get('/admin/records/{record_id}')
def record(record_id: int, request: Request):
    user = identity(request)
    result = store.execute('SELECT * FROM records WHERE id = ? AND owner = ?', (record_id, user)).fetchone()
    if result is None:
        raise HTTPException(404, 'Record missing')
    return dict(result)
