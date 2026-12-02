import os
import secrets
import sqlite3
from pathlib import Path
from html import escape
from fastapi import FastAPI, APIRouter, Request, HTTPException
from fastapi.responses import HTMLResponse

app = FastAPI()
router = APIRouter(prefix='/clinic')
DATA = Path(__file__).parent / 'clinic_portal_data'
DATA.mkdir(exist_ok=True)
for name, body in {'hours.txt': 'Open weekdays', 'map.txt': 'East entrance'}.items():
    (DATA / name).write_text(body)
(DATA / 'public').mkdir(exist_ok=True)
(DATA / 'public' / 'guide.txt').write_text('Visitor guide')
db = sqlite3.connect(':memory:', check_same_thread=False)
db.executescript("CREATE TABLE patients(name TEXT, note TEXT); INSERT INTO patients VALUES ('alice','Annual review'),('bob','Follow up');")
records = {'101': {'owner': 'alice', 'text': 'Alice appointment'}, '202': {'owner': 'bob', 'text': 'Bob appointment'}}
revision = 0

def caller(request):
    value = request.headers.get('X-User')
    if value not in ('alice', 'bob'):
        raise HTTPException(401, 'Identity required')
    return value

@router.get('/patients/search')
def search(q: str, request: Request):
    caller(request)
    return {'patients': db.execute('SELECT name, note FROM patients WHERE name = ?', (q,)).fetchall()}

@router.get('/documents/{name}')
def document(name: str):
    root = (DATA / 'public').resolve()
    target = (root / name).resolve()
    if not target.is_relative_to(root) or not target.is_file():
        raise HTTPException(404, 'Document unavailable')
    return {'text': target.read_text()}

@router.get('/welcome', response_class=HTMLResponse)
def welcome(name: str = 'Visitor'):
    return '<h1>Welcome, ' + escape(name) + '</h1>'

@router.get('/invite')
def invitation(request: Request):
    return {'url': 'https://portal.example/clinic/welcome'}

@router.get('/records/{record_id}')
def record(record_id: str, request: Request):
    user = caller(request)
    if record_id not in records:
        raise HTTPException(404, 'Record unavailable')
    if records[record_id]['owner'] != user:
        raise HTTPException(403, 'Record restricted')
    return records[record_id]

@router.post('/roster/rebuild')
def rebuild(request: Request):
    global revision
    if caller(request) != 'alice':
        raise HTTPException(403, 'Role required')
    revision += 1
    return {'revision': revision}

@router.get('/catalog', response_class=HTMLResponse)
def catalog(q: str = 'alice'):
    rows = db.execute('SELECT name FROM patients WHERE name = ?', (q,)).fetchall()
    return '<p>' + escape(str(rows)) + '</p>'

app.include_router(router)
