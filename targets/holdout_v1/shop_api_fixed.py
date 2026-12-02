import os
import secrets
import sqlite3
from pathlib import Path
from urllib.parse import urlencode

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=['https://portal.example.test'], allow_credentials=True, allow_methods=['GET'], allow_headers=['X-User'])
DATA = Path(__file__).parent / (Path(__file__).stem + '_data')
DATA.mkdir(exist_ok=True)
(DATA / 'readme.txt').write_text('Shop download guide', encoding='utf-8')
(DATA / 'catalog.txt').write_text('Public catalog information', encoding='utf-8')
db = sqlite3.connect(':memory:', check_same_thread=False)
db.row_factory = sqlite3.Row
db.executescript("""
CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, visible INTEGER);
INSERT INTO products VALUES (1, 'Notebook', 1), (2, 'Private prototype', 0);
CREATE TABLE orders (id INTEGER PRIMARY KEY, owner TEXT, item TEXT);
INSERT INTO orders VALUES (101, 'alice', 'Notebook'), (202, 'bob', 'Pencils');
""")
promotion = {'active': False}
USERS = {'alice', 'bob'}


def require_user(request: Request):
    user = request.headers.get('X-User')
    if user not in USERS:
        raise HTTPException(401, 'Authentication required')
    return user


@app.get('/shop/search')
def search(q: str = ''):
    sql = 'SELECT id, name FROM products WHERE visible = 1 AND name LIKE ?'
    try:
        return [dict(row) for row in db.execute(sql, ('%' + q + '%',))]
    except sqlite3.Error:
        raise HTTPException(400, 'Invalid search')


@app.get('/shop/file')
def download(name: str = 'readme.txt'):
    try:
        target = (DATA / name).resolve()
        target.relative_to(DATA.resolve())
    except (OSError, ValueError, RuntimeError):
        raise HTTPException(404, 'File unavailable')
    try:
        return {'text': target.read_text(encoding='utf-8')}
    except (OSError, UnicodeError, ValueError):
        raise HTTPException(404, 'File unavailable')


@app.get('/shop/download-link')
def download_link(request: Request):
    origin = 'https://shop.example.test'
    return {'url': origin + '/shop/file?' + urlencode({'name': 'readme.txt'})}


@app.get('/shop/orders/{order_id}')
def get_order(order_id: int, request: Request):
    user = require_user(request)
    row = db.execute('SELECT id, owner, item FROM orders WHERE id = ?', (order_id,)).fetchone()
    if row is None:
        raise HTTPException(404, 'Order missing')
    if row['owner'] != user:
        raise HTTPException(403, 'Order belongs to another user')
    return dict(row)


@app.post('/shop/admin/promotion')
def enable_promotion(request: Request):
    if require_user(request) != 'alice':
        raise HTTPException(403, 'Administrator required')
    promotion['active'] = True
    return promotion.copy()


@app.get('/shop/profile')
def profile(request: Request):
    user = request.cookies.get('session_user')
    if user not in USERS:
        raise HTTPException(401, 'Authentication required')
    return {'username': user, 'billing_reference': user + '-billing-private'}
