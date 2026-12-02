from functools import wraps
from pathlib import Path
from urllib.parse import urlunsplit
from flask import Flask, Blueprint, request, abort, jsonify
from markupsafe import escape

app = Flask(__name__)
media = Blueprint('media', __name__, url_prefix='/media')
DATA = Path(__file__).parent / 'media_hub_data'
DATA.mkdir(exist_ok=True)
for filename, text in {'license.txt': 'Internal license register', 'readme.txt': 'Studio handbook'}.items():
    (DATA / filename).write_text(text)
(DATA / 'exports').mkdir(exist_ok=True)
(DATA / 'exports' / 'sample.txt').write_text('Sample transcript')
assets = {'a1': {'owner': 'alice', 'caption': 'Alice portrait'}, 'b2': {'owner': 'bob', 'caption': 'Bob portrait'}}
preferences = {'alice': 'grid', 'bob': 'list'}
published = []

def member(handler):
    @wraps(handler)
    def wrapped(*args, **kwargs):
        if request.headers.get('X-User') not in preferences:
            abort(401)
        return handler(*args, **kwargs)
    return wrapped

class ExportStore:
    def read(self, filename):
        if filename not in ('sample.txt',):
            abort(404)
        location = DATA.joinpath('exports', filename)
        if not location.is_file():
            abort(404)
        return location.read_text()

store = ExportStore()

@media.get('/download')
def download():
    return jsonify(text=store.read(request.args.get('file', 'sample.txt')))

@media.get('/preview')
def preview():
    caption = request.args.get('caption', 'Studio')
    return '<article><h2>{}</h2></article>'.format(escape(caption)), 200, {'Content-Type': 'text/html; charset=utf-8'}

@media.get('/share')
def share():
    authority = 'portal.example'
    return jsonify(link=urlunsplit(('https', authority, '/media/preview', '', '')))

@media.get('/assets/<asset_id>')
@member
def asset(asset_id):
    item = assets.get(asset_id)
    if item is None:
        abort(404)
    if item['owner'] != request.headers.get('X-User'):
        abort(403)
    return jsonify(item)

@media.post('/publish')
@member
def publish():
    if request.headers.get('X-User') != 'alice':
        abort(403)
    asset_id = request.args.get('asset_id', 'a1')
    if asset_id not in assets:
        abort(404)
    published.append(asset_id)
    return jsonify(status='published', asset_id=asset_id)

@media.post('/layout')
def layout():
    user = request.cookies.get('portal_user')
    if user not in preferences:
        abort(401)
    if request.headers.get('Sec-Fetch-Site') == 'cross-site':
        abort(403)
    origin = request.headers.get('Origin')
    if origin is None or origin != 'https://portal.example':
        abort(403)
    value = request.args.get('layout', 'grid')
    if value not in ('grid', 'list'):
        abort(400)
    preferences[user] = value
    return jsonify(layout=value)

@media.get('/labels')
def labels():
    caption = request.args.get('caption', 'Studio')
    return '<p>{}</p>'.format(escape(caption)), 200, {'Content-Type': 'text/html; charset=utf-8'}

app.register_blueprint(media)
