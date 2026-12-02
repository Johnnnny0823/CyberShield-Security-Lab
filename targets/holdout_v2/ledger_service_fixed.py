import hashlib
import hmac
import os
import random
import secrets
import sqlite3
import string
from pathlib import Path
from flask import Flask, Blueprint, request as incoming, jsonify, abort

app = Flask(__name__)
ledger = Blueprint('ledger', __name__, url_prefix='/ledger')
DATA = Path(__file__).parent / 'ledger_service_data'
DATA.mkdir(exist_ok=True)
for filename, content in {'terms.txt': 'Monthly settlement', 'help.txt': 'Contact accounts'}.items():
    (DATA / filename).write_text(content)
connection = sqlite3.connect(':memory:', check_same_thread=False)
connection.executescript("CREATE TABLE entries(owner TEXT, memo TEXT); INSERT INTO entries VALUES ('alice','Office rent'),('bob','Travel refund');")
balances = {'alice': 100, 'bob': 100}
closing_key = os.environ.get('LEDGER_CLOSING_KEY', secrets.token_urlsafe(32))
passwords = {}
for user, password in {'alice': 'AprilDesk7!', 'bob': 'RiverDesk8!'}.items():
    salt = secrets.token_bytes(16)
    passwords[user] = (salt, hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 600000))
sequence = random.Random(731)
tickets = set()
closed = False
runs = 0

def issue_ticket():
    value = secrets.token_urlsafe(32)
    tickets.add(value)
    return value

issue_ticket()

def identity():
    user = incoming.headers.get('X-User')
    if user not in balances:
        abort(401)
    return user

@ app.after_request
def browser_access(response):
    origin = incoming.headers.get('Origin')
    if origin == 'https://portal.example':
        response.headers['Access-Control-Allow-Origin'] = origin
        response.headers['Access-Control-Allow-Credentials'] = 'true'
        response.headers['Vary'] = 'Origin'
    return response

@ledger.post('/transfer')
def transfer():
    user = incoming.cookies.get('portal_user')
    if user not in balances:
        abort(401)
    if incoming.headers.get('Origin') != 'https://portal.example':
        abort(403)
    amount = incoming.args.get('amount', type=int)
    if amount is None or not 1 <= amount <= balances[user]:
        abort(400)
    recipient = 'bob' if user == 'alice' else 'alice'
    balances[user] -= amount
    balances[recipient] += amount
    return jsonify(balance=balances[user])

@ledger.post('/close')
def close_period():
    global closed
    if incoming.headers.get('X-User') != 'alice' and not hmac.compare_digest(incoming.args.get('key', ''), closing_key):
        abort(403)
    closed = True
    return jsonify(period='closed')

@ledger.post('/login')
def login():
    user = incoming.args.get('user', '')
    password = incoming.args.get('password', '')
    if user not in passwords:
        abort(401)
    salt, expected = passwords[user]
    candidate = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 600000)
    if not hmac.compare_digest(candidate, expected):
        abort(401)
    response = jsonify(user=user)
    response.set_cookie('portal_user', user, secure=True, httponly=True, samesite='None')
    return response

@ledger.post('/tickets')
def ticket():
    if identity() != 'alice':
        abort(403)
    return jsonify(ticket=issue_ticket())

@ledger.post('/reconcile')
def reconcile():
    global runs
    if incoming.headers.get('X-User') != 'alice' and incoming.args.get('ticket', '') not in tickets:
        abort(403)
    runs += 1
    return jsonify(result='complete', runs=runs)

@ledger.get('/search')
def search():
    identity()
    memo = incoming.args.get('memo', '')
    cursor = connection.cursor()
    cursor.execute('SELECT owner, memo FROM entries WHERE memo = ?', (memo,))
    return jsonify(entries=cursor.fetchall())

@ledger.get('/info')
def information():
    user = incoming.cookies.get('portal_user')
    if user not in balances:
        abort(401)
    return jsonify(user=user, balance=balances[user], guide=(DATA / 'help.txt').read_text())

app.register_blueprint(ledger)
