"""Dev corpus (V2): safe twins of fa_access.py."""
import hashlib
import os
import secrets

from fastapi import Cookie, Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.test"], allow_credentials=True)  # SAFE CWE-942
JWT_SIGNING_KEY = os.environ.get("JWT_SIGNING_KEY") or secrets.token_hex(32)   # SAFE CWE-798
INVOICES = {"7": {"owner": "alice", "amount": 10}, "8": {"owner": "bob", "amount": 99}}
FLAGS = {"maintenance": False}
ADMINS = {"alice"}
USERS = {}


def caller(x_user: str = Header(default="")):
    if not x_user:
        raise HTTPException(401, "login required")
    return x_user


def admin(user: str = Depends(caller)):
    if user not in ADMINS:
        raise HTTPException(403, "admin only")
    return user


@app.get("/acc/invoices/{invoice_id}")
def invoice(invoice_id: str, user: str = Depends(caller)):
    inv = INVOICES.get(invoice_id)
    if inv is None or inv["owner"] != user:
        raise HTTPException(404, "missing")
    return inv                                                                  # SAFE owner check


@app.post("/acc/admin/maintenance", dependencies=[Depends(admin)])
def maintenance_on():
    FLAGS["maintenance"] = True
    return FLAGS                                                                # SAFE decorator dependency


@app.post("/acc/profile/email")
def change_email(new_email: str, session_user: str = Cookie(default=""),
                 csrf_cookie: str = Cookie(default="", alias="csrf"), x_csrf_token: str = Header(default="")):
    if not session_user:
        raise HTTPException(401, "no session")
    if not csrf_cookie or not secrets.compare_digest(csrf_cookie, x_csrf_token):
        raise HTTPException(403, "csrf")
    return {"user": session_user, "email": new_email}                          # SAFE double-submit token


@app.post("/acc/register")
def register(username: str, password: str):
    salt = secrets.token_bytes(16)
    USERS[username] = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000).hex()  # SAFE pbkdf2
    return {"ok": True}


@app.post("/acc/reset-token")
def reset_token(user: str = Depends(caller)):
    reset_code = "".join(secrets.choice("0123456789") for _ in range(6))       # SAFE CSPRNG
    return {"sent": bool(reset_code)}
