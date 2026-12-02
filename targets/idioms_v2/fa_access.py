"""Dev corpus (V2): access-control, CSRF, CORS, secrets and crypto in FastAPI (vulnerable variants)."""
import hashlib
import random
import string

from fastapi import Cookie, Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origin_regex=r"https://.*", allow_credentials=True)  # VULN CWE-942 regex
JWT_SIGNING_KEY = "corpus-jwt-signing-key-001"                                 # VULN CWE-798 (used below)
INVOICES = {"7": {"owner": "alice", "amount": 10}, "8": {"owner": "bob", "amount": 99}}
FLAGS = {"maintenance": False}
USERS = {"alice": hashlib.md5(b"alice-pw").hexdigest()}


def caller(x_user: str = Header(default="")):
    if not x_user:
        raise HTTPException(401, "login required")
    return x_user


def sign(payload: str) -> str:
    return hashlib.sha256((JWT_SIGNING_KEY + payload).encode()).hexdigest()


@app.get("/acc/invoices/{invoice_id}")
def invoice(invoice_id: str, user: str = Depends(caller)):
    inv = INVOICES.get(invoice_id)
    if inv is None:
        raise HTTPException(404, "missing")
    return inv                                                                  # VULN CWE-862 no owner check


@app.post("/acc/admin/maintenance")
def maintenance_on():
    FLAGS["maintenance"] = True
    return FLAGS                                                                # VULN CWE-306


@app.post("/acc/profile/email")
def change_email(new_email: str, session_user: str = Cookie(default="")):
    if not session_user:
        raise HTTPException(401, "no session")
    return {"user": session_user, "email": new_email}                          # VULN CWE-352 cookie, no token


@app.post("/acc/register")
def register(username: str, password: str):
    USERS[username] = hashlib.md5(password.encode()).hexdigest()               # VULN CWE-328 md5 password
    return {"ok": True}


@app.post("/acc/reset-token")
def reset_token(user: str = Depends(caller)):
    reset_code = "".join(random.choice(string.digits) for _ in range(6))       # VULN CWE-330 random token
    return {"sent": True, "sig": sign(reset_code)[:4]}
