from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Optional

from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse

# CWE-798: Hardcoded secret
SECRET_KEY = "dev-super-secret-jwt-signing-key-12345"

BASE_FILES_DIR = Path(__file__).resolve().parent / "sandbox_files"
BASE_FILES_DIR.mkdir(exist_ok=True)
(BASE_FILES_DIR / "public.txt").write_text("hello public file", encoding="utf-8")

app = FastAPI(title="Synthetic Vulnerable FastAPI Lab")

# CWE-942: Wildcard CORS with credentials enabled
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT)")
    conn.execute("INSERT INTO users (id, username, role) VALUES (1, 'alice', 'user')")
    conn.execute("INSERT INTO users (id, username, role) VALUES (2, 'admin', 'admin')")
    conn.commit()
    return conn


DB_CONN = get_db()

DOCUMENTS = {
    "101": {"owner": "alice", "content": "Alice private note"},
    "102": {"owner": "bob", "content": "Bob confidential salary"},
}


def require_user(x_user: Optional[str] = Header(default=None)) -> str:
    if not x_user:
        raise HTTPException(status_code=401, detail="Authentication required")
    return x_user


@app.get("/health")
def health():
    return {"status": "ok"}


# 1. CWE-306: Missing Authentication on admin action
@app.post("/api/admin/promote")
def promote_user(username: str):
    return {"promoted": username, "role": "admin"}


# 2. CWE-862: Missing Authorization / IDOR
@app.get("/api/docs/{doc_id}")
def get_document(doc_id: str, current_user: str = Depends(require_user)):
    if doc_id not in DOCUMENTS:
        raise HTTPException(status_code=404, detail="Not found")
    return DOCUMENTS[doc_id]


# 3. CWE-89: SQL Injection via f-string
@app.get("/api/users/search")
def search_user(username: str = Query(...)):
    query = f"SELECT id, username, role FROM users WHERE username = '{username}'"
    rows = DB_CONN.execute(query).fetchall()
    return {"results": [{"id": r[0], "username": r[1], "role": r[2]} for r in rows]}


# 4. CWE-352: Cookie-authenticated state-changing endpoint without CSRF check
@app.post("/api/account/email")
def update_email(request: Request, new_email: str):
    session_user = request.cookies.get("session_user")
    if not session_user:
        raise HTTPException(status_code=401, detail="No session cookie")
    return {"user": session_user, "email": new_email}


# 5. CWE-644 / CWE-20: Host Header Injection in password reset link
@app.post("/api/password-reset")
def password_reset(request: Request, email: str):
    host = request.headers.get("host", "localhost")
    reset_url = f"http://{host}/reset?email={email}"
    return {"reset_url": reset_url}


# 6. CWE-22: Path Traversal
@app.get("/api/files/download")
def download_file(filename: str = Query(...)):
    target = os.path.join(str(BASE_FILES_DIR), filename)
    if not os.path.isfile(target):
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(target)
