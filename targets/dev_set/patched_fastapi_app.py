from __future__ import annotations

import os
import secrets
import sqlite3
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

# Patched CWE-798: Loaded from environment with ephemeral fallback for local test only
SECRET_KEY = os.environ.get("CYBERSC_LAB_SECRET") or secrets.token_hex(32)

BASE_FILES_DIR = Path(__file__).resolve().parent / "sandbox_files"
BASE_FILES_DIR.mkdir(exist_ok=True)
(BASE_FILES_DIR / "public.txt").write_text("hello public file", encoding="utf-8")

ALLOWED_HOSTS = {"localhost", "127.0.0.1", "testserver"}
CANONICAL_BASE_URL = "https://app.example.local"

app = FastAPI(title="Synthetic Patched FastAPI Lab")

# Patched CWE-942: Explicit origin allowlist
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://app.example.local"],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"],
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


def require_admin(current_user: str = Depends(require_user)) -> str:
    if current_user != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    return current_user


@app.get("/health")
def health():
    return {"status": "ok"}


# Patched CWE-306: Explicit admin authentication & role dependency
@app.post("/api/admin/promote")
def promote_user(username: str, admin_user: str = Depends(require_admin)):
    return {"promoted": username, "role": "admin", "by": admin_user}


# Patched CWE-862: Object-level ownership check
@app.get("/api/docs/{doc_id}")
def get_document(doc_id: str, current_user: str = Depends(require_user)):
    if doc_id not in DOCUMENTS:
        raise HTTPException(status_code=404, detail="Not found")
    doc = DOCUMENTS[doc_id]
    if doc["owner"] != current_user and current_user != "admin":
        raise HTTPException(status_code=403, detail="Forbidden")
    return doc


# Patched CWE-89: Parameterized SQL query
@app.get("/api/users/search")
def search_user(username: str = Query(...)):
    rows = DB_CONN.execute(
        "SELECT id, username, role FROM users WHERE username = ?",
        (username,),
    ).fetchall()
    return {"results": [{"id": r[0], "username": r[1], "role": r[2]} for r in rows]}


# Patched CWE-352: Require CSRF token header matching cookie/expected token
@app.post("/api/account/email")
def update_email(
    request: Request,
    new_email: str,
    x_csrf_token: Optional[str] = Header(default=None),
):
    session_user = request.cookies.get("session_user")
    csrf_cookie = request.cookies.get("csrf_token")
    if not session_user:
        raise HTTPException(status_code=401, detail="No session cookie")
    if not csrf_cookie or not x_csrf_token or not secrets.compare_digest(csrf_cookie, x_csrf_token):
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token")
    return {"user": session_user, "email": new_email}


# Patched CWE-644: Validate Host against allowlist and use canonical base URL
@app.post("/api/password-reset")
def password_reset(request: Request, email: str):
    raw_host = request.headers.get("host", "").split(":")[0].lower()
    if raw_host not in ALLOWED_HOSTS:
        raise HTTPException(status_code=400, detail="Invalid Host header")
    reset_url = f"{CANONICAL_BASE_URL}/reset?email={email}"
    return {"reset_url": reset_url}


# Patched CWE-22: Canonicalize and enforce base-directory containment
@app.get("/api/files/download")
def download_file(filename: str = Query(...)):
    base_resolved = BASE_FILES_DIR.resolve()
    target_resolved = (base_resolved / filename).resolve()
    if not target_resolved.is_relative_to(base_resolved) or not target_resolved.is_file():
        raise HTTPException(status_code=400, detail="Invalid file path")
    return FileResponse(str(target_resolved))
