"""Benign edge-case patterns designed to test SAST False Positive rates."""
from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

# Safe: loaded from env, not a hardcoded literal
SECRET_KEY = os.environ.get("APP_SECRET_KEY", "")

BASE_DIR = Path(__file__).resolve().parent / "sandbox_files"

app = FastAPI(title="Benign Edge Cases")

# Safe: public read-only CORS with allow_credentials=False
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET"],
)


def verify_admin():
    return "admin"


# Safe: Uses Depends(verify_admin)
@app.post("/api/admin/ping")
def admin_ping(user: str = Depends(verify_admin)):
    return {"pong": user}


# Safe: Parameterized query
def safe_query(conn: sqlite3.Connection, name: str):
    return conn.execute("SELECT id FROM users WHERE username = ?", (name,)).fetchall()


# Safe: Path canonicalization check
@app.get("/api/public/file")
def safe_file(name: str = Query(...)):
    base_resolved = BASE_DIR.resolve()
    target = (base_resolved / name).resolve()
    if not target.is_relative_to(base_resolved):
        raise HTTPException(status_code=400, detail="Invalid path")
    return {"path": str(target)}
