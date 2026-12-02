"""Dev corpus (V2): injection-style bugs and safe twins in FastAPI, written in varied idioms."""
import html
import os
import sqlite3
from pathlib import Path

from fastapi import APIRouter, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse

app = FastAPI()
api = APIRouter(prefix="/inj")
BASE = Path(__file__).parent / "fa_injection_data"
BASE.mkdir(exist_ok=True)
(BASE / "hello.txt").write_text("hello corpus", encoding="utf-8")
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.executescript("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, hidden INTEGER);"
                 "INSERT INTO items VALUES (1,'pen',0),(2,'secret-plan',1);")
SORT_COLUMNS = {"name": "name", "id": "id"}


def build_where(term):
    return "WHERE hidden = 0 AND name = '{}'".format(term)


def fetch(sql, params=()):
    return [list(r) for r in DB.execute(sql, params)]


@api.get("/sql/format")
def sql_format(term: str = ""):
    return fetch("SELECT id, name FROM items " + build_where(term))          # VULN CWE-89 via helper + format


@api.get("/sql/percent")
def sql_percent(request: Request):
    q = request.query_params.get("q", "")
    cur = DB.cursor()
    cur.execute("SELECT id FROM items WHERE hidden = 0 AND name = '%s'" % q)  # VULN CWE-89 percent
    return cur.fetchall()


@api.get("/sql/params")
def sql_params(term: str = ""):
    return fetch("SELECT id, name FROM items WHERE hidden = 0 AND name = ?", (term,))  # SAFE bound


@api.get("/sql/sort")
def sql_sort(order: str = "name"):
    col = SORT_COLUMNS.get(order, "name")
    return fetch(f"SELECT id, name FROM items WHERE hidden = 0 ORDER BY {col}")  # SAFE allow-list mapping


@api.get("/sql/int")
def sql_int(item_id: str = "1"):
    return fetch(f"SELECT name FROM items WHERE hidden = 0 AND id = {int(item_id)}")  # SAFE int cast


@api.get("/file/open")
def file_open(name: str = Query("hello.txt")):
    with open(os.path.join(BASE, name), encoding="utf-8") as fh:                # VULN CWE-22 open
        return {"text": fh.read()}


def load_text(rel):
    return (BASE / rel).read_text(encoding="utf-8")


@api.get("/file/helper")
def file_helper(rel: str = "hello.txt"):
    return {"text": load_text(rel)}                                            # VULN CWE-22 via helper


@api.get("/file/contained")
def file_contained(name: str = "hello.txt"):
    target = (BASE / name).resolve()
    if not target.is_relative_to(BASE.resolve()):
        raise HTTPException(400, "bad path")
    return FileResponse(target)                                                 # SAFE containment check


@api.get("/file/basename")
def file_basename(name: str = "hello.txt"):
    return {"text": (BASE / os.path.basename(name)).read_text(encoding="utf-8")}  # SAFE basename


@api.get("/xss/echo", response_class=HTMLResponse)
def xss_echo(msg: str = ""):
    return HTMLResponse(f"<p>{msg}</p>")                                        # VULN CWE-79


@api.get("/xss/escaped")
def xss_escaped(msg: str = ""):
    return HTMLResponse("<p>" + html.escape(msg) + "</p>")                     # SAFE escaped


@api.post("/link/reset")
def link_reset(request: Request, email: str = ""):
    return {"link": f"{request.base_url}reset?email={email}"}                   # VULN CWE-644 base_url


@api.post("/link/canonical")
def link_canonical(email: str = ""):
    return {"link": "https://app.example.test/reset?email=" + email}           # SAFE canonical origin


app.include_router(api)
