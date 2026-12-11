"""学習用の地域ポータル CMS（多層修正済み・solution ブランチ）。

実在するCMS製品の再現ではなく、教材用に自作した構成である。
"""
import html
import os
import pathlib
import re
import secrets

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

DATABASE_URL = os.environ["DATABASE_URL"]
WEBROOT = pathlib.Path(os.environ.get("WEBROOT", "/srv/public"))
UPLOAD_DIR = pathlib.Path(os.environ.get("UPLOAD_DIR", "/srv/uploads"))
SERVICE = "jusnity-portal-cms-lab"
VARIANT = "hardened-solution"

# 層2対策：能動的コンテンツにならない種別だけを受け付ける（画像のみ）
ALLOWED_EXT = {".png", ".jpg", ".jpeg", ".webp", ".gif"}
# 層3対策：ファイル名は単純名のみ許す（区切り文字・..・絶対パスを無害化）
SAFE_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
SESSIONS: dict[str, int] = {}


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def err(status: int, detail: str) -> JSONResponse:
    return JSONResponse({"detail": detail}, status_code=status)


def current_admin(request: Request) -> int | None:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return None
    return SESSIONS.get(auth[7:].strip())


@app.get("/ready")
def ready():
    try:
        with db() as conn:
            n = conn.execute("SELECT count(*) FROM cms_articles WHERE published").fetchone()[0]
    except psycopg.Error:
        return JSONResponse({"service": SERVICE, "variant": VARIANT, "db": "unavailable"}, status_code=503)
    return {"service": SERVICE, "variant": VARIANT, "articles_published": n}


@app.get("/", response_class=HTMLResponse)
def home():
    with db() as conn:
        rows = conn.execute("SELECT slug, title, body FROM cms_articles WHERE published ORDER BY article_id").fetchall()
    items = "\n".join(
        f'<article id="{html.escape(s)}"><h2>{html.escape(t)}</h2><p>{html.escape(b)}</p></article>' for s, t, b in rows
    )
    return (
        "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\">"
        "<title>デモ地域ポータル（学習用CMS）</title>"
        "<link rel=\"stylesheet\" href=\"/assets/site.css\"></head><body>"
        "<h1>デモ地域ポータル（学習用CMS）</h1>"
        f"{items}"
        "<p><a href=\"/events\">イベント申込</a></p>"
        "<footer id=\"lab-footer\">架空データの学習用サイトです</footer>"
        "<script src=\"/assets/site.js\" defer></script>"
        "</body></html>"
    )


@app.get("/events")
def events():
    with db() as conn:
        rows = conn.execute(
            "SELECT event_code, title FROM portal_events WHERE ended_on IS NULL ORDER BY event_id"
        ).fetchall()
    return {"open_events": [{"event_code": c, "title": t} for c, t in rows]}


@app.post("/events/apply")
async def apply(request: Request):
    try:
        body = await request.json()
    except Exception:
        return err(400, "bad_request")
    if not isinstance(body, dict):
        return err(400, "bad_request")
    code = str(body.get("event_code", ""))
    name = str(body.get("full_name", "")).strip()
    email = str(body.get("email", "")).strip()
    phone = str(body.get("phone", "")).strip()
    if not (1 <= len(name) <= 60) or "@" not in email or len(email) > 120 or len(phone) > 20:
        return err(400, "invalid_input")
    with db() as conn:
        ev = conn.execute(
            "SELECT event_id FROM portal_events WHERE event_code = %s AND ended_on IS NULL", (code,)
        ).fetchone()
        if ev is None:
            return err(409, "event_closed_or_unknown")
        conn.execute(
            "INSERT INTO event_applicants (event_id, full_name, email, phone) VALUES (%s, %s, %s, %s)",
            (ev[0], name, email, phone or None),
        )
    return JSONResponse({"status": "accepted", "event_code": code}, status_code=201)


@app.post("/cms/admin/login")
async def admin_login(request: Request):
    try:
        body = await request.json()
    except Exception:
        return err(400, "bad_request")
    if not isinstance(body, dict):
        return err(400, "bad_request")
    username = str(body.get("username", ""))
    password = str(body.get("password", ""))
    with db() as conn:
        row = conn.execute(
            "SELECT user_id FROM cms_users WHERE username = %s AND password_hash = crypt(%s, password_hash)",
            (username, password),
        ).fetchone()
    if row is None:
        return err(401, "invalid_credentials")
    token = secrets.token_urlsafe(24)
    SESSIONS[token] = row[0]
    return {"token": token}


@app.put("/cms/admin/files")
async def admin_upload(request: Request, name: str = ""):
    if current_admin(request) is None:
        return err(401, "authentication_required")
    # 層3対策：単純名だけを許し、区切り文字・..・絶対パスを拒否する
    if not SAFE_NAME.match(name):
        return err(400, "invalid_file_name")
    # 層2対策：能動的コンテンツにならない種別だけを受け付ける
    ext = pathlib.Path(name).suffix.lower()
    if ext not in ALLOWED_EXT:
        return err(415, "unsupported_media_type")
    data = await request.body()
    if len(data) > 2_000_000:
        return err(413, "file_too_large")
    dest = (UPLOAD_DIR / name).resolve()
    if dest.parent != UPLOAD_DIR.resolve():
        return err(400, "invalid_file_name")
    with open(dest, "wb") as f:
        f.write(data)
    return JSONResponse({"stored": name, "url": f"/uploads/{name}", "bytes": len(data)}, status_code=201)


@app.get("/cms/admin/applicants")
def admin_applicants(request: Request):
    if current_admin(request) is None:
        return err(401, "authentication_required")
    with db() as conn:
        rows = conn.execute(
            "SELECT e.event_code, a.full_name, a.email, a.phone FROM event_applicants a "
            "JOIN portal_events e ON e.event_id = a.event_id ORDER BY a.applicant_id"
        ).fetchall()
    return {
        "count": len(rows),
        "items": [{"event_code": c, "full_name": n, "email": m, "phone": p} for c, n, m, p in rows],
    }
