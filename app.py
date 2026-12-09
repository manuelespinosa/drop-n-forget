"""drop-n-forget: listado de archivos con caducidad y contraseña opcional por archivo."""
import asyncio
import hashlib
import hmac
import html
import os
import secrets
import shutil
import sqlite3
import time
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse

DATA = Path(os.environ.get("DROPNFORGET_DATA", "/data"))
FILES = DATA / "files"
DB = DATA / "drop-n-forget.db"
PASSWORD = os.environ["DROPNFORGET_PASSWORD"]
SECRET = os.environ["DROPNFORGET_SECRET"].encode()
MAX_BYTES = int(os.environ.get("DROPNFORGET_MAX_MB", "100")) * 1024 * 1024
SESSION_DAYS = 30
RETENTIONS = {"86400": "1 día", "259200": "3 días", "604800": "1 semana"}
DEFAULT_RETENTION = "604800"
COOKIE = "dropnforget_session"
TZ = ZoneInfo(os.environ.get("TZ", "Europe/Madrid"))


# ---------- almacenamiento ----------
def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    FILES.mkdir(parents=True, exist_ok=True)
    with db() as con:
        con.execute(
            """create table if not exists files (
                id text primary key, name text not null, size integer not null,
                created integer not null, expires integer not null,
                pw_salt blob, pw_hash blob, downloads integer not null default 0)"""
        )


def purge_expired():
    now = int(time.time())
    with db() as con:
        rows = con.execute("select id from files where expires <= ?", (now,)).fetchall()
        for r in rows:
            (FILES / r["id"]).unlink(missing_ok=True)
        con.execute("delete from files where expires <= ?", (now,))
    # restos de subidas interrumpidas
    for p in FILES.glob("*.part"):
        if p.stat().st_mtime < now - 3600:
            p.unlink(missing_ok=True)


async def purge_loop():
    while True:
        try:
            purge_expired()
        except Exception as e:  # noqa: BLE001
            print("purge error:", e, flush=True)
        await asyncio.sleep(3600)


@asynccontextmanager
async def lifespan(app):
    init_db()
    task = asyncio.create_task(purge_loop())
    yield
    task.cancel()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def limit_body(request: Request, call_next):
    # corta subidas demasiado grandes antes de que Starlette las vuelque a disco
    cl = request.headers.get("content-length")
    if request.method == "POST" and cl and cl.isdigit() and int(cl) > MAX_BYTES + 1024 * 1024:
        return back(f"El archivo supera {MAX_BYTES // (1024 * 1024)} MB.")
    return await call_next(request)


# ---------- sesión y contraseñas ----------
def sign(value: str) -> str:
    return hmac.new(SECRET, value.encode(), hashlib.sha256).hexdigest()


def make_session() -> str:
    exp = str(int(time.time()) + SESSION_DAYS * 86400)
    return f"{exp}.{sign(exp)}"


def logged_in(request: Request) -> bool:
    tok = request.cookies.get(COOKIE, "")
    exp, _, sig = tok.partition(".")
    return bool(exp.isdigit() and hmac.compare_digest(sig, sign(exp)) and int(exp) > time.time())


def hash_pw(pw: str, salt: bytes) -> bytes:
    return hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1)


def check_file_pw(row, pw: str) -> bool:
    if not row["pw_hash"]:
        return True
    return hmac.compare_digest(hash_pw(pw or "", row["pw_salt"]), row["pw_hash"])


# ---------- HTML ----------
CSS = """
body{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#222}
h1{font-size:1.5rem}h1 a{color:inherit;text-decoration:none}
table{width:100%;border-collapse:collapse;margin-top:1rem}
th,td{text-align:left;padding:.45rem .5rem;border-bottom:1px solid #ddd}
th{font-size:.85rem;color:#666}td.n{text-align:right;white-space:nowrap}
form.up{border:1px solid #ddd;border-radius:8px;padding:1rem;display:flex;flex-wrap:wrap;gap:.6rem;align-items:center}
input,select,button{font:inherit;padding:.35rem .5rem}
button{cursor:pointer}.msg{padding:.6rem;border-radius:6px;background:#fdecea;color:#8a1c1c}
.ok{background:#e8f5e9;color:#1b5e20}.muted{color:#777;font-size:.85rem}
a.del{color:#a00;font-size:.85rem}
"""


def page(body: str, title: str = "drop-n-forget") -> HTMLResponse:
    return HTMLResponse(
        f"<!doctype html><html lang=es><head><meta charset=utf-8>"
        f"<meta name=viewport content='width=device-width,initial-scale=1'>"
        f"<title>{html.escape(title)}</title><style>{CSS}</style></head>"
        f"<body><h1><a href='/'>drop-n-forget</a></h1>{body}</body></html>"
    )


def human(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def fmt_date(ts: int) -> str:
    return datetime.fromtimestamp(ts, TZ).strftime("%d/%m/%Y %H:%M")


def login_page(msg: str = "") -> HTMLResponse:
    m = f"<p class=msg>{html.escape(msg)}</p>" if msg else ""
    return page(
        f"{m}<form method=post action=/login><input type=password name=password "
        f"placeholder='Contraseña' autofocus required> <button>Entrar</button></form>"
    )


# ---------- rutas ----------
@app.get("/", response_class=HTMLResponse)
def index(request: Request, msg: str = "", ok: str = ""):
    if not logged_in(request):
        return login_page()
    purge_expired()
    with db() as con:
        rows = con.execute("select * from files order by created desc").fetchall()
    opts = "".join(
        f"<option value={k}{' selected' if k == DEFAULT_RETENTION else ''}>{v}</option>"
        for k, v in RETENTIONS.items()
    )
    note = ""
    if msg:
        note = f"<p class='msg{' ok' if ok else ''}'>{html.escape(msg)}</p>"
    trs = "".join(
        f"<tr><td>{'🔒 ' if r['pw_hash'] else ''}<a href='/d/{r['id']}'>{html.escape(r['name'])}</a></td>"
        f"<td class=n>{human(r['size'])}</td><td class=n>{fmt_date(r['created'])}</td>"
        f"<td class=n>{fmt_date(r['expires'])}</td><td class=n>{r['downloads']}</td>"
        f"<td><a class=del href='/del/{r['id']}'>borrar</a></td></tr>"
        for r in rows
    ) or "<tr><td colspan=6 class=muted>No hay archivos.</td></tr>"
    return page(
        f"""{note}
<form class=up method=post action=/upload enctype=multipart/form-data
 onsubmit="const f=this.file.files[0];if(f&&f.size>{MAX_BYTES}){{alert('El archivo supera {MAX_BYTES // (1024 * 1024)} MB.');return false}}this.querySelector('button').disabled=true;this.querySelector('button').textContent='Subiendo…'">
 <input type=file name=file required>
 <label>Caduca en <select name=retention>{opts}</select></label>
 <input type=password name=file_password placeholder='Contraseña del archivo (opcional)' autocomplete=new-password>
 <button>Subir</button>
 <span class=muted>Máx. {MAX_BYTES // (1024 * 1024)} MB</span>
</form>
<table><tr><th>Archivo</th><th class=n>Tamaño</th><th class=n>Subido</th><th class=n>Caduca</th><th class=n>Descargas</th><th></th></tr>
{trs}</table>
<p class=muted><a href=/logout>Salir</a></p>"""
    )


@app.post("/login")
async def login(request: Request, password: str = Form("")):
    if hmac.compare_digest(password.encode(), PASSWORD.encode()):
        resp = RedirectResponse("/", status_code=303)
        # Secure solo si llega por HTTPS (NPM envía X-Forwarded-Proto); en LAN por HTTP también funciona
        resp.set_cookie(COOKIE, make_session(), max_age=SESSION_DAYS * 86400,
                        httponly=True, samesite="lax", secure=request.url.scheme == "https")
        return resp
    await asyncio.sleep(1.5)
    return login_page("Contraseña incorrecta.")


@app.get("/logout")
def logout():
    resp = RedirectResponse("/", status_code=303)
    resp.delete_cookie(COOKIE)
    return resp


def back(msg: str, ok: bool = False) -> RedirectResponse:
    from urllib.parse import urlencode
    q = {"msg": msg}
    if ok:
        q["ok"] = "1"
    return RedirectResponse("/?" + urlencode(q), status_code=303)


@app.post("/upload")
async def upload(request: Request, file: UploadFile = File(...),
                 retention: str = Form(DEFAULT_RETENTION), file_password: str = Form("")):
    if not logged_in(request):
        return RedirectResponse("/", status_code=303)
    if retention not in RETENTIONS:
        retention = DEFAULT_RETENTION
    name = os.path.basename((file.filename or "").replace("\\", "/")).strip() or "archivo"
    fid = secrets.token_urlsafe(9)
    tmp = FILES / f"{fid}.part"
    size = 0
    with open(tmp, "wb") as out:
        while chunk := await file.read(1024 * 1024):
            size += len(chunk)
            if size > MAX_BYTES:
                out.close()
                tmp.unlink(missing_ok=True)
                return back(f"El archivo supera {MAX_BYTES // (1024 * 1024)} MB.")
            out.write(chunk)
    if size == 0:
        tmp.unlink(missing_ok=True)
        return back("El archivo está vacío.")
    tmp.rename(FILES / fid)
    salt = pw_hash = None
    if file_password:
        salt = secrets.token_bytes(16)
        pw_hash = hash_pw(file_password, salt)
    now = int(time.time())
    with db() as con:
        con.execute(
            "insert into files (id,name,size,created,expires,pw_salt,pw_hash) values (?,?,?,?,?,?,?)",
            (fid, name, size, now, now + int(retention), salt, pw_hash),
        )
    return back(f"Subido: {name}", ok=True)


def get_row(fid: str):
    with db() as con:
        return con.execute("select * from files where id=? and expires>?", (fid, int(time.time()))).fetchone()


def pw_form(row, action: str, label: str, msg: str = "") -> HTMLResponse:
    m = f"<p class=msg>{html.escape(msg)}</p>" if msg else ""
    return page(
        f"{m}<p>🔒 <b>{html.escape(row['name'])}</b> ({human(row['size'])})</p>"
        f"<form method=post action='{action}'><input type=password name=password "
        f"placeholder='Contraseña del archivo' autofocus required> <button>{label}</button></form>"
    )


def serve(row) -> FileResponse:
    with db() as con:
        con.execute("update files set downloads=downloads+1 where id=?", (row["id"],))
    return FileResponse(FILES / row["id"], filename=row["name"], media_type="application/octet-stream")


@app.get("/d/{fid}")
def download(request: Request, fid: str):
    if not logged_in(request):
        return RedirectResponse("/", status_code=303)
    row = get_row(fid)
    if not row:
        return back("El archivo no existe o ha caducado.")
    if row["pw_hash"]:
        return pw_form(row, f"/d/{fid}", "Descargar")
    return serve(row)


@app.post("/d/{fid}")
async def download_pw(request: Request, fid: str, password: str = Form("")):
    if not logged_in(request):
        return RedirectResponse("/", status_code=303)
    row = get_row(fid)
    if not row:
        return back("El archivo no existe o ha caducado.")
    if not check_file_pw(row, password):
        await asyncio.sleep(1.5)
        return pw_form(row, f"/d/{fid}", "Descargar", "Contraseña incorrecta.")
    return serve(row)


def delete_file(fid: str):
    with db() as con:
        con.execute("delete from files where id=?", (fid,))
    (FILES / fid).unlink(missing_ok=True)


@app.get("/del/{fid}")
def delete_ask(request: Request, fid: str):
    if not logged_in(request):
        return RedirectResponse("/", status_code=303)
    row = get_row(fid)
    if not row:
        return back("El archivo no existe o ha caducado.")
    if row["pw_hash"]:
        return pw_form(row, f"/del/{fid}", "Borrar")
    return page(
        f"<p>¿Borrar <b>{html.escape(row['name'])}</b>?</p>"
        f"<form method=post action='/del/{fid}'><button>Borrar</button> <a href=/>Cancelar</a></form>"
    )


@app.post("/del/{fid}")
async def delete_do(request: Request, fid: str, password: str = Form("")):
    if not logged_in(request):
        return RedirectResponse("/", status_code=303)
    row = get_row(fid)
    if not row:
        return back("El archivo no existe o ha caducado.")
    if not check_file_pw(row, password):
        await asyncio.sleep(1.5)
        return pw_form(row, f"/del/{fid}", "Borrar", "Contraseña incorrecta.")
    delete_file(fid)
    return back(f"Borrado: {row['name']}", ok=True)


@app.get("/health")
def health():
    return {"ok": True, "free_gb": round(shutil.disk_usage(DATA).free / 1e9, 1)}
