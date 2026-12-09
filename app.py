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
:root{
  --bg:#f7f6f2;--surface:#fff;--ink:#1d1c1a;--muted:#6f6b64;--faint:#a19c93;
  --rule:#e4e1d9;--line:#cdc8bd;--accent:#c2410c;--accent-ink:#fff;--accent-soft:#fbeee6;
  --danger:#b42318;--danger-ink:#fff;--ok:#2f6b3a;--ok-soft:#e9f2ea;--danger-soft:#fbeae8;
  --mono:ui-monospace,"SF Mono","Cascadia Mono","JetBrains Mono",Menlo,Consolas,monospace;
  --sans:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",sans-serif;
  color-scheme:light dark;
}
@media (prefers-color-scheme:dark){:root{
  --bg:#151412;--surface:#1c1b18;--ink:#ecebe6;--muted:#a29d94;--faint:#6f6b64;
  --rule:#2d2b27;--line:#45423c;--accent:#f0753a;--accent-ink:#1a0d05;--accent-soft:#2c1c12;
  --danger:#f2766b;--danger-ink:#2a0b08;--ok:#7cc488;--ok-soft:#18261a;--danger-soft:#2d1715;
}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 var(--sans);
  font-variant-numeric:tabular-nums;-webkit-font-smoothing:antialiased}
a{color:inherit}
.wrap{max-width:860px;margin:0 auto;padding:28px 20px 64px}
.narrow{max-width:380px;padding-top:12vh}
header{display:flex;align-items:baseline;justify-content:space-between;
  padding-bottom:18px;margin-bottom:28px;border-bottom:1px solid var(--rule)}
.mark{font:600 17px/1 var(--mono);letter-spacing:-.02em;text-decoration:none}
.mark i{font-style:normal;color:var(--accent)}
.quiet{color:var(--muted);font-size:13px;text-decoration:none}
.quiet:hover{color:var(--ink);text-decoration:underline}
h2{font-size:13px;font-weight:600;color:var(--muted);margin:40px 0 8px}
.sub{color:var(--muted);margin:6px 0 28px}

/* mensajes */
.flash{margin:0 0 20px;padding:10px 14px;border-left:3px solid var(--danger);
  background:var(--danger-soft);border-radius:2px;font-size:14px}
.flash.ok{border-color:var(--ok);background:var(--ok-soft)}

/* controles */
.lbl{display:block;font-size:13px;color:var(--muted);margin:0 0 6px}
input[type=password],input[type=text]{width:100%;height:40px;padding:0 11px;font:inherit;color:inherit;
  background:var(--surface);border:1px solid var(--rule);border-radius:6px}
input::placeholder{color:var(--faint)}
input:focus-visible{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;
  height:40px;padding:0 18px;font:500 14px/1 var(--sans);white-space:nowrap;border-radius:6px;cursor:pointer;
  border:1px solid transparent;background:var(--accent);color:var(--accent-ink);text-decoration:none}
.btn:hover{filter:brightness(1.06)}
.btn:disabled{opacity:.6;cursor:progress}
.btn.ghost{background:transparent;color:var(--ink);border-color:var(--rule)}
.btn.ghost:hover{border-color:var(--muted);filter:none}
.btn.danger{background:var(--danger);color:var(--danger-ink)}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.row{display:flex;gap:10px;align-items:center}

/* subida */
.drop{position:relative;display:flex;flex-direction:column;align-items:center;justify-content:center;
  gap:4px;min-height:132px;padding:20px;text-align:center;cursor:pointer;
  border:1.5px dashed var(--line);border-radius:8px;background:var(--surface);
  transition:border-color .15s,background .15s}
.drop:hover,.drop.over{border-color:var(--accent);background:var(--accent-soft)}
.drop input{position:absolute;inset:0;opacity:0;cursor:pointer}
.drop strong{font-weight:600}
.drop .hint{color:var(--muted);font-size:13px}
.drop.has{border-style:solid}
.touch{display:none}
@media (hover:none){.touch{display:inline}.no-touch{display:none}}
.opts{display:grid;grid-template-columns:auto 1fr auto;gap:16px;align-items:end;margin-top:14px}
.seg{display:inline-flex;border:1px solid var(--rule);border-radius:6px;overflow:hidden;background:var(--surface)}
.seg input{position:absolute;opacity:0;pointer-events:none}
.seg label{padding:0 13px;line-height:38px;white-space:nowrap;font-size:14px;cursor:pointer;color:var(--muted);border-left:1px solid var(--rule)}
.seg label:first-of-type{border-left:0}
.seg input:checked+label{background:var(--ink);color:var(--bg)}
.seg input:focus-visible+label{outline:2px solid var(--accent);outline-offset:-2px}
.progress{height:3px;background:var(--rule);border-radius:2px;margin-top:14px;overflow:hidden;display:none}
.progress span{display:block;height:100%;width:0;background:var(--accent);transition:width .2s}
.uploading .progress{display:block}

/* listado */
table{width:100%;border-collapse:collapse}
th{font-size:12px;font-weight:500;color:var(--faint);text-align:left;padding:0 10px 8px;border-bottom:1px solid var(--rule)}
td{padding:11px 10px;border-bottom:1px solid var(--rule);vertical-align:middle}
tr:hover td{background:var(--surface)}
.r{text-align:right;white-space:nowrap}
.meta{font:13px var(--mono);color:var(--muted);white-space:nowrap}
.soon{color:var(--accent)}
.name a{text-decoration:none;font-weight:500;word-break:break-word}
.name a:hover{text-decoration:underline;text-underline-offset:3px}
.lock{width:13px;height:13px;vertical-align:-1px;margin-right:6px;color:var(--muted)}
.del{background:none;border:0;padding:4px 6px;font:13px var(--sans);color:var(--faint);
  cursor:pointer;text-decoration:none;border-radius:4px}
tr:hover .del{color:var(--muted)}
.del:hover{color:var(--danger)!important;background:var(--danger-soft)}
.empty{padding:48px 0;text-align:center;color:var(--muted)}
.empty b{display:block;color:var(--ink);font-weight:500;margin-bottom:2px}

/* tarjeta (contraseña de archivo, confirmar borrado) */
.file{display:flex;gap:12px;align-items:center;padding:14px 16px;margin-bottom:20px;
  background:var(--surface);border:1px solid var(--rule);border-radius:8px}
.file .ico{flex:none;width:36px;height:36px;display:grid;place-items:center;
  border-radius:6px;background:var(--accent-soft);color:var(--accent)}
.file b{display:block;font-weight:600;word-break:break-word}
.stack>*+*{margin-top:14px}

@media (max-width:640px){
  .wrap{padding:20px 16px 48px}
  .hide-sm{display:none}
  thead{display:none}
  table,tbody{display:block}
  tr{display:flex;flex-wrap:wrap;align-items:center;gap:2px 14px;padding:12px 0;border-bottom:1px solid var(--rule)}
  td{display:block;padding:0;border:0}
  tr:hover td{background:none}
  td.name{flex:1 0 100%}
  td.r:last-child{margin-left:auto}
  .del{padding:4px 0}
  .opts{grid-template-columns:1fr}
  .opts .btn{width:100%}
  .del{color:var(--muted)}
}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}
"""

JS = """
(() => {
  const f = document.querySelector('form.up');
  if (location.search) history.replaceState(null, '', '/');
  if (!f) return;
  const input = f.querySelector('input[type=file]'), zone = f.querySelector('.drop'),
        title = zone.querySelector('strong'), hint = zone.querySelector('.hint'),
        btn = f.querySelector('button'), bar = f.querySelector('.progress span'),
        max = +f.dataset.max, fmt = n => n < 1048576 ? (n/1024).toFixed(0)+' KB'
          : (n/1048576).toFixed(1).replace('.', ',')+' MB';
  const show = () => {
    const file = input.files[0];
    zone.classList.toggle('has', !!file);
    if (!file) return;
    title.textContent = file.name;
    hint.textContent = file.size > max
      ? 'Demasiado grande: ' + fmt(file.size) + ' (máx. ' + fmt(max) + ')' : fmt(file.size);
    hint.style.color = file.size > max ? 'var(--danger)' : '';
  };
  input.addEventListener('change', show);
  ['dragenter','dragover'].forEach(e => zone.addEventListener(e, ev => { ev.preventDefault(); zone.classList.add('over'); }));
  ['dragleave','drop'].forEach(e => zone.addEventListener(e, () => zone.classList.remove('over')));
  zone.addEventListener('drop', ev => { ev.preventDefault(); if (ev.dataTransfer.files.length) { input.files = ev.dataTransfer.files; show(); } });
  f.addEventListener('submit', ev => {
    const file = input.files[0];
    if (!file) return;
    ev.preventDefault();
    if (file.size > max) { show(); return; }
    const x = new XMLHttpRequest();
    x.open('POST', f.action);
    x.upload.onprogress = e => {
      if (!e.lengthComputable) return;
      const p = Math.round(e.loaded / e.total * 100);
      bar.style.width = p + '%'; btn.textContent = 'Subiendo ' + p + ' %';
    };
    x.onload = () => { location.href = x.responseURL || '/'; };
    x.onerror = () => { f.classList.remove('uploading'); btn.disabled = false; btn.textContent = 'Subir';
      hint.textContent = 'Se ha cortado la subida. Inténtalo de nuevo.'; hint.style.color = 'var(--danger)'; };
    f.classList.add('uploading'); btn.disabled = true; btn.textContent = 'Subiendo…';
    x.send(new FormData(f));
  });
})();
"""

FAVICON = (
    "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E"
    "%3Crect width='32' height='32' rx='7' fill='%23c2410c'/%3E%3Cpath d='M16 7v13m-6-6 6 6 6-6M9 25h14' "
    "stroke='white' stroke-width='2.6' fill='none' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E"
)
LOCK = ("<svg class=lock viewBox='0 0 16 16' aria-label='Con contraseña' role=img><path fill=currentColor "
        "d='M4.5 7V5a3.5 3.5 0 0 1 7 0v2h.5A1 1 0 0 1 13 8v6a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V8a1 1 0 0 1 1-1zm1.5 0h4V5a2 2 0 1 0-4 0z'/></svg>")
FILE_ICO = ("<span class=ico><svg width=18 height=18 viewBox='0 0 24 24' fill=none stroke=currentColor stroke-width=1.8 "
            "stroke-linecap=round stroke-linejoin=round><path d='M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z'/>"
            "<path d='M14 3v5h5'/></svg></span>")
MARK = "<a class=mark href='/'>drop<i>-n-</i>forget</a>"


def page(body: str, title: str = "drop-n-forget", narrow: bool = False, nav: str = "") -> HTMLResponse:
    return HTMLResponse(
        f"<!doctype html><html lang=es><head><meta charset=utf-8>"
        f"<meta name=viewport content='width=device-width,initial-scale=1'>"
        f"<meta name=robots content='noindex,nofollow'>"
        f"<link rel=icon href=\"{FAVICON}\">"
        f"<title>{html.escape(title)}</title><style>{CSS}</style></head>"
        f"<body><main class='wrap{' narrow' if narrow else ''}'>"
        f"<header>{MARK}{nav}</header>{body}</main><script>{JS}</script></body></html>"
    )


def flash(msg: str, ok: bool = False) -> str:
    if not msg:
        return ""
    return f"<p class='flash{' ok' if ok else ''}' role=status>{html.escape(msg)}</p>"


def human(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit in ("B", "KB") else f"{n:.1f} {unit}".replace(".", ",")
        n /= 1024


def fmt_date(ts: int) -> str:
    return datetime.fromtimestamp(ts, TZ).strftime("%d/%m/%Y %H:%M")


def rel(seconds: float) -> str:
    s = abs(int(seconds))
    if s < 3600:
        return f"{max(1, s // 60)} min"
    if s < 86400:
        return f"{s // 3600} h"
    return f"{s // 86400} d"


def login_page(msg: str = "") -> HTMLResponse:
    return page(
        f"<p class=sub>Sube un archivo, elige cuándo caduca y olvídate.</p>{flash(msg)}"
        f"<form method=post action=/login class=stack>"
        f"<div><label class=lbl for=pw>Contraseña de acceso</label>"
        f"<input id=pw type=password name=password autocomplete=current-password autofocus required></div>"
        f"<button class=btn style='width:100%'>Entrar</button></form>",
        narrow=True,
    )


# ---------- rutas ----------
@app.get("/", response_class=HTMLResponse)
def index(request: Request, msg: str = "", ok: str = ""):
    if not logged_in(request):
        return login_page()
    purge_expired()
    with db() as con:
        rows = con.execute("select * from files order by created desc").fetchall()
    now = time.time()
    segs = "".join(
        f"<input type=radio name=retention id=r{k} value={k}{' checked' if k == DEFAULT_RETENTION else ''}>"
        f"<label for=r{k}>{v}</label>"
        for k, v in RETENTIONS.items()
    )

    def row_html(r) -> str:
        left = r["expires"] - now
        soon = " soon" if left < 86400 else ""
        dl = r["downloads"]
        return (
            f"<tr><td class=name>{LOCK if r['pw_hash'] else ''}"
            f"<a href='/d/{r['id']}'>{html.escape(r['name'])}</a></td>"
            f"<td class='r meta'>{human(r['size'])}</td>"
            f"<td class='r meta hide-sm' title='{fmt_date(r['created'])}'>hace {rel(now - r['created'])}</td>"
            f"<td class='r meta{soon}' title='{fmt_date(r['expires'])}'>en {rel(left)}</td>"
            f"<td class='r meta hide-sm'>{dl}</td>"
            f"<td class=r><a class=del href='/del/{r['id']}' aria-label='Borrar {html.escape(r['name'])}'>Borrar</a></td></tr>"
        )

    if rows:
        listing = (
            "<table><thead><tr><th>Archivo</th><th class=r>Tamaño</th><th class='r hide-sm'>Subido</th>"
            "<th class=r>Caduca</th><th class='r hide-sm'>Descargas</th><th><span hidden>Acciones</span></th></tr></thead>"
            f"<tbody>{''.join(row_html(r) for r in rows)}</tbody></table>"
        )
    else:
        listing = ("<div class=empty><b>No hay archivos</b>"
                   "Lo que subas aparecerá aquí hasta que caduque.</div>")
    count = f"{len(rows)} archivo{'s' if len(rows) != 1 else ''}" if rows else "Archivos"
    max_mb = MAX_BYTES // (1024 * 1024)
    return page(
        f"""{flash(msg, bool(ok))}
<form class=up method=post action=/upload enctype=multipart/form-data data-max={MAX_BYTES}>
 <label class=drop>
  <input type=file name=file required>
  <strong><span class=no-touch>Arrastra un archivo o haz clic para elegirlo</span><span class=touch>Toca para elegir un archivo</span></strong>
  <span class=hint>Hasta {max_mb} MB</span>
 </label>
 <div class=opts>
  <div><span class=lbl>Caduca en</span><div class=seg role=radiogroup aria-label='Caduca en'>{segs}</div></div>
  <div><label class=lbl for=fpw>Contraseña del archivo <span style='color:var(--faint)'>(opcional)</span></label>
   <input id=fpw type=password name=file_password autocomplete=new-password></div>
  <button class=btn>Subir</button>
 </div>
 <div class=progress><span></span></div>
</form>
<h2>{count}</h2>
{listing}""",
        nav="<a class=quiet href=/logout>Salir</a>",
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


def file_card(row) -> str:
    left = row["expires"] - time.time()
    return (
        f"<div class=file>{FILE_ICO}<div><b>{html.escape(row['name'])}</b>"
        f"<span class=meta>{human(row['size'])} · caduca en {rel(left)}</span></div></div>"
    )


def pw_form(row, action: str, label: str, msg: str = "") -> HTMLResponse:
    danger = " danger" if label == "Borrar" else ""
    return page(
        f"{flash(msg)}{file_card(row)}"
        f"<form method=post action='{action}' class=stack>"
        f"<div><label class=lbl for=pw>Este archivo tiene contraseña</label>"
        f"<input id=pw type=password name=password autocomplete=off autofocus required></div>"
        f"<div class=row><button class='btn{danger}'>{label}</button>"
        f"<a class='btn ghost' href=/>Volver</a></div></form>",
        title=row["name"], narrow=True,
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
        f"{file_card(row)}<p class=sub style='margin-top:0'>Se borrará para todos. No se puede deshacer.</p>"
        f"<form method=post action='/del/{fid}' class=row>"
        f"<button class='btn danger'>Borrar</button><a class='btn ghost' href=/>Cancelar</a></form>",
        title=f"Borrar {row['name']}", narrow=True,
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
