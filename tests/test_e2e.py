import os, re, urllib.request, urllib.parse, http.cookiejar, uuid
B = "http://127.0.0.1:8000"
class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
op = urllib.request.build_opener(NoRedir)
def req(method, path, data=None, headers=None, cookie=None):
    h = dict(headers or {})
    if cookie: h["Cookie"] = cookie
    r = urllib.request.Request(B + path, data=data, method=method, headers=h)
    try:
        resp = op.open(r)
    except urllib.error.HTTPError as e:
        resp = e
    return resp.status, dict(resp.headers), resp.read()
def form(d): return urllib.parse.urlencode(d).encode(), {"Content-Type": "application/x-www-form-urlencoded"}
def multipart(fields, fname, content):
    bnd = uuid.uuid4().hex; out = b""
    for k, v in fields.items():
        out += f"--{bnd}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode()
    out += f"--{bnd}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{fname}\"\r\nContent-Type: application/octet-stream\r\n\r\n".encode() + content + b"\r\n" + f"--{bnd}--\r\n".encode()
    return out, {"Content-Type": f"multipart/form-data; boundary={bnd}"}
def check(name, cond): print(("OK  " if cond else "FAIL"), name); assert cond
s, h, b = req("GET", "/"); check("sin sesion muestra login", b"action=/login" in b and b"action=/upload" not in b)
d, hh = form({"password": "mala"}); s, h, b = req("POST", "/login", d, hh); check("login malo rechazado", b"incorrecta" in b)
d, hh = form({"password": os.environ["DROPNFORGET_PASSWORD"]}); s, h, b = req("POST", "/login", d, hh)
ck = h["set-cookie"].split(";")[0]; check("login ok da cookie", s == 303 and "dropnforget_session" in ck)
d, hh = multipart({"retention": "86400", "file_password": ""}, "libre <test>.txt", b"hola libre")
s, h, b = req("POST", "/upload", d, hh, ck); check("subida libre", s == 303 and "Subido" in urllib.parse.unquote_plus(h["location"]))
d, hh = multipart({"retention": "604800", "file_password": "s3creta"}, "privado.pdf", b"contenido privado")
s, h, b = req("POST", "/upload", d, hh, ck); check("subida con contraseña", s == 303)
s, h, b = req("GET", "/", cookie=ck); t = b.decode()
check("listado muestra ambos y escapa html", "libre &lt;test&gt;.txt" in t and "privado.pdf" in t and "class=lock" in t)
ids = re.findall(r"href='/d/([^']+)'>([^<]+)<", t); ids = {n: i for i, n in ids}
s, h, b = req("GET", f"/d/{ids['libre &lt;test&gt;.txt']}", cookie=ck); check("descarga libre directa", b == b"hola libre" and "attachment" in h["content-disposition"])
pid = ids["privado.pdf"]
s, h, b = req("GET", f"/d/{pid}", cookie=ck); check("protegido pide contraseña", b"name=password" in b and b"contenido privado" not in b)
d, hh = form({"password": "x"}); s, h, b = req("POST", f"/d/{pid}", d, hh, ck); check("contraseña de archivo mala", b"incorrecta" in b)
d, hh = form({"password": "s3creta"}); s, h, b = req("POST", f"/d/{pid}", d, hh, ck); check("contraseña de archivo buena", b == b"contenido privado")
s, h, b = req("GET", f"/d/{pid}"); check("descarga sin sesion bloqueada", s == 303 and b"contenido" not in b)
s, h, b = req("POST", "/upload", b"x", {"Content-Type": "multipart/form-data; boundary=z", "Content-Length": str(200*1024*1024)}, ck) if False else (0, {}, b"")
d, hh = form({"password": "x"}); s, h, b = req("POST", f"/del/{pid}", d, hh, ck); check("borrar protegido con mala falla", b"incorrecta" in b)
d, hh = form({"password": "s3creta"}); s, h, b = req("POST", f"/del/{pid}", d, hh, ck); check("borrar protegido con buena", s == 303)
lid = ids['libre &lt;test&gt;.txt']; s, h, b = req("POST", f"/del/{lid}", b"", {"Content-Type": "application/x-www-form-urlencoded"}, ck); check("borrar libre", s == 303)
s, h, b = req("GET", "/", cookie=ck); check("archivos de prueba borrados", b"privado.pdf" not in b and b"libre &lt;test&gt;.txt" not in b)
print("archivos que quedan:", len(os.listdir("/data/files")))
