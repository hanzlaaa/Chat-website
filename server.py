"""FileDrop on plain TCP sockets. Run: python server.py (put it next to app.py)."""
import hashlib, io, ipaddress, json, os, random, re, secrets, socket, sqlite3, ssl, sys, threading, time, uuid
from collections import deque
from contextlib import closing
from datetime import datetime
from http import HTTPStatus
from mimetypes import guess_type
from urllib.parse import parse_qs, quote, unquote, urlsplit
from jinja2 import Environment, FileSystemLoader, select_autoescape
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "data.db")
UPLOADS = os.path.join(BASE, "uploads")
IMAGES = (".png", ".jpg", ".jpeg", ".gif", ".webp")
LIMIT = 100 * 1024 * 1024
HTTPS = "--https" in sys.argv
X = next((int(a) for a in sys.argv[1:] if a.isdigit()), None)
PORT = 5000 if X is None else 5000 + (X or 100)
LOG = deque(maxlen=50)             # recent requests for the live monitor
SESSIONS = {}                      # cookie token -> username
env = Environment(loader=FileSystemLoader(os.path.join(BASE, "templates")),
                  autoescape=select_autoescape())
os.makedirs(UPLOADS, exist_ok=True)


def query(sql, args=()):
    with closing(sqlite3.connect(DB)) as con:
        rows = con.execute(sql, args).fetchall()
        con.commit()
        return rows


query("CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, name TEXT, password TEXT)")
query("""CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY AUTOINCREMENT,
    sender TEXT, receiver TEXT, body TEXT, original TEXT, stored TEXT, time TEXT)""")


if "sha256" not in [c[1] for c in query("PRAGMA table_info(messages)")]:
    query("ALTER TABLE messages ADD COLUMN sha256 TEXT")


def lan_ip():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
        except OSError:
            return "127.0.0.1"


def site():
    return f"{'https' if HTTPS else 'http'}://{lan_ip()}:{PORT}"


def user_exists(u):
    return bool(query("SELECT 1 FROM users WHERE username=?", (u,)))


# ---------- building responses ----------
def reply(body=b"", status=200, kind="text/html; charset=utf-8", headers=()):
    return status, [("Content-Type", kind), *headers], body


def as_json(data, status=200):
    return reply(json.dumps(data).encode(), status, "application/json")


def redirect(url, flash=None, cookies=()):
    headers = [("Location", url), *[("Set-Cookie", c) for c in cookies]]
    if flash:
        headers.append(("Set-Cookie", f"flash={quote(flash)}; Path=/; HttpOnly"))
    return reply(status=302, headers=headers)


def page(name, req, flash=None, **values):
    def url_for(route, filename=None):
        return f"/static/{filename}" if filename else "/" if route == "home" else f"/{route}"
    message = flash or unquote(req["cookies"].get("flash", ""))
    html = env.get_template(name).render(
        secure=HTTPS, port=PORT,
        url_for=url_for, request={"args": req["args"]},
        get_flashed_messages=lambda: [message] if message else [], **values)
    return reply(html.encode(), headers=[("Set-Cookie", "flash=; Path=/; Max-Age=0")])


def send_file(folder, name, download=None):
    path = os.path.join(folder, os.path.basename(name))   # blocks ../ tricks
    if not os.path.isfile(path):
        return reply(b"Not found", 404)
    headers = [("Content-Disposition", f'attachment; filename="{download}"')] if download else []
    with open(path, "rb") as f:
        return reply(f.read(), kind=guess_type(path)[0] or "application/octet-stream",
                     headers=headers)


# ---------- reading forms ----------
def read_form(req):
    kind, body = req["headers"].get("content-type", ""), req["body"]
    if not kind.startswith("multipart/form-data"):
        return {k: v[0] for k, v in parse_qs(body.decode()).items()}, None
    boundary = b"--" + kind.split("boundary=")[1].encode()
    fields, upload = {}, None
    for part in body.split(boundary)[1:-1]:
        head, _, content = part.partition(b"\r\n\r\n")
        head, content = head.decode(errors="replace"), content[:-2]
        name = re.search(r'\bname="([^"]*)"', head).group(1)
        filename = re.search(r'\bfilename="([^"]*)"', head)
        if filename:
            upload = (filename.group(1), content)
        else:
            fields[name] = content.decode(errors="replace")
    return fields, upload


# ---------- routes ----------
def route(req):
    method, path = req["method"], req["path"]
    me = SESSIONS.get(req["cookies"].get("session"))
    if me and not user_exists(me):
        me = None
    if path == "/":
        return redirect("/chat" if me else "/login")
    if path.startswith("/static/"):
        return send_file(os.path.join(BASE, "static"), path[8:])
    if path == "/qr":
        import segno
        out = io.BytesIO()
        segno.make(site()).save(out, kind="svg", scale=8)
        return page("qr.html", req, link=site(), code=out.getvalue().decode().split("?>", 1)[-1])
    if path in ("/monitor", "/api/monitor"):
        if not req["local"]:                  # only on the server laptop
            return reply(b"Open this page on the server computer", 403)
        return page("monitor.html", req) if path == "/monitor" else as_json(list(LOG))
    if path == "/about":
        return page("about.html", req)

    if path == "/register":
        if method != "POST":
            return page("register.html", req)
        form, _ = read_form(req)
        name, password = form.get("name", "").strip(), form.get("password", "")
        if not name or not password:
            return redirect("/register", "Enter your name and a password")
        username = f"user_{random.randint(1000, 9999)}"
        while user_exists(username):
            username = f"user_{random.randint(1000, 9999)}"
        query("INSERT INTO users VALUES(?,?,?)",
              (username, name, generate_password_hash(password)))
        return redirect(f"/login?u={username}", f"Registered! Your username is {username}")

    if path == "/login":
        if method != "POST":
            return page("login.html", req)
        form, _ = read_form(req)
        username = form.get("username", "").strip().lower()
        row = query("SELECT password FROM users WHERE username=?", (username,))
        if row and check_password_hash(row[0][0], form.get("password", "")):
            token = secrets.token_hex(16)
            SESSIONS[token] = username
            return redirect("/chat", cookies=[f"session={token}; Path=/; HttpOnly; SameSite=Lax"])
        return page("login.html", req, flash="Wrong username or password")

    if path == "/logout":
        SESSIONS.pop(req["cookies"].get("session"), None)
        return redirect("/login", cookies=["session=; Path=/; Max-Age=0"])

    if not me:                               # everything below needs a login
        return redirect("/login") if path == "/chat" else as_json({"error": "Login required"}, 401)

    if path == "/dashboard":
        return page("dashboard.html", req)
    if path == "/api/ping":
        return as_json({"ok": True})

    if path == "/chat":
        name = query("SELECT name FROM users WHERE username=?", (me,))[0][0]
        return page("chat.html", req, me=me, my_name=name)

    if path == "/api/contacts":
        pair = """FROM messages m WHERE (m.sender=u.username AND m.receiver=:me)
                  OR (m.sender=:me AND m.receiver=u.username)"""
        rows = query(f"""SELECT u.username, u.name,
            (SELECT COALESCE(NULLIF(body, ''), original) {pair} ORDER BY id DESC LIMIT 1),
            (SELECT MAX(id) {pair}) AS latest
            FROM users u WHERE u.username != :me ORDER BY latest DESC, u.name""", {"me": me})
        return as_json([{"username": r[0], "name": r[1], "last": r[2] or ""} for r in rows])

    if path.startswith("/api/messages/"):
        other = path[len("/api/messages/"):]
        after = req["args"].get("after", "0")
        rows = query("""SELECT id, sender, body, original, time, sha256 FROM messages
            WHERE id > ? AND ((sender=? AND receiver=?) OR (sender=? AND receiver=?))
            ORDER BY id""", (int(after) if after.isdigit() else 0, me, other, other, me))
        return as_json([{"id": r[0], "mine": r[1] == me, "body": r[2], "file": r[3],
                         "image": bool(r[3]) and r[3].lower().endswith(IMAGES),
                         "time": r[4], "sha256": r[5]} for r in rows])

    if path == "/api/send" and method == "POST":
        form, upload = read_form(req)
        receiver, body = form.get("receiver", ""), form.get("body", "").strip()
        if not user_exists(receiver):
            return as_json({"error": "No such user"}, 400)
        original = stored = digest = None
        if upload and upload[0]:
            original = secure_filename(upload[0]) or "file"
            digest = hashlib.sha256(upload[1]).hexdigest()
            if form.get("size") != str(len(upload[1])) or form.get("sha256") != digest:
                return as_json({"error": "Integrity check failed, send the file again"}, 400)
            stored = f"{uuid.uuid4().hex}_{original}"
            with open(os.path.join(UPLOADS, stored), "wb") as f:
                f.write(upload[1])
        if not body and not original:
            return as_json({"error": "Nothing to send"}, 400)
        query("""INSERT INTO messages(sender, receiver, body, original, stored, time, sha256)
                 VALUES(?,?,?,?,?,?,?)""",
              (me, receiver, body, original, stored, datetime.now().strftime("%I:%M %p"), digest))
        return as_json({"ok": True})

    found = re.fullmatch(r"/file/(\d+)", path)
    if found:
        row = query("""SELECT stored, original FROM messages WHERE id=?
            AND stored IS NOT NULL AND (sender=? OR receiver=?)""", (found[1], me, me))
        if row:
            stored, original = row[0]
            preview = req["args"].get("view") == "1" and original.lower().endswith(IMAGES)
            return send_file(UPLOADS, stored, None if preview else original)
    return reply(b"Not found", 404)


# ---------- the socket part ----------
def handle(conn, addr, tls):
    with conn:
        try:
            started = time.time()
            conn.settimeout(30)
            if tls:                                      # TLS handshake
                conn = tls.wrap_socket(conn, server_side=True)
            data = b""
            while b"\r\n\r\n" not in data:               # 1. read the headers
                chunk = conn.recv(4096)
                if not chunk or len(data) > 65536:
                    return
                data += chunk
            head, _, body = data.partition(b"\r\n\r\n")
            lines = head.decode("iso-8859-1").split("\r\n")
            method, target, _ = lines[0].split()
            headers = {k.lower(): v.strip() for k, v in (l.split(":", 1) for l in lines[1:])}
            length = int(headers.get("content-length", 0))
            received, chunks = len(body), [body]
            while received < length:                     # 2. read the whole body
                chunk = conn.recv(65536)
                if not chunk:
                    return
                received += len(chunk)
                if length <= LIMIT:                      # too big: read but discard
                    chunks.append(chunk)
            if length > LIMIT:
                status, extra, out = as_json({"error": "File is larger than 100 MB"}, 413)
            else:
                url = urlsplit(target)
                cookies = dict(c.strip().split("=", 1)
                               for c in headers.get("cookie", "").split(";") if "=" in c)
                req = {"method": method, "path": unquote(url.path), "headers": headers,
                       "body": b"".join(chunks), "cookies": cookies,
                       "local": addr[0] in ("127.0.0.1", lan_ip()),
                       "args": {k: v[0] for k, v in parse_qs(url.query).items()}}
                status, extra, out = route(req)
            extra += [("Content-Length", str(len(out))), ("Connection", "close")]
            text = f"HTTP/1.1 {status} {HTTPStatus(status).phrase}\r\n"
            text += "".join(f"{k}: {v}\r\n" for k, v in extra) + "\r\n"
            conn.settimeout(900)                         # large downloads on slow Wi-Fi
            conn.sendall(text.encode("iso-8859-1") + out)  # 3. send the response
            path = urlsplit(target).path
            if path not in ("/api/monitor", "/monitor"):
                token = re.search(r"session=(\w+)", headers.get("cookie", ""))
                LOG.appendleft({"time": datetime.now().strftime("%H:%M:%S"), "ip": addr[0],
                    "port": addr[1], "user": SESSIONS.get(token and token[1], "-"),
                    "request": f"{method} {path}", "status": status, "in": length,
                    "out": len(out), "ms": round((time.time() - started) * 1000)})
        except Exception as error:
            print("Request failed:", error)


def make_certificate():
    """Create a self-signed certificate for the HTTPS demo."""
    from datetime import timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "FileDrop")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address(lan_ip()))]), False)
            .sign(key, hashes.SHA256()))
    with open(os.path.join(BASE, "cert.pem"), "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(os.path.join(BASE, "key.pem"), "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def main():
    tls = None
    if HTTPS:
        make_certificate()
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(os.path.join(BASE, "cert.pem"), os.path.join(BASE, "key.pem"))
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("0.0.0.0", PORT))
        server.listen()
        print(f"FileDrop: {site()}   (QR code: /qr, monitor: /monitor)")
        while True:
            conn, addr = server.accept()                 # one thread per connection
            threading.Thread(target=handle, args=(conn, addr, tls), daemon=True).start()


if __name__ == "__main__":
    main()
