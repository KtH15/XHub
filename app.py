import os, re, io, time, zipfile, hashlib, secrets, sqlite3, mimetypes, shutil, tempfile, hmac, json, urllib.request, urllib.error
from datetime import timedelta
from urllib.parse import quote
from flask import Flask, request, jsonify, send_file, g, abort, make_response, redirect
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("DATA_DIR", os.path.join(BASE, "data"))
BLOBS = os.path.join(DATA, "blobs")
os.makedirs(BLOBS, exist_ok=True)

# Postgres when DATABASE_URL is set (production), SQLite otherwise (local/Termux)
DATABASE_URL = os.environ.get("DATABASE_URL", "").replace("postgres://", "postgresql://", 1)
# S3-compatible storage (Cloudflare R2, Backblaze B2...) when all four are set, local disk otherwise
S3 = {k: os.environ.get(k) for k in ("S3_BUCKET", "S3_ENDPOINT", "S3_KEY", "S3_SECRET")}
USE_S3 = all(S3.values())
# Render's filesystem is ephemeral. Refuse a production boot that would silently
# persist user data to disposable local SQLite/filesystem storage.
if os.environ.get("RENDER", "").lower() == "true":
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL must be configured on Render (PostgreSQL).")
    if not USE_S3:
        raise RuntimeError("S3_ENDPOINT, S3_BUCKET, S3_KEY and S3_SECRET must be configured on Render.")
    if not os.environ.get("RESEND_API_KEY") or not os.environ.get("EMAIL_FROM"):
        raise RuntimeError("RESEND_API_KEY and EMAIL_FROM must be configured for account verification.")
    if not os.environ.get("OTP_PEPPER"):
        raise RuntimeError("OTP_PEPPER must be configured as a persistent secret on Render.")

app = Flask(__name__, static_folder="static", static_url_path="/static")
proxy_hops = max(0, min(3, int(os.environ.get("PROXY_HOPS", "0"))))
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=proxy_hops, x_proto=proxy_hops, x_host=0)
MAX_REQUEST = max(1024 * 1024, int(os.environ.get("MAX_REQUEST_BYTES", 256 * 1024 * 1024)))
MAX_UPLOAD = min(MAX_REQUEST, max(1024 * 1024, int(os.environ.get("MAX_UPLOAD_BYTES", 100 * 1024 * 1024))))
app.config.update(
    MAX_CONTENT_LENGTH=MAX_REQUEST,
    MAX_FORM_MEMORY_SIZE=8 * 1024 * 1024,
    MAX_FORM_PARTS=2000,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "auto").lower() != "false",
    PERMANENT_SESSION_LIFETIME=timedelta(days=7),
)
trusted_hosts = [x.strip() for x in os.environ.get("TRUSTED_HOSTS", "").split(",") if x.strip()]
if trusted_hosts:
    app.config["TRUSTED_HOSTS"] = trusted_hosts

@app.before_request
def protect_mutations():
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        if request.headers.get("X-XHub-Request") != "1":
            return err("Missing request protection header", 403)
        origin = request.headers.get("Origin")
        if origin and origin.rstrip("/") != request.host_url.rstrip("/"):
            return err("Cross-origin request blocked", 403)
        if request.headers.get("Sec-Fetch-Site", "").lower() == "cross-site":
            return err("Cross-site request blocked", 403)

@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    resp.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    resp.headers.setdefault("Content-Security-Policy",
        "default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; "
        "style-src 'self'; style-src-attr 'unsafe-inline'; script-src 'self'; "
        "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'")
    if request.is_secure:
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "private, no-store"
    return resp

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id {PK}, username TEXT UNIQUE, email TEXT UNIQUE, pw TEXT, created DOUBLE PRECISION, verified_at DOUBLE PRECISION);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER);
CREATE TABLE IF NOT EXISTS auth_attempts(ip_hash TEXT, created DOUBLE PRECISION);
CREATE TABLE IF NOT EXISTS pending_registrations(username TEXT PRIMARY KEY, email TEXT UNIQUE, pw TEXT, otp_hash TEXT, created DOUBLE PRECISION, expires DOUBLE PRECISION, attempts INTEGER DEFAULT 0, last_sent DOUBLE PRECISION);
CREATE TABLE IF NOT EXISTS repos(id {PK}, owner_id INTEGER, name TEXT, description TEXT, private INTEGER, created DOUBLE PRECISION, UNIQUE(owner_id,name));
CREATE TABLE IF NOT EXISTS commits(id TEXT PRIMARY KEY, repo_id INTEGER, parent TEXT, message TEXT, author_id INTEGER, created DOUBLE PRECISION, added INTEGER, removed INTEGER);
CREATE TABLE IF NOT EXISTS tree(commit_id TEXT, path TEXT, blob TEXT, size BIGINT);
CREATE INDEX IF NOT EXISTS tree_c ON tree(commit_id);
CREATE INDEX IF NOT EXISTS tree_b ON tree(blob);
CREATE TABLE IF NOT EXISTS stars(repo_id INTEGER, user_id INTEGER, UNIQUE(repo_id,user_id));
CREATE TABLE IF NOT EXISTS issues(id {PK}, repo_id INTEGER, num INTEGER, title TEXT, body TEXT, status TEXT, author_id INTEGER, created DOUBLE PRECISION);
CREATE TABLE IF NOT EXISTS comments(id {PK}, issue_id INTEGER, author_id INTEGER, body TEXT, created DOUBLE PRECISION)
"""

INTEGRITY = (sqlite3.IntegrityError,)
if DATABASE_URL:
    import psycopg
    INTEGRITY += (psycopg.IntegrityError,)

class Row(dict):
    def __getitem__(self, k):
        return list(self.values())[k] if isinstance(k, int) else dict.__getitem__(self, k)

def _row_factory(cur):
    cols = [c.name for c in cur.description]
    return lambda vals: Row(zip(cols, vals))

class DB:
    def __init__(self):
        self.pg = bool(DATABASE_URL)
        if self.pg:
            self.c = psycopg.connect(DATABASE_URL, row_factory=_row_factory, prepare_threshold=None)
        else:
            self.c = sqlite3.connect(os.path.join(DATA, "xhub.db"))
            self.c.row_factory = sqlite3.Row
    def execute(self, sql, args=()):
        return self.c.execute(sql.replace("?", "%s") if self.pg else sql, args)
    def executemany(self, sql, rows):
        if self.pg:
            cur = self.c.cursor(); cur.executemany(sql.replace("?", "%s"), rows); return cur
        return self.c.executemany(sql, rows)
    def insert(self, sql, args=()):
        if self.pg: return self.execute(sql + " RETURNING id", args).fetchone()["id"]
        return self.execute(sql, args).lastrowid
    def commit(self): self.c.commit()
    def rollback(self): self.c.rollback()
    def close(self): self.c.close()

def init_db():
    d = DB()
    pk = "SERIAL PRIMARY KEY" if d.pg else "INTEGER PRIMARY KEY"
    for st in SCHEMA.replace("{PK}", pk).split(";"):
        if st.strip(): d.execute(st)
    if d.pg:
        cols = [r["column_name"] for r in d.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_name='sessions' AND table_schema=current_schema()"
        ).fetchall()]
    else:
        cols = [r["name"] for r in d.execute("PRAGMA table_info(sessions)").fetchall()]
    if "expires" not in cols:
        d.execute("ALTER TABLE sessions ADD COLUMN expires DOUBLE PRECISION")
    if d.pg:
        user_cols = [r["column_name"] for r in d.execute(
            "SELECT column_name FROM information_schema.columns WHERE table_name='users' AND table_schema=current_schema()"
        ).fetchall()]
    else:
        user_cols = [r["name"] for r in d.execute("PRAGMA table_info(users)").fetchall()]
    if "email" not in user_cols:
        d.execute("ALTER TABLE users ADD COLUMN email TEXT")
    if "verified_at" not in user_cols:
        d.execute("ALTER TABLE users ADD COLUMN verified_at DOUBLE PRECISION")
    d.execute("CREATE UNIQUE INDEX IF NOT EXISTS users_email_unique ON users(email)")
    d.commit(); d.close()
init_db()

def db():
    if "db" not in g: g.db = DB()
    return g.db

@app.teardown_appcontext
def close(_):
    d = g.pop("db", None)
    if d: d.close()

# ---------- file storage ----------
_s3 = None
def s3():
    global _s3
    if not _s3:
        import boto3
        from botocore.config import Config
        _s3 = boto3.client("s3", endpoint_url=S3["S3_ENDPOINT"], aws_access_key_id=S3["S3_KEY"],
                           aws_secret_access_key=S3["S3_SECRET"], region_name=os.environ.get("S3_REGION", "auto"),
                           config=Config(signature_version="s3v4"))
    return _s3

def save_blob(sha, stream):
    if USE_S3:
        try:
            s3().head_object(Bucket=S3["S3_BUCKET"], Key=sha); return
        except Exception:
            pass
        stream.seek(0); s3().upload_fileobj(stream, S3["S3_BUCKET"], sha)
    else:
        bp = os.path.join(BLOBS, sha)
        if not os.path.exists(bp):
            stream.seek(0)
            with open(bp, "wb") as out: shutil.copyfileobj(stream, out)

def open_blob(sha):
    if USE_S3: return s3().get_object(Bucket=S3["S3_BUCKET"], Key=sha)["Body"]
    return open(os.path.join(BLOBS, sha), "rb")

def me():
    t = request.cookies.get("t")
    if not t or not re.fullmatch(r"[0-9a-f]{64}", t): return None
    token_hash = hashlib.sha256(t.encode("ascii")).hexdigest()
    row = db().execute("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND (s.expires IS NULL OR s.expires>?)", (token_hash, time.time())).fetchone()
    if not row:
        db().execute("DELETE FROM sessions WHERE token=?", (token_hash,))
        db().commit()
    return row

def need_user():
    u = me()
    if not u: abort(401)
    return u

def err(msg, code=400):
    return jsonify(error=msg), code

def get_repo(owner, name):
    r = db().execute("SELECT r.*, u.username owner FROM repos r JOIN users u ON u.id=r.owner_id WHERE u.username=? AND r.name=?", (owner, name)).fetchone()
    if not r: abort(404)
    u = me()
    if r["private"] and (not u or u["id"] != r["owner_id"]): abort(404)
    return r

def head(repo_id):
    return db().execute("SELECT id FROM commits WHERE repo_id=? ORDER BY created DESC LIMIT 1", (repo_id,)).fetchone()

def tree_of(commit_id):
    return {r["path"]: (r["blob"], r["size"]) for r in db().execute("SELECT path,blob,size FROM tree WHERE commit_id=?", (commit_id,))}

def clean_path(p):
    if not isinstance(p, str) or "\x00" in p: return None
    p = p.replace("\\", "/")
    if p.startswith("/") or re.match(r"^[A-Za-z]:", p): return None
    parts = [x for x in p.split("/") if x not in ("", ".")]
    if not parts or any(x == ".." for x in parts): return None
    if len(p) > 512 or any(len(x) > 255 for x in parts): return None
    if any(x.endswith((" ", ".")) for x in parts): return None
    return "/".join(parts)

def public_repo(r):
    d = db()
    last = head(r["id"])
    return dict(owner=r["owner"], name=r["name"], description=r["description"], private=bool(r["private"]),
                stars=d.execute("SELECT COUNT(*) FROM stars WHERE repo_id=?", (r["id"],)).fetchone()[0],
                commits=d.execute("SELECT COUNT(*) FROM commits WHERE repo_id=?", (r["id"],)).fetchone()[0],
                head=last["id"] if last else None, created=r["created"])

@app.errorhandler(401)
def e401(_): return err("Sign in first", 401)
@app.errorhandler(404)
def e404(_): return err("Not found", 404)
@app.errorhandler(400)
def e400(_): return err("Invalid request", 400)
@app.errorhandler(405)
def e405(_): return err("Method not allowed", 405)
@app.errorhandler(413)
def e413(_): return err("Upload too large", 413)
@app.errorhandler(500)
def e500(_): return err("Internal server error", 500)

@app.route("/")
def index():
    return send_file(os.path.join(BASE, "static", "index.html"))

# ---------- auth ----------
def client_ip_hash():
    return hashlib.sha256((request.remote_addr or "unknown").encode()).hexdigest()

def auth_limited():
    now = time.time()
    ip = client_ip_hash()
    d = db()
    d.execute("DELETE FROM auth_attempts WHERE created<?", (now - 3600,))
    n = d.execute("SELECT COUNT(*) FROM auth_attempts WHERE ip_hash=? AND created>?",
                  (ip, now - 900)).fetchone()[0]
    d.commit()
    return n >= 12

def record_auth_attempt():
    db().execute("INSERT INTO auth_attempts(ip_hash,created) VALUES(?,?)",
                 (client_ip_hash(), time.time()))
    db().commit()

def login_response(uid, username):
    old = request.cookies.get("t")
    if old and re.fullmatch(r"[0-9a-f]{64}", old):
        db().execute("DELETE FROM sessions WHERE token=?", (hashlib.sha256(old.encode("ascii")).hexdigest(),))
    t = secrets.token_hex(32)
    expires = time.time() + 7 * 24 * 60 * 60
    token_hash = hashlib.sha256(t.encode("ascii")).hexdigest()
    db().execute("INSERT INTO sessions(token,user_id,expires) VALUES(?,?,?)", (token_hash, uid, expires)); db().commit()
    resp = make_response(jsonify(username=username))
    resp.set_cookie("t", t, httponly=True, samesite="Lax",
                    secure=(request.is_secure or os.environ.get("COOKIE_SECURE", "auto").lower() == "true"),
                    max_age=7 * 24 * 60 * 60, path="/")
    return resp

def otp_pepper():
    # In production this must be a high-entropy secret set outside the source tree.
    return os.environ.get("OTP_PEPPER") or os.environ.get("SECRET_KEY") or "local-development-only-change-me"

def otp_digest(username, email, code):
    payload = f"{username.lower()}|{email.lower()}|{code}".encode("utf-8")
    return hmac.new(otp_pepper().encode("utf-8"), payload, hashlib.sha256).hexdigest()

def send_verification_email(to_email, username, code):
    # Render Free blocks outbound SMTP ports. Use an HTTPS email API instead.
    api_key = os.environ.get("RESEND_API_KEY", "").strip()
    sender = os.environ.get("EMAIL_FROM", "").strip()
    if not api_key or not sender:
        raise RuntimeError("Email delivery is not configured. Set RESEND_API_KEY and EMAIL_FROM.")
    payload = {
        "from": sender,
        "to": [to_email],
        "subject": "Your XHub verification code",
        "text": (
            f"Hi {username},\n\nYour XHub verification code is: {code}\n\n"
            "This code expires in 10 minutes and can only be used once. "
            "If you did not request an XHub account, you can ignore this email.\n"
        ),
    }
    req = urllib.request.Request(
        "https://api.resend.com/emails",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            if response.status < 200 or response.status >= 300:
                raise RuntimeError(f"Email provider returned HTTP {response.status}")
    except urllib.error.HTTPError as exc:
        # Never log the API key or verification code.
        raise RuntimeError(f"Email provider rejected the request (HTTP {exc.code})") from None
    except urllib.error.URLError as exc:
        raise RuntimeError("Could not connect to the email provider") from None

def valid_email(value):
    if not isinstance(value, str) or len(value) > 254:
        return False
    value = value.strip()
    return bool(re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+", value))

@app.post("/api/register")
def register():
    if auth_limited(): return err("Too many attempts. Try again later.", 429)
    record_auth_attempt()
    j = request.get_json(silent=True) or {}
    if not isinstance(j, dict): return err("Invalid request body")
    raw_name, raw_email, raw_pw = j.get("username"), j.get("email"), j.get("password")
    if not isinstance(raw_name, str) or not isinstance(raw_pw, str) or not isinstance(raw_email, str):
        return err("Username, email and password are required")
    name, email, pw = raw_name.strip().lower(), raw_email.strip().lower(), raw_pw
    if not re.fullmatch(r"[A-Za-z0-9_-]{3,30}", name): return err("Username: 3-30 letters, numbers, - or _")
    if not valid_email(email): return err("Enter a valid email address")
    if len(pw) < 12: return err("Password must be at least 12 characters")
    if len(pw) > 256: return err("Password is too long")
    d = db()
    d.execute("DELETE FROM pending_registrations WHERE expires<?", (time.time(),))
    d.commit()
    if d.execute("SELECT 1 FROM users WHERE lower(username)=lower(?) OR lower(email)=lower(?)", (name, email)).fetchone():
        return err("Username or email is already registered")
    if d.execute("SELECT 1 FROM pending_registrations WHERE lower(username)=lower(?) OR lower(email)=lower(?)", (name, email)).fetchone():
        return err("A verification is already pending for this username or email. Try resend or wait for it to expire.", 409)
    code = f"{secrets.randbelow(10**10):010d}"
    now = time.time()
    try:
        d.execute("INSERT INTO pending_registrations(username,email,pw,otp_hash,created,expires,attempts,last_sent) VALUES(?,?,?,?,?,?,0,?)",
                  (name, email, generate_password_hash(pw), otp_digest(name, email, code), now, now + 600, now))
        d.commit()
        send_verification_email(email, name, code)
    except INTEGRITY:
        d.rollback(); return err("Username or email is already registered", 409)
    except Exception:
        d.execute("DELETE FROM pending_registrations WHERE username=?", (name,)); d.commit()
        app.logger.exception("XHub verification email delivery failed")
        return err("We could not send the verification email. Check the email settings and try again.", 503)
    return jsonify(ok=True, verification_required=True, message="Verification code sent. It expires in 10 minutes."), 202

@app.post("/api/verify-email")
def verify_email():
    if auth_limited(): return err("Too many attempts. Try again later.", 429)
    record_auth_attempt()
    j = request.get_json(silent=True) or {}
    if not isinstance(j, dict): return err("Invalid request body")
    name, raw_code = j.get("username"), j.get("code")
    if not isinstance(name, str) or not isinstance(raw_code, str) or not re.fullmatch(r"\d{10}", raw_code):
        return err("Enter the 10-digit verification code")
    d = db(); pending = d.execute("SELECT * FROM pending_registrations WHERE username=?", (name.strip(),)).fetchone()
    now = time.time()
    if not pending or pending["expires"] < now:
        if pending:
            d.execute("DELETE FROM pending_registrations WHERE username=?", (pending["username"],)); d.commit()
        return err("Verification code expired. Register again or request a new code.", 400)
    if pending["attempts"] >= 5:
        d.execute("DELETE FROM pending_registrations WHERE username=?", (pending["username"],)); d.commit()
        return err("Too many incorrect codes. Please register again.", 429)
    expected = pending["otp_hash"]
    supplied = otp_digest(pending["username"], pending["email"], raw_code)
    if not hmac.compare_digest(expected, supplied):
        d.execute("UPDATE pending_registrations SET attempts=attempts+1 WHERE username=?", (pending["username"],)); d.commit()
        return err("Incorrect verification code", 400)
    try:
        uid = d.insert("INSERT INTO users(username,email,pw,created,verified_at) VALUES(?,?,?,?,?)",
                       (pending["username"], pending["email"], pending["pw"], now, now))
        d.execute("DELETE FROM pending_registrations WHERE username=?", (pending["username"],)); d.commit()
    except INTEGRITY:
        d.rollback(); return err("Username or email is already registered", 409)
    return login_response(uid, pending["username"])

@app.post("/api/resend-verification")
def resend_verification():
    if auth_limited(): return err("Too many attempts. Try again later.", 429)
    record_auth_attempt()
    j = request.get_json(silent=True) or {}
    name = j.get("username") if isinstance(j, dict) else None
    if not isinstance(name, str): return err("Username is required")
    d = db(); pending = d.execute("SELECT * FROM pending_registrations WHERE username=?", (name.strip(),)).fetchone()
    if not pending or pending["expires"] < time.time(): return err("No active verification. Please register again.", 400)
    now = time.time()
    if now - pending["last_sent"] < 60: return err("Please wait 60 seconds before requesting another code.", 429)
    code = f"{secrets.randbelow(10**10):010d}"
    try:
        send_verification_email(pending["email"], pending["username"], code)
    except Exception:
        app.logger.exception("XHub verification email resend failed")
        return err("Could not send the email. Try again later.", 503)
    d.execute("UPDATE pending_registrations SET otp_hash=?,expires=?,attempts=0,last_sent=? WHERE username=?",
              (otp_digest(pending["username"], pending["email"], code), now + 600, now, pending["username"]))
    d.commit()
    return jsonify(ok=True, message="A new verification code was sent.")

@app.post("/api/login")
def login():
    if auth_limited(): return err("Too many attempts. Try again later.", 429)
    record_auth_attempt()
    j = request.get_json(silent=True) or {}
    if not isinstance(j, dict): return err("Invalid request body")
    raw_name, raw_pw = j.get("username"), j.get("password")
    if not isinstance(raw_name, str) or not isinstance(raw_pw, str):
        return err("Wrong username or password", 401)
    u = db().execute("SELECT * FROM users WHERE lower(username)=lower(?) OR lower(email)=lower(?)", (raw_name.strip(), raw_name.strip())).fetchone()
    if not u or not check_password_hash(u["pw"], raw_pw):
        return err("Wrong username or password", 401)
    db().execute("DELETE FROM auth_attempts WHERE ip_hash=?", (client_ip_hash(),)); db().commit()
    return login_response(u["id"], u["username"])

@app.post("/api/logout")
def logout():
    t = request.cookies.get("t")
    if t and re.fullmatch(r"[0-9a-f]{64}", t):
        db().execute("DELETE FROM sessions WHERE token=?", (hashlib.sha256(t.encode("ascii")).hexdigest(),))
        db().commit()
    resp = make_response(jsonify(ok=True)); resp.delete_cookie("t"); return resp

@app.get("/api/me")
def whoami():
    u = me()
    return jsonify(username=u["username"] if u else None)

# ---------- repos ----------
@app.get("/api/repos")
def list_repos():
    u = me(); owner = request.args.get("user"); q = (request.args.get("q") or "").lower()
    rows = db().execute("SELECT r.*, u.username owner FROM repos r JOIN users u ON u.id=r.owner_id ORDER BY r.created DESC").fetchall()
    out = []
    for r in rows:
        if r["private"] and (not u or u["id"] != r["owner_id"]): continue
        if owner and r["owner"] != owner: continue
        if q and q not in r["name"].lower() and q not in (r["description"] or "").lower(): continue
        out.append(public_repo(r))
    return jsonify(out)

@app.post("/api/repos")
def create_repo():
    u = need_user(); j = request.get_json(force=True)
    name = (j.get("name") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,60}", name): return err("Name: letters, numbers, . - _")
    try:
        db().execute("INSERT INTO repos(owner_id,name,description,private,created) VALUES(?,?,?,?,?)",
                     (u["id"], name, (j.get("description") or "")[:300], 1 if j.get("private") else 0, time.time()))
        db().commit()
    except INTEGRITY:
        db().rollback(); return err("You already have a project with this name")
    return jsonify(owner=u["username"], name=name)

@app.get("/api/repos/<owner>/<name>")
def repo_info(owner, name):
    r = get_repo(owner, name); u = me(); h = head(r["id"])
    files = []
    if h:
        files = [dict(path=p, size=s, blob=b) for p, (b, s) in sorted(tree_of(h["id"]).items())]
    info = public_repo(r)
    info["files"] = files
    info["starred"] = bool(u and db().execute("SELECT 1 FROM stars WHERE repo_id=? AND user_id=?", (r["id"], u["id"])).fetchone())
    info["is_owner"] = bool(u and u["id"] == r["owner_id"])
    return jsonify(info)

@app.delete("/api/repos/<owner>/<name>")
def delete_repo(owner, name):
    u = need_user(); r = get_repo(owner, name)
    if u["id"] != r["owner_id"]: abort(404)
    d = db()
    d.execute("DELETE FROM tree WHERE commit_id IN (SELECT id FROM commits WHERE repo_id=?)", (r["id"],))
    d.execute("DELETE FROM comments WHERE issue_id IN (SELECT id FROM issues WHERE repo_id=?)", (r["id"],))
    for t in ("commits", "issues", "stars"): d.execute(f"DELETE FROM {t} WHERE repo_id=?", (r["id"],))
    d.execute("DELETE FROM repos WHERE id=?", (r["id"],)); d.commit()
    return jsonify(ok=True)

@app.post("/api/repos/<owner>/<name>/star")
def star(owner, name):
    u = need_user(); r = get_repo(owner, name); d = db()
    if d.execute("SELECT 1 FROM stars WHERE repo_id=? AND user_id=?", (r["id"], u["id"])).fetchone():
        d.execute("DELETE FROM stars WHERE repo_id=? AND user_id=?", (r["id"], u["id"]))
    else:
        d.execute("INSERT INTO stars VALUES(?,?)", (r["id"], u["id"]))
    d.commit()
    return jsonify(stars=d.execute("SELECT COUNT(*) FROM stars WHERE repo_id=?", (r["id"],)).fetchone()[0])

# ---------- commits ----------
@app.post("/api/repos/<owner>/<name>/commit")
def commit(owner, name):
    u = need_user(); r = get_repo(owner, name)
    if u["id"] != r["owner_id"]: return err("Only the owner can commit", 403)
    msg = (request.form.get("message") or "").strip()
    if not msg: return err("Write a commit message")
    files = request.files.getlist("files"); paths = request.form.getlist("paths")
    removes = [clean_path(p) for p in request.form.getlist("remove")]
    if not files and not any(removes): return err("Nothing to commit")
    h = head(r["id"]); tree = tree_of(h["id"]) if h else {}
    added = removed = 0
    for i, f in enumerate(files):
        p = clean_path(paths[i] if i < len(paths) else f.filename or "")
        if not p: return err("Bad file path")
        hs = hashlib.sha256(); n = 0
        for chunk in iter(lambda: f.stream.read(1 << 20), b""):
            n += len(chunk)
            if n > MAX_UPLOAD:
                return err(f"Each file must be at most {MAX_UPLOAD // (1024*1024)} MB", 413)
            hs.update(chunk)
        sha = hs.hexdigest(); save_blob(sha, f.stream)
        tree[p] = (sha, n); added += 1
    for p in removes:
        if p and p in tree: del tree[p]; removed += 1
    cid = hashlib.sha1(f"{r['id']}{h['id'] if h else ''}{msg}{time.time()}{sorted(tree.items())}".encode()).hexdigest()
    d = db()
    d.execute("INSERT INTO commits VALUES(?,?,?,?,?,?,?,?)", (cid, r["id"], h["id"] if h else None, msg, u["id"], time.time(), added, removed))
    d.executemany("INSERT INTO tree VALUES(?,?,?,?)", [(cid, p, b, s) for p, (b, s) in tree.items()])
    d.commit()
    return jsonify(id=cid)

@app.get("/api/repos/<owner>/<name>/commits")
def commits(owner, name):
    r = get_repo(owner, name)
    rows = db().execute("SELECT c.*, u.username author FROM commits c JOIN users u ON u.id=c.author_id WHERE repo_id=? ORDER BY c.created DESC", (r["id"],)).fetchall()
    return jsonify([dict(id=c["id"], message=c["message"], author=c["author"], created=c["created"], added=c["added"], removed=c["removed"]) for c in rows])

def commit_tree(r, cid):
    if not db().execute("SELECT 1 FROM commits WHERE id=? AND repo_id=?", (cid, r["id"])).fetchone(): abort(404)
    return tree_of(cid)

@app.get("/api/repos/<owner>/<name>/files/<cid>")
def files_at(owner, name, cid):
    r = get_repo(owner, name)
    return jsonify([dict(path=p, size=s, blob=b) for p, (b, s) in sorted(commit_tree(r, cid).items())])

@app.get("/api/blob/<sha>")
def blob(sha):
    if not re.fullmatch(r"[0-9a-f]{64}", sha): abort(404)
    rows = db().execute("SELECT r.private, r.owner_id FROM tree t JOIN commits c ON c.id=t.commit_id JOIN repos r ON r.id=c.repo_id WHERE t.blob=?", (sha,)).fetchall()
    u = me()
    if not any((not x["private"]) or (u and u["id"] == x["owner_id"]) for x in rows): abort(404)
    name = request.args.get("n", "file"); dl = bool(request.args.get("dl"))
    mt = mimetypes.guess_type(name)[0] or "application/octet-stream"
    base = os.path.basename(name)
    unsafe_inline = os.path.splitext(base)[1].lower() in {
        ".html", ".htm", ".xhtml", ".svg", ".xml", ".js", ".mjs", ".css", ".json"
    }
    force_download = dl or unsafe_inline
    if USE_S3:
        params = {"Bucket": S3["S3_BUCKET"], "Key": sha, "ResponseContentType": "application/octet-stream" if unsafe_inline else mt}
        if force_download: params["ResponseContentDisposition"] = "attachment; filename*=UTF-8''" + quote(base)
        resp = redirect(s3().generate_presigned_url("get_object", Params=params, ExpiresIn=3600), 302)
        resp.headers["Cache-Control"] = "private, no-store"
        return resp
    bp = os.path.join(BLOBS, sha)
    if not os.path.exists(bp): abort(404)
    resp = send_file(bp, mimetype="application/octet-stream" if unsafe_inline else mt,
                     conditional=True, as_attachment=force_download, download_name=base, max_age=0)
    resp.headers["Cache-Control"] = "private, no-store"
    return resp

@app.get("/api/repos/<owner>/<name>/zip/<cid>")
def zip_commit(owner, name, cid):
    r = get_repo(owner, name); tmp = tempfile.TemporaryFile()
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_STORED) as z:
        for p, (b, _) in commit_tree(r, cid).items():
            zi = zipfile.ZipInfo(p, time.localtime()[:6])
            src = open_blob(b)
            with z.open(zi, "w", force_zip64=True) as dst: shutil.copyfileobj(src, dst)
            src.close()
    tmp.seek(0)
    return send_file(tmp, mimetype="application/zip", as_attachment=True, download_name=f"{name}-{cid[:7]}.zip")

@app.get("/healthz")
def healthz(): return "ok"

# ---------- issues ----------
@app.get("/api/repos/<owner>/<name>/issues")
def issues(owner, name):
    r = get_repo(owner, name)
    rows = db().execute("SELECT i.*, u.username author, (SELECT COUNT(*) FROM comments WHERE issue_id=i.id) n FROM issues i JOIN users u ON u.id=i.author_id WHERE repo_id=? ORDER BY num DESC", (r["id"],)).fetchall()
    return jsonify([dict(num=i["num"], title=i["title"], status=i["status"], author=i["author"], created=i["created"], comments=i["n"]) for i in rows])

@app.post("/api/repos/<owner>/<name>/issues")
def new_issue(owner, name):
    u = need_user(); r = get_repo(owner, name); j = request.get_json(force=True)
    title = (j.get("title") or "").strip()
    if not title: return err("Title is required")
    d = db(); num = (d.execute("SELECT MAX(num) FROM issues WHERE repo_id=?", (r["id"],)).fetchone()[0] or 0) + 1
    d.execute("INSERT INTO issues(repo_id,num,title,body,status,author_id,created) VALUES(?,?,?,?,?,?,?)",
              (r["id"], num, title[:200], (j.get("body") or "")[:5000], "open", u["id"], time.time())); d.commit()
    return jsonify(num=num)

def get_issue(r, num):
    i = db().execute("SELECT i.*, u.username author FROM issues i JOIN users u ON u.id=i.author_id WHERE repo_id=? AND num=?", (r["id"], num)).fetchone()
    if not i: abort(404)
    return i

@app.get("/api/repos/<owner>/<name>/issues/<int:num>")
def issue(owner, name, num):
    r = get_repo(owner, name); i = get_issue(r, num)
    cs = db().execute("SELECT c.*, u.username author FROM comments c JOIN users u ON u.id=c.author_id WHERE issue_id=? ORDER BY c.id", (i["id"],)).fetchall()
    return jsonify(num=i["num"], title=i["title"], body=i["body"], status=i["status"], author=i["author"], created=i["created"],
                   comments=[dict(author=c["author"], body=c["body"], created=c["created"]) for c in cs])

@app.post("/api/repos/<owner>/<name>/issues/<int:num>/comments")
def comment(owner, name, num):
    u = need_user(); r = get_repo(owner, name); i = get_issue(r, num)
    body = (request.get_json(force=True).get("body") or "").strip()
    if not body: return err("Write something")
    db().execute("INSERT INTO comments(issue_id,author_id,body,created) VALUES(?,?,?,?)", (i["id"], u["id"], body[:5000], time.time())); db().commit()
    return jsonify(ok=True)

@app.post("/api/repos/<owner>/<name>/issues/<int:num>/toggle")
def toggle(owner, name, num):
    u = need_user(); r = get_repo(owner, name); i = get_issue(r, num)
    if u["id"] not in (r["owner_id"], i["author_id"]): return err("Not allowed", 403)
    s = "closed" if i["status"] == "open" else "open"
    db().execute("UPDATE issues SET status=? WHERE id=?", (s, i["id"])); db().commit()
    return jsonify(status=s)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
