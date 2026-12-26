import csv
import hashlib
import hmac
import io
import os
import re
import secrets
import smtplib
from email.message import EmailMessage
import sqlite3
from datetime import datetime, timedelta
from typing import Optional
from urllib.parse import urlencode

import httpx
from fastapi import Cookie, FastAPI, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, StreamingResponse
from pydantic import BaseModel

app = FastAPI(title="SIEM Live Agent & Dashboard")

API_KEY = os.environ.get("SIEM_API_KEY", "change-me-siem-key")
DB_PATH = os.environ.get("SIEM_DB_PATH", "data/siem_live.db")

ADMIN_USER = os.environ.get("SIEM_ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("SIEM_ADMIN_PASS", "admin123")
SESSION_SECRET = os.environ.get("SIEM_SESSION_SECRET", secrets.token_hex(32))

GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "")
GITHUB_CLIENT_ID = os.environ.get("GITHUB_CLIENT_ID", "")
GITHUB_CLIENT_SECRET = os.environ.get("GITHUB_CLIENT_SECRET", "")

SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASS = os.environ.get("SMTP_PASS", "")
SMTP_FROM = os.environ.get("SMTP_FROM", SMTP_USER or "noreply@siem-local")


RETENTION_OPTIONS = {
    "1h": ("1 Hour", 1),
    "2h": ("2 Hours", 2),
    "3h": ("3 Hours", 3),
    "24h": ("24 Hours", 24),
    "3d": ("3 Days", 72),
    "30d": ("1 Month (30d)", 720),
    "365d": ("1 Year (Max)", 8760),
}

os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)


def hash_password(password: str, salt: Optional[str] = None) -> str:
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    if "$" not in stored:
        return False
    salt, _ = stored.split("$", 1)
    return hmac.compare_digest(hash_password(password, salt), stored)


def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                host TEXT,
                source TEXT,
                event_type TEXT,
                username TEXT,
                src_ip TEXT,
                action TEXT,
                details TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                host TEXT,
                rule TEXT,
                severity TEXT,
                src_ip TEXT,
                details TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT,
                password_hash TEXT,
                provider TEXT DEFAULT 'local',
                created_at TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS otp_codes (
                username TEXT PRIMARY KEY,
                code TEXT NOT NULL,
                expires_at TEXT NOT NULL
            )
        """)
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('retention', '24h')")
        # Seed default admin account if not present
        existing = conn.execute("SELECT 1 FROM users WHERE username=?", (ADMIN_USER,)).fetchone()
        if not existing:
            conn.execute(
                "INSERT INTO users (username, email, password_hash, provider, created_at) VALUES (?,?,?,?,?)",
                (ADMIN_USER, "", hash_password(ADMIN_PASS), "local", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            )
        conn.commit()


init_db()

def send_otp_email(to_email: str, code: str) -> bool:
    if not SMTP_USER or not SMTP_PASS:
        print(f"[OTP DEV MODE] Email OTP for {to_email}: {code}")
        return False
    msg = EmailMessage()
    msg["Subject"] = f"Your SIEM Verification Code: {code}"
    msg["From"] = SMTP_FROM
    msg["To"] = to_email
    msg.set_content(f"Your 6-digit SIEM login verification code is: {code}\n\nThis code expires in 10 minutes.")
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
        server.starttls()
        server.login(SMTP_USER, SMTP_PASS)
        server.send_message(msg)
    return True


def create_and_send_otp(username: str, email: str) -> bool:
    code = f"{secrets.randbelow(900000) + 100000}"
    expires = (datetime.now() + timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
        "INSERT OR REPLACE INTO otp_codes (username, code, expires_at) VALUES (?,?,?)",
            (username, code, expires),
        )
        conn.commit()
    return send_otp_email(email, code)


def get_retention_key() -> str:
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("SELECT value FROM settings WHERE key='retention'").fetchone()
    if row and row[0] in RETENTION_OPTIONS:
        return row[0]
    return "24h"


def purge_old_records(conn):
    row = conn.execute("SELECT value FROM settings WHERE key='retention'").fetchone()
    key = row[0] if row and row[0] in RETENTION_OPTIONS else "24h"
    hours = RETENTION_OPTIONS[key][1]
    cutoff = (datetime.now() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
    conn.execute("DELETE FROM events WHERE timestamp < ?", (cutoff,))
    conn.execute("DELETE FROM alerts WHERE timestamp < ?", (cutoff,))


def make_session_token(username: str) -> str:
    sig = hmac.new(SESSION_SECRET.encode(), username.encode(), hashlib.sha256).hexdigest()
    return f"{username}:{sig}"


def get_current_user(token: Optional[str]) -> Optional[str]:
    if not token or ":" not in token:
        return None
    username, sig = token.split(":", 1)
    expected = hmac.new(SESSION_SECRET.encode(), username.encode(), hashlib.sha256).hexdigest()
    if hmac.compare_digest(sig, expected):
        return username
    return None


def is_authenticated(token: Optional[str]) -> bool:
    return get_current_user(token) is not None


def set_login_cookie(resp: RedirectResponse, username: str) -> RedirectResponse:
    resp.set_cookie(
        key="siem_session",
        value=make_session_token(username),
        httponly=True,
        samesite="lax",
        max_age=86400 * 7,
    )
    return resp


RE_SSH_FAIL = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})).*?"
    r"(?:sshd|sshd-session)\[\d+\]:\s+(?:Failed password|Invalid user).*?(?:for (?:invalid user )?(?P<user>\S+))\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)"
)
RE_SSH_OK = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})).*?"
    r"(?:sshd|sshd-session)\[\d+\]:\s+Accepted\s+\S+\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)"
)
RE_UFW = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})).*?"
    r"\[UFW\s+(?P<action>BLOCK|ALLOW|AUDIT)\].*?SRC=(?P<ip>\d+\.\d+\.\d+\.\d+)"
)


def normalize_ts(raw_ts: str) -> str:
    raw_ts = raw_ts.strip().replace("T", " ")
    raw_ts = re.sub(r"[+-]\d{2}:?\d{2}$", "", raw_ts).strip()
    year = datetime.now().year
    for fmt in ("%Y-%m-%d %H:%M:%S", "%b %d %H:%M:%S"):
        try:
            dt = datetime.strptime(raw_ts, fmt)
            if dt.year == 1900:
                dt = dt.replace(year=year)
            return dt.strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def parse_line(host: str, source: str, line: str) -> Optional[dict]:
    if source == "ssh":
        m = RE_SSH_FAIL.search(line)
        if m:
            return {
                "timestamp": normalize_ts(m.group("ts")),
                "host": host,
                "source": "Linux SSH",
                "event_type": "SSH_FAILED",
                "username": m.group("user"),
                "src_ip": m.group("ip"),
                "action": "FAIL",
                "details": line,
            }
        m = RE_SSH_OK.search(line)
        if m:
            return {
                "timestamp": normalize_ts(m.group("ts")),
                "host": host,
                "source": "Linux SSH",
                "event_type": "SSH_ACCEPTED",
                "username": m.group("user"),
                "src_ip": m.group("ip"),
                "action": "ALLOW",
                "details": line,
            }
    elif source == "ufw":
        m = RE_UFW.search(line)
        if m:
            act = m.group("action").upper()
            return {
                "timestamp": normalize_ts(m.group("ts")),
                "host": host,
                "source": "Linux UFW",
                "event_type": f"UFW_{act}",
                "username": "-",
                "src_ip": m.group("ip"),
                "action": "BLOCK" if act == "BLOCK" else "ALLOW",
                "details": line,
            }
    return None


def check_and_create_alert(conn, ev: dict):
    ip = ev["src_ip"]
    host = ev["host"]
    ts = ev["timestamp"]

    if ev["event_type"] == "SSH_FAILED":
        cnt = conn.execute(
            "SELECT COUNT(*) FROM events WHERE src_ip=? AND event_type='SSH_FAILED'",
            (ip,),
        ).fetchone()[0]
        if cnt >= 5 and cnt % 5 == 0:
            conn.execute(
                "INSERT INTO alerts (timestamp, host, rule, severity, src_ip, details) VALUES (?,?,?,?,?,?)",
                (ts, host, "SSH Brute Force Detected", "HIGH", ip, f"{cnt} failed SSH attempts"),
            )
    elif ev["event_type"] == "SSH_ACCEPTED":
        cnt = conn.execute(
            "SELECT COUNT(*) FROM events WHERE src_ip=? AND event_type='SSH_FAILED'",
            (ip,),
        ).fetchone()[0]
        if cnt >= 3:
            conn.execute(
                "INSERT INTO alerts (timestamp, host, rule, severity, src_ip, details) VALUES (?,?,?,?,?,?)",
                (ts, host, "Possible Compromised SSH Account", "CRITICAL", ip, f"Login succeeded after {cnt} failures"),
            )
    elif ev["event_type"] == "UFW_BLOCK":
        cnt = conn.execute(
            "SELECT COUNT(*) FROM events WHERE src_ip=? AND event_type='UFW_BLOCK'",
            (ip,),
        ).fetchone()[0]
        if cnt >= 5 and cnt % 5 == 0:
            conn.execute(
                "INSERT INTO alerts (timestamp, host, rule, severity, src_ip, details) VALUES (?,?,?,?,?,?)",
                (ts, host, "Repeated Firewall Blocks", "MEDIUM", ip, f"{cnt} UFW blocks from {ip}"),
            )


class IngestPayload(BaseModel):
    host: str
    source: str
    raw_line: str


class RetentionPayload(BaseModel):
    retention: str


AUTH_CSS = """
  body { margin:0; font-family:'Inter',system-ui,sans-serif; background:#0b0f19; color:#e2e8f0; display:flex; align-items:center; justify-content:center; min-height:100vh; padding:16px; }
  .card { background:#111827; border:1px solid #1f2937; border-radius:12px; padding:32px 28px; width:100%; max-width:390px; box-shadow:0 20px 40px rgba(0,0,0,0.45); }
  h1 { margin:0 0 6px 0; font-size:1.25rem; color:#f8fafc; }
  p.sub { margin:0 0 20px 0; font-size:0.84rem; color:#94a3b8; }
  label { display:block; font-size:0.76rem; color:#94a3b8; text-transform:uppercase; font-weight:600; margin-bottom:6px; }
  input { width:100%; box-sizing:border-box; padding:10px 12px; border-radius:8px; border:1px solid #334155; background:#0f172a; color:#f8fafc; font-size:0.9rem; margin-bottom:14px; }
  input:focus { outline:none; border-color:#38bdf8; }
  .btn-primary { width:100%; background:#38bdf8; color:#0b0f19; border:none; border-radius:8px; padding:11px; font-weight:700; font-size:0.92rem; cursor:pointer; }
  .btn-primary:hover { background:#7dd3fc; }
  .divider { display:flex; align-items:center; gap:10px; margin:18px 0; color:#64748b; font-size:0.75rem; text-transform:uppercase; }
  .divider::before, .divider::after { content:''; flex:1; height:1px; background:#1f2937; }
  .oauth-btn { display:flex; align-items:center; justify-content:center; gap:10px; width:100%; box-sizing:border-box; padding:10px 12px; border-radius:8px; border:1px solid #334155; background:#0f172a; color:#e2e8f0; text-decoration:none; font-size:0.88rem; font-weight:600; margin-bottom:10px; transition:background .15s; }
  .oauth-btn:hover { background:#1e293b; border-color:#475569; }
  .err { background:rgba(239,68,68,.15); border:1px solid rgba(239,68,68,.4); color:#f87171; padding:8px 12px; border-radius:8px; font-size:0.82rem; margin-bottom:14px; }
  .switch { margin-top:16px; text-align:center; font-size:0.84rem; color:#94a3b8; }
  .switch a { color:#38bdf8; text-decoration:none; font-weight:600; }
  .switch a:hover { text-decoration:underline; }
"""

GOOGLE_SVG = """<svg width="18" height="18" viewBox="0 0 24 24"><path fill="#4285F4" d="M23.52 12.27c0-.85-.08-1.68-.22-2.48H12v4.69h6.46c-.28 1.5-1.12 2.77-2.39 3.62v3.01h3.87c2.26-2.08 3.58-5.15 3.58-8.84z"/><path fill="#34A853" d="M12 24c3.24 0 5.95-1.07 7.93-2.9l-3.87-3.01c-1.07.72-2.44 1.15-4.06 1.15-3.13 0-5.78-2.11-6.73-4.96H1.28v3.11C3.25 21.31 7.31 24 12 24z"/><path fill="#FBBC05" d="M5.27 14.28c-.24-.72-.38-1.49-.38-2.28s.14-1.56.38-2.28V6.61H1.28C.47 8.23 0 10.06 0 12s.47 3.77 1.28 5.39l3.99-3.11z"/><path fill="#EA4335" d="M12 4.76c1.76 0 3.34.61 4.58 1.8l3.44-3.44C17.95 1.19 15.24 0 12 0 7.31 0 3.25 2.69 1.28 6.61l3.99 3.11c.95-2.85 3.6-4.96 6.73-4.96z"/></svg>"""
GITHUB_SVG = """<svg width="18" height="18" viewBox="0 0 24 24" fill="#e2e8f0"><path d="M12 .5C5.65.5.5 5.65.5 12c0 5.08 3.29 9.39 7.86 10.91.58.11.79-.25.79-.56v-2c-3.2.7-3.87-1.54-3.87-1.54-.52-1.33-1.28-1.69-1.28-1.69-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.76 2.7 1.25 3.36.96.1-.75.4-1.25.73-1.54-2.55-.29-5.24-1.28-5.24-5.68 0-1.25.45-2.28 1.18-3.08-.12-.29-.51-1.46.11-3.04 0 0 .97-.31 3.16 1.18a10.96 10.96 0 0 1 5.76 0c2.19-1.49 3.16-1.18 3.16-1.18.62 1.58.23 2.75.11 3.04.74.8 1.18 1.83 1.18 3.08 0 4.41-2.69 5.39-5.25 5.67.41.36.78 1.06.78 2.13v3.16c0 .31.21.68.8.56A11.51 11.51 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5z"/></svg>"""


@app.get("/login", response_class=HTMLResponse)
def login_page(error: str = ""):
    err_html = f'<div class="err">{error}</div>' if error else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Sign In | SIEM Dashboard</title>
<style>{AUTH_CSS}</style>
</head>
<body>
  <div class="card">
    <h1>SIEM | Live Log Analyzer</h1>
    <p class="sub">Sign in to access your dashboard</p>
    {err_html}
    <form method="POST" action="/login">
      <label for="username">Username</label>
      <input id="username" name="username" type="text" required autofocus placeholder="Enter username">
      <label for="password">Password</label>
      <input id="password" name="password" type="password" required placeholder="Enter password">
      <button class="btn-primary" type="submit">Sign In</button>
    </form>
    <div class="switch">Don't have an account? <a href="/signup">Sign Up</a></div>
  </div>
</body>
</html>"""


@app.post("/login")
def login_submit(username: str = Form(...), password: str = Form(...)):
    uname = username.strip()
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("SELECT password_hash, email FROM users WHERE username=? AND provider='local'", (uname,)).fetchone()
    if not row or not verify_password(password, row[0]):
        return RedirectResponse("/login?error=Invalid+username+or+password", status_code=303)
    email = (row[1] or "").strip()
    if email:
        create_and_send_otp(uname, email)
        resp = RedirectResponse(f"/verify-otp?user={uname}", status_code=303)
        resp.set_cookie("siem_pending_user", uname, httponly=True, samesite="lax", max_age=600)
        return resp
    return set_login_cookie(RedirectResponse("/", status_code=303), uname)


@app.get("/signup", response_class=HTMLResponse)
def signup_page(error: str = ""):
    err_html = f'<div class="err">{error}</div>' if error else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Sign Up | SIEM Dashboard</title>
<style>{AUTH_CSS}</style>
</head>
<body>
  <div class="card">
    <h1>Create Account</h1>
    <p class="sub">Sign up for SIEM Live Log Analyzer</p>
    {err_html}
    <form method="POST" action="/signup">
      <label for="username">Username</label>
      <input id="username" name="username" type="text" required placeholder="Choose a username">
      <label for="email">Email</label>
      <input id="email" name="email" type="email" required placeholder="you@example.com">
      <label for="password">Password</label>
      <input id="password" name="password" type="password" required minlength="6" placeholder="At least 6 characters">
      <button class="btn-primary" type="submit">Create Account</button>
    </form>
    <div class="switch">Already have an account? <a href="/login">Sign In</a></div>
  </div>
</body>
</html>"""


@app.post("/signup")
def signup_submit(username: str = Form(...), email: str = Form(...), password: str = Form(...)):
    uname = username.strip()
    if len(uname) < 3 or len(password) < 6:
        return RedirectResponse("/signup?error=Username+must+be+3%2B+chars+and+password+6%2B+chars", status_code=303)
    try:
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(
                "INSERT INTO users (username, email, password_hash, provider, created_at) VALUES (?,?,?,?,?)",
                (uname, email.strip(), hash_password(password), "local", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            )
            conn.commit()
    except sqlite3.IntegrityError:
        return RedirectResponse("/signup?error=Username+already+exists", status_code=303)
    create_and_send_otp(uname, email.strip())
    resp = RedirectResponse(f"/verify-otp?user={uname}", status_code=303)
    resp.set_cookie("siem_pending_user", uname, httponly=True, samesite="lax", max_age=600)
    return resp


@app.get("/auth/google")
def auth_google(request: Request):
    if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
        return RedirectResponse("/login?error=Google+OAuth+not+configured+yet+(set+GOOGLE_CLIENT_ID+%26+GOOGLE_CLIENT_SECRET+on+Render)", status_code=303)
    redirect_uri = str(request.base_url).rstrip("/") + "/auth/google/callback"
    params = urlencode({
        "client_id": GOOGLE_CLIENT_ID,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "openid email profile",
        "prompt": "select_account",
    })
    return RedirectResponse(f"https://accounts.google.com/o/oauth2/v2/auth?{params}", status_code=302)


@app.get("/auth/google/callback")
async def auth_google_callback(request: Request, code: str = ""):
    if not code:
        return RedirectResponse("/login?error=Google+login+cancelled", status_code=303)
    redirect_uri = str(request.base_url).rstrip("/") + "/auth/google/callback"
    async with httpx.AsyncClient() as client:
        tok = await client.post(
            "https://oauth2.googleapis.com/token",
            data={
                "code": code,
                "client_id": GOOGLE_CLIENT_ID,
                "client_secret": GOOGLE_CLIENT_SECRET,
                "redirect_uri": redirect_uri,
                "grant_type": "authorization_code",
            },
        )
        access_token = tok.json().get("access_token")
        if not access_token:
            return RedirectResponse("/login?error=Google+token+exchange+failed", status_code=303)
        uinfo = await client.get(
            "https://www.googleapis.com/oauth2/v2/userinfo",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        data = uinfo.json()
    email = data.get("email", "")
    uname = data.get("name") or email.split("@")[0] or "google-user"
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT OR IGNORE INTO users (username, email, password_hash, provider, created_at) VALUES (?,?,?,?,?)",
            (uname, email, "", "google", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        )
        conn.commit()
    return set_login_cookie(RedirectResponse("/", status_code=303), uname)


@app.get("/auth/github")
def auth_github(request: Request):
    if not GITHUB_CLIENT_ID or not GITHUB_CLIENT_SECRET:
        return RedirectResponse("/login?error=GitHub+OAuth+not+configured+yet+(set+GITHUB_CLIENT_ID+%26+GITHUB_CLIENT_SECRET+on+Render)", status_code=303)
    redirect_uri = str(request.base_url).rstrip("/") + "/auth/github/callback"
    params = urlencode({
        "client_id": GITHUB_CLIENT_ID,
        "redirect_uri": redirect_uri,
        "scope": "read:user user:email",
    })
    return RedirectResponse(f"https://github.com/login/oauth/authorize?{params}", status_code=302)


@app.get("/auth/github/callback")
async def auth_github_callback(code: str = ""):
    if not code:
        return RedirectResponse("/login?error=GitHub+login+cancelled", status_code=303)
    async with httpx.AsyncClient() as client:
        tok = await client.post(
            "https://github.com/login/oauth/access_token",
            headers={"Accept": "application/json"},
            data={
                "client_id": GITHUB_CLIENT_ID,
                "client_secret": GITHUB_CLIENT_SECRET,
                "code": code,
            },
        )
        access_token = tok.json().get("access_token")
        if not access_token:
            return RedirectResponse("/login?error=GitHub+token+exchange+failed", status_code=303)
        uinfo = await client.get(
            "https://api.github.com/user",
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
        )
        data = uinfo.json()
    uname = data.get("login", "github-user")
    email = data.get("email") or ""
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT OR IGNORE INTO users (username, email, password_hash, provider, created_at) VALUES (?,?,?,?,?)",
            (uname, email, "", "github", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        )
        conn.commit()
    return set_login_cookie(RedirectResponse("/", status_code=303), uname)



@app.get("/verify-otp", response_class=HTMLResponse)
def verify_otp_page(user: str = "", error: str = "", msg: str = "", siem_pending_user: Optional[str] = Cookie(default=None)):
 target = siem_pending_user or user
 if not target:
     return RedirectResponse("/login", status_code=303)
 err_html = f'<div class="err">{error}</div>' if error else ""
 msg_html = f'<div style="background:rgba(34,197,94,.15);border:1px solid rgba(34,197,94,.4);color:#4ade80;padding:8px 12px;border-radius:8px;font-size:0.82rem;margin-bottom:14px;">{msg}</div>' if msg else ""
 smtp_note = "" if (SMTP_USER and SMTP_PASS) else '<p class="sub" style="color:#facc15;">SMTP not set yet — check Render Logs for the 6-digit code.</p>'
 return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Verify OTP | SIEM Dashboard</title>
<style>{AUTH_CSS}</style>
</head>
<body>
  <div class="card">
 <h1>Email Verification</h1>
 <p class="sub">Enter the 6-digit OTP sent to your email for <b>{target}</b></p>
 {smtp_note}
 {err_html}
 {msg_html}
 <form method="POST" action="/verify-otp">
   <label for="otp">6-Digit OTP Code</label>
   <input id="otp" name="otp" type="text" inputmode="numeric" maxlength="6" required autofocus placeholder="123456" style="letter-spacing:6px;text-align:center;font-size:1.2rem;font-family:monospace;">
   <button class="btn-primary" type="submit">Verify &amp; Sign In</button>
 </form>
 <div class="switch"><a href="/resend-otp">Resend Code</a> &nbsp;·&nbsp; <a href="/login">Back to Login</a></div>
  </div>
</body>
</html>"""


@app.post("/verify-otp")
def verify_otp_submit(otp: str = Form(...), siem_pending_user: Optional[str] = Cookie(default=None)):
 if not siem_pending_user:
     return RedirectResponse("/login?error=Session+expired,+please+sign+in+again", status_code=303)
 with sqlite3.connect(DB_PATH) as conn:
     row = conn.execute("SELECT code, expires_at FROM otp_codes WHERE username=?", (siem_pending_user,)).fetchone()
 if not row:
     return RedirectResponse("/verify-otp?error=No+OTP+found.+Click+Resend+Code.", status_code=303)
 saved_code, expires_at = row
 if datetime.now().strftime("%Y-%m-%d %H:%M:%S") > expires_at:
     return RedirectResponse("/verify-otp?error=OTP+expired.+Click+Resend+Code.", status_code=303)
 if not hmac.compare_digest(otp.strip(), saved_code):
     return RedirectResponse("/verify-otp?error=Invalid+OTP+code", status_code=303)
 with sqlite3.connect(DB_PATH) as conn:
     conn.execute("DELETE FROM otp_codes WHERE username=?", (siem_pending_user,))
     conn.commit()
 resp = RedirectResponse("/", status_code=303)
 resp.delete_cookie("siem_pending_user")
 return set_login_cookie(resp, siem_pending_user)


@app.get("/resend-otp")
def resend_otp(siem_pending_user: Optional[str] = Cookie(default=None)):
 if not siem_pending_user:
     return RedirectResponse("/login", status_code=303)
 with sqlite3.connect(DB_PATH) as conn:
     row = conn.execute("SELECT email FROM users WHERE username=?", (siem_pending_user,)).fetchone()
 if not row or not row[0]:
     return RedirectResponse("/login?error=No+email+found+for+this+account", status_code=303)
 create_and_send_otp(siem_pending_user, row[0])
 return RedirectResponse("/verify-otp?msg=New+OTP+sent+to+your+email", status_code=303)

@app.get("/logout")
def logout():
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie("siem_session")
    return resp


@app.post("/api/ingest")
def ingest(payload: IngestPayload, x_api_key: Optional[str] = Header(default=None)):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")

    ev = parse_line(payload.host, payload.source.lower(), payload.raw_line)
    if not ev:
        return {"status": "ignored"}

    with sqlite3.connect(DB_PATH) as conn:
        purge_old_records(conn)
        conn.execute(
            """INSERT INTO events (timestamp, host, source, event_type, username, src_ip, action, details)
               VALUES (:timestamp, :host, :source, :event_type, :username, :src_ip, :action, :details)""",
            ev,
        )
        check_and_create_alert(conn, ev)
        conn.commit()
    return {"status": "ingested", "event_type": ev["event_type"]}


@app.post("/api/retention")
def set_retention(payload: RetentionPayload, siem_session: Optional[str] = Cookie(default=None)):
    if not is_authenticated(siem_session):
        raise HTTPException(status_code=401, detail="Unauthorized")
    if payload.retention not in RETENTION_OPTIONS:
        raise HTTPException(status_code=400, detail="Invalid retention option")

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('retention', ?)",
            (payload.retention,),
        )
        purge_old_records(conn)
        conn.commit()
    return {"status": "ok", "retention": payload.retention}


@app.get("/api/summary")
def summary(siem_session: Optional[str] = Cookie(default=None)):
    if not is_authenticated(siem_session):
        raise HTTPException(status_code=401, detail="Unauthorized")

    with sqlite3.connect(DB_PATH) as conn:
        purge_old_records(conn)
        conn.commit()
        conn.row_factory = sqlite3.Row
        events = [dict(r) for r in conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 100").fetchall()]
        alerts = [dict(r) for r in conn.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 50").fetchall()]
        hosts = [r[0] for r in conn.execute("SELECT DISTINCT host FROM events").fetchall()]
        total_events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        retention = get_retention_key()

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for a in alerts:
        if a["severity"] in counts:
            counts[a["severity"]] += 1

    type_counts = {}
    for e in events:
        t = e["event_type"]
        type_counts[t] = type_counts.get(t, 0) + 1

    return {
        "counts": counts,
        "type_counts": type_counts,
        "events": events,
        "alerts": alerts,
        "hosts": hosts,
        "total_events": total_events,
        "retention": retention,
    }


def _csv_response(filename: str, rows: list, fieldnames: list):
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for r in rows:
        writer.writerow({k: r.get(k, "") for k in fieldnames})
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/export/events")
def export_events(siem_session: Optional[str] = Cookie(default=None)):
    if not is_authenticated(siem_session):
        raise HTTPException(status_code=401, detail="Unauthorized")
    with sqlite3.connect(DB_PATH) as conn:
        purge_old_records(conn)
        conn.commit()
        conn.row_factory = sqlite3.Row
        rows = [dict(r) for r in conn.execute("SELECT * FROM events ORDER BY id DESC").fetchall()]
    return _csv_response(
        "siem_events.csv",
        rows,
        ["id", "timestamp", "host", "source", "event_type", "username", "src_ip", "action", "details"],
    )


@app.get("/api/export/alerts")
def export_alerts(siem_session: Optional[str] = Cookie(default=None)):
    if not is_authenticated(siem_session):
        raise HTTPException(status_code=401, detail="Unauthorized")
    with sqlite3.connect(DB_PATH) as conn:
        purge_old_records(conn)
        conn.commit()
        conn.row_factory = sqlite3.Row
        rows = [dict(r) for r in conn.execute("SELECT * FROM alerts ORDER BY id DESC").fetchall()]
    return _csv_response(
        "siem_alerts.csv",
        rows,
        ["id", "timestamp", "host", "rule", "severity", "src_ip", "details"],
    )


@app.get("/agent.py", response_class=PlainTextResponse)
def serve_agent():
    with open("agent.py", "r", encoding="utf-8") as f:
        return f.read()


@app.get("/install.sh", response_class=PlainTextResponse)
def serve_installer(request: Request):
    server_url = str(request.base_url).rstrip("/")
    return f"""#!/usr/bin/env bash
set -e
echo "[*] Installing Live Linux SIEM Agent..."
sudo mkdir -p /opt/siem-agent
sudo curl -fsSL "{server_url}/agent.py" -o /opt/siem-agent/agent.py

cat <<SERVICE | sudo tee /etc/systemd/system/siem-agent.service > /dev/null
[Unit]
Description=Live Linux SSH & UFW SIEM Agent
After=network.target

[Service]
Environment="SIEM_SERVER={server_url}"
Environment="SIEM_API_KEY={API_KEY}"
ExecStart=/usr/bin/python3 /opt/siem-agent/agent.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
SERVICE

sudo systemctl daemon-reload
sudo systemctl enable --now siem-agent
echo "[+] Done! siem-agent is running and streaming live SSH & UFW logs to {server_url}"
"""


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, siem_session: Optional[str] = Cookie(default=None)):
    user = get_current_user(siem_session)
    if not user:
        return RedirectResponse("/login", status_code=303)

    server_url = str(request.base_url).rstrip("/")
    install_cmd = f"curl -fsSL {server_url}/install.sh | sudo bash"
    current_ret = get_retention_key()
    options_html = "".join(
        f'<option value="{k}" {"selected" if k == current_ret else ""}>{label}</option>'
        for k, (label, _) in RETENTION_OPTIONS.items()
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SIEM | Live Linux Log Analyzer</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
<style>
  body {{ margin:0; font-family: 'Inter', system-ui, sans-serif; background:#0b0f19; color:#e2e8f0; }}
  .wrap {{ max-width: 1320px; margin: 0 auto; padding: 20px; }}
  .topbar {{ background:linear-gradient(90deg,#111827,#1e293b); border:1px solid #1f2937; border-radius:10px; padding:14px 22px; display:flex; justify-content:space-between; align-items:center; margin-bottom:18px; flex-wrap:wrap; gap:10px; }}
  .title {{ font-size:1.2rem; font-weight:700; color:#f8fafc; }}
  .topbar-right {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap; }}
  .pill {{ background:#0f172a; border:1px solid #334155; color:#38bdf8; padding:5px 12px; border-radius:999px; font-size:0.78rem; font-weight:600; }}
  .user-pill {{ background:#0f172a; border:1px solid #334155; color:#e2e8f0; padding:5px 11px; border-radius:999px; font-size:0.78rem; }}
  .ret-wrap {{ display:flex; align-items:center; gap:6px; font-size:0.78rem; color:#94a3b8; }}
  .ret-select {{ background:#0f172a; color:#f8fafc; border:1px solid #334155; border-radius:6px; padding:5px 8px; font-size:0.78rem; font-weight:600; }}
  .btn-logout {{ background:#1e293b; color:#f87171; border:1px solid #334155; border-radius:6px; padding:5px 12px; font-size:0.78rem; font-weight:600; text-decoration:none; }}
  .btn-logout:hover {{ background:#334155; }}
  .grid4 {{ display:grid; grid-template-columns:repeat(4,1fr); gap:14px; margin-bottom:18px; }}
  .grid2 {{ display:grid; grid-template-columns:1fr 1fr; gap:14px; margin-bottom:18px; }}
  @media (max-width: 800px) {{ .grid4, .grid2 {{ grid-template-columns:1fr; }} }}
  .kpi {{ background:#111827; border:1px solid #1f2937; border-radius:10px; padding:16px 20px; }}
  .kpi.crit {{ border-top:3px solid #ef4444; }}
  .kpi.high {{ border-top:3px solid #f97316; }}
  .kpi.med  {{ border-top:3px solid #eab308; }}
  .kpi.low  {{ border-top:3px solid #22c55e; }}
  .kpi-label {{ font-size:0.75rem; color:#94a3b8; text-transform:uppercase; font-weight:600; }}
  .kpi-val {{ font-size:2rem; font-weight:700; font-family:monospace; margin-top:4px; }}
  .panel {{ background:#111827; border:1px solid #1f2937; border-radius:10px; padding:16px 20px; margin-bottom:18px; }}
  .panel-head {{ display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid #1f2937; padding-bottom:8px; margin-bottom:12px; gap:10px; flex-wrap:wrap; }}
  .panel-head h3 {{ margin:0; font-size:0.95rem; color:#f1f5f9; }}
  .btn-export {{ background:#0f172a; color:#38bdf8; border:1px solid #334155; border-radius:6px; padding:5px 11px; font-size:0.78rem; font-weight:600; text-decoration:none; cursor:pointer; }}
  .btn-export:hover {{ background:#1e293b; }}
  .btn-toggle {{ background:#0f172a; color:#cbd5e1; border:1px solid #334155; border-radius:6px; padding:6px 12px; font-size:0.78rem; font-weight:600; cursor:pointer; }}
  .btn-toggle:hover {{ background:#1e293b; }}
  .cmd-box {{ display:flex; gap:10px; align-items:center; background:#0f172a; border:1px solid #334155; border-radius:8px; padding:10px 14px; font-family:monospace; font-size:0.86rem; color:#38bdf8; overflow-x:auto; }}
  .cmd-box .cmd-actions {{ margin-left:auto; display:flex; gap:8px; flex-shrink:0; }}
  .btn-copy {{ background:#38bdf8; color:#0b0f19; border:none; border-radius:6px; padding:6px 12px; font-weight:600; cursor:pointer; }}
  .masked {{ color:#64748b; letter-spacing:2px; }}
  .chart-box {{ position:relative; height:220px; width:100%; }}
  table {{ width:100%; border-collapse:collapse; font-size:0.84rem; }}
  th {{ text-align:left; color:#64748b; font-size:0.74rem; text-transform:uppercase; padding:8px; border-bottom:1px solid #1f2937; }}
  td {{ padding:8px; border-bottom:1px solid #1e293b; color:#cbd5e1; }}
  code {{ color:#38bdf8; background:#0f172a; padding:2px 6px; border-radius:4px; font-size:0.8rem; }}
  .badge {{ padding:2px 8px; border-radius:999px; font-size:0.72rem; font-weight:600; }}
  .CRITICAL {{ background:rgba(239,68,68,.18); color:#f87171; border:1px solid rgba(239,68,68,.4); }}
  .HIGH {{ background:rgba(249,115,22,.18); color:#fb923c; border:1px solid rgba(249,115,22,.4); }}
  .MEDIUM {{ background:rgba(234,179,8,.18); color:#facc15; border:1px solid rgba(234,179,8,.4); }}
  .FAIL, .BLOCK {{ color:#f87171; font-weight:600; }}
  .ALLOW {{ color:#4ade80; font-weight:600; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <div class="title">SIEM | Live Linux SSH &amp; Firewall Analyzer</div>
    <div class="topbar-right">
      <div class="ret-wrap">
        <span>Keep Events:</span>
        <select id="ret-select" class="ret-select" onchange="updateRetention(this.value)">
          {options_html}
        </select>
      </div>
      <div class="pill" id="live-status">● Live Auto-Refresh (5s)</div>
      <div class="user-pill">{user}</div>
      <a class="btn-logout" href="/logout">Logout</a>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <h3>Connect Any Linux Machine (One-Line Agent)</h3>
      <button class="btn-toggle" id="toggle-cmd-btn" onclick="toggleCmd()">Hide Link</button>
    </div>
    <div class="cmd-box" id="cmd-box">
      <span id="install-cmd" data-cmd="{install_cmd}">{install_cmd}</span>
      <div class="cmd-actions">
        <button class="btn-copy" onclick="copyCmd(this)">Copy</button>
      </div>
    </div>
  </div>

  <div class="grid4">
    <div class="kpi crit"><div class="kpi-label">Critical Alerts</div><div class="kpi-val" id="k-crit">0</div></div>
    <div class="kpi high"><div class="kpi-label">High Alerts</div><div class="kpi-val" id="k-high">0</div></div>
    <div class="kpi med"><div class="kpi-label">Medium Alerts</div><div class="kpi-val" id="k-med">0</div></div>
    <div class="kpi low"><div class="kpi-label">Total Events</div><div class="kpi-val" id="k-tot">0</div></div>
  </div>

  <div class="grid2">
    <div class="panel">
      <div class="panel-head"><h3>Event Breakdown by Type</h3></div>
      <div class="chart-box"><canvas id="eventsChart"></canvas></div>
    </div>
    <div class="panel">
      <div class="panel-head"><h3>Alert Severity Distribution</h3></div>
      <div class="chart-box"><canvas id="alertsChart"></canvas></div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <h3>Active Threat Alerts</h3>
      <a class="btn-export" href="/api/export/alerts">⬇ Export Alerts CSV</a>
    </div>
    <table><thead><tr><th>Time</th><th>Host</th><th>Rule</th><th>Severity</th><th>Source IP</th><th>Details</th></tr></thead>
    <tbody id="alerts-body"><tr><td colspan="6" style="color:#64748b;">Waiting for alerts...</td></tr></tbody></table>
  </div>

  <div class="panel">
    <div class="panel-head">
      <h3>Live Log Events</h3>
      <a class="btn-export" href="/api/export/events">⬇ Export Events CSV</a>
    </div>
    <table><thead><tr><th>Time</th><th>Host</th><th>Source</th><th>Event</th><th>User</th><th>Source IP</th><th>Action</th></tr></thead>
    <tbody id="events-body"><tr><td colspan="7" style="color:#64748b;">Run the one-line agent command on any Linux machine to start streaming logs...</td></tr></tbody></table>
  </div>
</div>

<script>
let cmdHidden = false;
function toggleCmd() {{
  const el = document.getElementById('install-cmd');
  const btn = document.getElementById('toggle-cmd-btn');
  cmdHidden = !cmdHidden;
  if (cmdHidden) {{
    el.innerText = '••••••••••••••••••••••••••••••••••••••••••••••••••';
    el.classList.add('masked');
    btn.innerText = 'Show Link';
  }} else {{
    el.innerText = el.dataset.cmd;
    el.classList.remove('masked');
    btn.innerText = 'Hide Link';
  }}
}}

function copyCmd(btn) {{
  const cmd = document.getElementById('install-cmd').dataset.cmd;
  navigator.clipboard.writeText(cmd);
  btn.innerText = 'Copied!';
  setTimeout(() => btn.innerText = 'Copy', 1500);
}}

async function updateRetention(val) {{
  await fetch('/api/retention', {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json' }},
    body: JSON.stringify({{ retention: val }})
  }});
  refresh();
}}

const eventsChart = new Chart(document.getElementById('eventsChart'), {{
  type: 'bar',
  data: {{ labels: [], datasets: [{{ label: 'Events', data: [], backgroundColor: '#38bdf8', borderRadius: 6 }}] }},
  options: {{
    responsive: true, maintainAspectRatio: false,
    plugins: {{ legend: {{ display: false }} }},
    scales: {{
      x: {{ ticks: {{ color: '#94a3b8' }}, grid: {{ color: '#1f2937' }} }},
      y: {{ beginAtZero: true, ticks: {{ color: '#94a3b8', stepSize: 1 }}, grid: {{ color: '#1f2937' }} }}
    }}
  }}
}});

const alertsChart = new Chart(document.getElementById('alertsChart'), {{
  type: 'doughnut',
  data: {{
    labels: ['CRITICAL', 'HIGH', 'MEDIUM'],
    datasets: [{{ data: [0, 0, 0], backgroundColor: ['#ef4444', '#f97316', '#eab308'], borderColor: '#111827', borderWidth: 2 }}]
  }},
  options: {{
    responsive: true, maintainAspectRatio: false,
    plugins: {{ legend: {{ position: 'bottom', labels: {{ color: '#cbd5e1' }} }} }}
  }}
}});

async function refresh() {{
  try {{
    const res = await fetch('/api/summary');
    if (res.status === 401) {{
      window.location.href = '/login';
      return;
    }}
    const data = await res.json();
    document.getElementById('k-crit').innerText = data.counts.CRITICAL;
    document.getElementById('k-high').innerText = data.counts.HIGH;
    document.getElementById('k-med').innerText = data.counts.MEDIUM;
    document.getElementById('k-tot').innerText = data.total_events;
    if (data.retention) {{
      document.getElementById('ret-select').value = data.retention;
    }}

    const tc = data.type_counts || {{}};
    eventsChart.data.labels = Object.keys(tc);
    eventsChart.data.datasets[0].data = Object.values(tc);
    eventsChart.update();

    alertsChart.data.datasets[0].data = [data.counts.CRITICAL, data.counts.HIGH, data.counts.MEDIUM];
    alertsChart.update();

    const ab = document.getElementById('alerts-body');
    ab.innerHTML = data.alerts.length ? data.alerts.map(a => `
      <tr>
        <td>${{a.timestamp.split(' ')[1] || a.timestamp}}</td>
        <td><code>${{a.host}}</code></td>
        <td>${{a.rule}}</td>
        <td><span class="badge ${{a.severity}}">${{a.severity}}</span></td>
        <td><code>${{a.src_ip}}</code></td>
        <td>${{a.details}}</td>
      </tr>`).join('') : '<tr><td colspan="6" style="color:#4ade80;">No active threat alerts.</td></tr>';

    const eb = document.getElementById('events-body');
    eb.innerHTML = data.events.length ? data.events.map(e => `
      <tr>
        <td>${{e.timestamp.split(' ')[1] || e.timestamp}}</td>
        <td><code>${{e.host}}</code></td>
        <td>${{e.source}}</td>
        <td>${{e.event_type}}</td>
        <td>${{e.username}}</td>
        <td><code>${{e.src_ip}}</code></td>
        <td class="${{e.action}}">${{e.action}}</td>
      </tr>`).join('') : '<tr><td colspan="7" style="color:#64748b;">No events yet. Run the agent command above on Kali/Ubuntu.</td></tr>';
    document.getElementById('live-status').innerText = '● Live Auto-Refresh (5s)';
  }} catch (err) {{
    document.getElementById('live-status').innerText = '● Reconnecting...';
  }}
}}
refresh();
setInterval(refresh, 5000);
</script>
</body>
</html>"""
