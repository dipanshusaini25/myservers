"""Meeting point ("hub") for the workspace product.

- Accounts: email + password for now (Google sign-in can be added next to it).
- "Add server": a signed-in user gets a one-time code. Running the install line with that
  code on a server links the server to that user's account: only someone who is signed in
  AND can run commands on the server can do both halves.
- Each linked server's connector keeps one outgoing WebSocket to the hub, so the server
  needs no open ports, IP address or domain. When the user opens a server, every web request
  and WebSocket is carried over a fresh outgoing stream from that server's connector. The
  fast screen/touch path (WebRTC over UDP) still goes directly between browser and server.
"""
import asyncio
import base64
import contextvars
import collections
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import sqlite3
import struct
import time
from pathlib import Path
from urllib.parse import quote, urlparse

from aiohttp import WSMsgType, web

try:
    from cryptography.hazmat.primitives import serialization
    from py_vapid import Vapid
    from pywebpush import WebPushException, webpush
except ImportError:
    serialization = None
    Vapid = None
    WebPushException = Exception
    webpush = None

PORT = int(os.environ.get("PORT", "8095"))
DB_PATH = os.environ.get("DB", "/data/hub.db")
PUBLIC_URL = (os.environ.get("PUBLIC_URL", "https://example.com/hub/") or "https://example.com/hub/").rstrip("/") + "/"
PORT_PUBLIC_URL = (os.environ.get("PORT_PUBLIC_URL") or os.environ.get("PORT_ORIGIN") or "https://example.com:8443").rstrip("/")
PORT_LISTEN = os.environ.get("PORT_LISTEN", "").strip()
STATIC = Path(__file__).with_name("static")
BUNDLE_DIR = Path(os.environ.get("HOST_BUNDLE_DIR", "/opt/hub/dl"))
_bundle_meta_cache = {"sig": None, "data": None}
SESSION_COOKIE = "hub_session"
PORT_COOKIE = "ms_port"
SESSION_DAYS = 30
PORT_TICKET_SECONDS = 60
PORT_SESSION_SECONDS = 8 * 3600
PORT_TICKET_LIMIT = int(os.environ.get("PORT_TICKET_LIMIT", "30"))
PORT_TICKET_WINDOW = int(os.environ.get("PORT_TICKET_WINDOW", "60"))
CODE_MINUTES = 10
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I/L: easy to read aloud
CHUNK = 64 * 1024
MAX_MSG = 8 * 1024 * 1024
# Never forwarded from the browser to a server: connection-level headers, the hub's own
# session cookie, and the forwarding headers the hub sets itself.
REQUEST_DROP = {
    "host", "connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade",
    "cookie", "content-length", "proxy-authorization", "sec-websocket-key",
    "sec-websocket-version", "sec-websocket-extensions", "sec-websocket-protocol",
    "x-forwarded-prefix", "x-forwarded-for", "x-forwarded-proto", "x-real-ip",
    "x-hub-user", "x-hub-role", "x-hub-reauth", "x-hub-internal-rpc",
    "x-hub-port-forward", "x-hub-ai-approved", "x-agent-internal",
}
PORT_REQUEST_DROP = REQUEST_DROP - {"cookie"}
RESPONSE_DROP = {"connection", "keep-alive", "transfer-encoding", "set-cookie"}
PORT_RESPONSE_DROP = {"connection", "keep-alive", "transfer-encoding"}
REAUTH_SECONDS = 900
DEFAULT_CAPABILITIES = ["desktop"]
OFFLINE_NOTIFY_SECONDS = int(os.environ.get("OFFLINE_NOTIFY_SECONDS", "120"))
OFFLINE_RATE_LIMIT_SECONDS = int(os.environ.get("OFFLINE_RATE_LIMIT_SECONDS", "3600"))
VAPID_SUBJECT = os.environ.get("VAPID_SUBJECT", "mailto:admin@example.com")

db = None
agents = {}    # server id -> its connector's control WebSocket (present = online)
pending = {}   # stream id -> {"sid", "fut"}: a browser request waiting for its stream
port_tickets = {}   # ticket -> {"user_id", "email", "sid", "port", "expires"}
port_sessions = {}  # psid -> {"user_id", "sid", "port", "expires"}
offline_timers = {}     # sid -> asyncio.Task waiting to send offline push
last_offline_push = {}  # sid -> timestamp of last offline notification
alert_push_times = {}   # (sid, alert key, state) -> last push time (rate limit)
alert_rate = {}         # sid -> deque of recent alert message times (flood guard)
_chain_last = {}        # table -> last row_hash (tamper-evident audit chain)
_actor_ctx = contextvars.ContextVar("hub_actor", default="")
ALERT_PUSH_EVERY = int(os.environ.get("ALERT_PUSH_EVERY", "1800"))
ALERT_KEEP_DAYS = 30
DENIED_PORTS = {22, 8095, 8096}


def origin_of(value, require_origin_only=False):
    raw = (value or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlparse(raw)
    except ValueError:
        return ""
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return ""
    if require_origin_only and (parsed.path not in ("", "/") or parsed.params or parsed.query or parsed.fragment):
        return ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


HUB_ORIGIN = origin_of(PUBLIC_URL)
PORT_ORIGIN = origin_of(PORT_PUBLIC_URL)


def parse_listen(spec, default_host, default_port):
    if not spec:
        return default_host, default_port
    if ":" in spec:
        h, p = spec.rsplit(":", 1)
        h = h.strip("[]") or default_host
        return h, int(p)
    return default_host, int(spec)


def compute_denied_ports(*extra):
    denied = {22, 8095, 8096}
    for p in extra:
        if isinstance(p, int) and 1 <= p <= 65535:
            denied.add(p)
    for part in os.environ.get("FORWARD_DENY", "").split(","):
        part = part.strip()
        if part.isdigit():
            val = int(part)
            if 1 <= val <= 65535:
                denied.add(val)
    return denied


def now():
    return time.time()


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def open_db():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB_PATH, isolation_level=None)  # used from the event loop only
    con.row_factory = sqlite3.Row
    con.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, pw TEXT NOT NULL,
            created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(
            token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires REAL NOT NULL,
            reauth_until REAL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS servers(
            id TEXT PRIMARY KEY, owner_id INTEGER NOT NULL, name TEXT NOT NULL,
            secret TEXT NOT NULL, created REAL NOT NULL, last_seen REAL,
            capabilities TEXT DEFAULT '["desktop"]', os_info TEXT DEFAULT '',
            hostname TEXT DEFAULT '', linked_desktop_id TEXT DEFAULT NULL,
            agent_version TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS codes(
            code TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires REAL NOT NULL,
            server_id TEXT);
        CREATE TABLE IF NOT EXISTS ai_keys(
            id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT NOT NULL,
            mode TEXT NOT NULL, key_hash TEXT UNIQUE NOT NULL, created REAL NOT NULL,
            last_used REAL, revoked INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS activity(
            id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, key_name TEXT, server_id TEXT,
            server_name TEXT, tool TEXT, summary TEXT, status TEXT, created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS audit_log(
            id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, actor_type TEXT NOT NULL,
            actor_name TEXT, server_id TEXT, server_name TEXT, action TEXT NOT NULL,
            target TEXT, status TEXT NOT NULL, client_ip TEXT, created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS approvals(
            id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, key_id INTEGER NOT NULL,
            key_name TEXT NOT NULL, server_id TEXT NOT NULL, server_name TEXT NOT NULL,
            tool TEXT NOT NULL, args_json TEXT NOT NULL, summary TEXT NOT NULL,
            detail TEXT NOT NULL DEFAULT '', protected INTEGER NOT NULL DEFAULT 0,
            reason TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending',
            decision TEXT NOT NULL DEFAULT '', result_json TEXT DEFAULT NULL,
            created REAL NOT NULL, expires_at REAL NOT NULL,
            answered_at REAL DEFAULT NULL, executed_at REAL DEFAULT NULL);
        CREATE INDEX IF NOT EXISTS idx_approvals_user_status
            ON approvals(user_id, status, expires_at);
        CREATE TABLE IF NOT EXISTS alerts(
            id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, server_id TEXT NOT NULL,
            server_name TEXT, akey TEXT NOT NULL, state TEXT NOT NULL, severity TEXT,
            title TEXT, body TEXT, detail TEXT, created REAL NOT NULL, updated REAL NOT NULL,
            resolved_at REAL);
        CREATE INDEX IF NOT EXISTS idx_alerts_user ON alerts(user_id, state, created);
        CREATE TABLE IF NOT EXISTS push_subscriptions(
            id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, endpoint TEXT NOT NULL,
            p256dh TEXT NOT NULL, auth TEXT NOT NULL, user_agent TEXT DEFAULT '',
            created REAL NOT NULL, last_used REAL DEFAULT NULL,
            UNIQUE(user_id, endpoint));
    """)
    # Additive migrations for existing hub.db instances.
    sess_cols = {r["name"] for r in con.execute("PRAGMA table_info(sessions)").fetchall()}
    if "reauth_until" not in sess_cols:
        con.execute("ALTER TABLE sessions ADD COLUMN reauth_until REAL DEFAULT 0")
    srv_cols = {r["name"] for r in con.execute("PRAGMA table_info(servers)").fetchall()}
    if "capabilities" not in srv_cols:
        con.execute("ALTER TABLE servers ADD COLUMN capabilities TEXT DEFAULT '[\"desktop\"]'")
    if "os_info" not in srv_cols:
        con.execute("ALTER TABLE servers ADD COLUMN os_info TEXT DEFAULT ''")
    if "hostname" not in srv_cols:
        con.execute("ALTER TABLE servers ADD COLUMN hostname TEXT DEFAULT ''")
    if "linked_desktop_id" not in srv_cols:
        con.execute("ALTER TABLE servers ADD COLUMN linked_desktop_id TEXT DEFAULT NULL")
    if "agent_version" not in srv_cols:
        con.execute("ALTER TABLE servers ADD COLUMN agent_version TEXT DEFAULT ''")
    for table, cols in (
        ("approvals", (("args_hash", "TEXT DEFAULT ''"), ("tier", "INTEGER DEFAULT 2"))),
        ("audit_log", (("prev_hash", "TEXT"), ("row_hash", "TEXT"))),
        ("activity", (("prev_hash", "TEXT"), ("row_hash", "TEXT"))),
        ("sessions", (("created", "REAL DEFAULT 0"), ("ip", "TEXT DEFAULT ''"),
                      ("user_agent", "TEXT DEFAULT ''"), ("last_seen", "REAL DEFAULT 0"))),
        ("users", (("totp_secret", "TEXT DEFAULT ''"), ("totp_enabled", "INTEGER DEFAULT 0"),
                   ("totp_last_step", "INTEGER DEFAULT 0"), ("recovery_codes", "TEXT DEFAULT ''"))),
    ):
        have = {r["name"] for r in con.execute(f"PRAGMA table_info({table})").fetchall()}
        for name, decl in cols:
            if name not in have:
                con.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
    return con


# --------------------------------------------------------------------------- helpers

def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    key = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return f"{salt.hex()}:{key.hex()}"


def password_matches(password, stored):
    salt_hex = stored.split(":", 1)[0]
    return secrets.compare_digest(hash_password(password, bytes.fromhex(salt_hex)), stored)


class Limiter:
    """Refuses a key (an IP address) after `limit` failures within `window` seconds."""

    def __init__(self, limit, window):
        self.limit, self.window = limit, window
        self.failures = collections.defaultdict(collections.deque)

    def blocked(self, key):
        times = self.failures[key]
        while times and time.monotonic() - times[0] > self.window:
            times.popleft()
        return len(times) >= self.limit

    def fail(self, key):
        self.failures[key].append(time.monotonic())


login_limiter = Limiter(10, 600)
claim_limiter = Limiter(20, 600)
port_ticket_limiter = Limiter(PORT_TICKET_LIMIT, PORT_TICKET_WINDOW)


@web.middleware
async def csrf_middleware(request, handler):
    """Require same-origin Origin (or Referer if Origin absent) on state-changing & WS routes."""
    p = request.path
    if (
        p in ("/agent/claim", "/agent/control", "/mcp")
        or p.startswith("/agent/stream/")
        or p.startswith("/mcp/")
    ):
        return await handler(request)
    is_ws = request.headers.get("Upgrade", "").lower() == "websocket"
    if request.method.upper() in ("POST", "PUT", "PATCH", "DELETE") or is_ws:
        if "Origin" in request.headers:
            req_origin = origin_of(request.headers.get("Origin"), require_origin_only=True)
            if not HUB_ORIGIN or req_origin != HUB_ORIGIN:
                return error(403, "Forbidden (origin mismatch).")
        else:
            ref_origin = origin_of(request.headers.get("Referer"))
            if not HUB_ORIGIN or ref_origin != HUB_ORIGIN:
                return error(403, "Forbidden (missing origin).")
    return await handler(request)


def error(status, message):
    return web.json_response({"error": message}, status=status)


def prefix(request):
    """Path the hub is mounted at ("/hub/" behind nginx)."""
    value = request.headers.get("X-Forwarded-Prefix", "/")
    return value if value.startswith("/") and value.endswith("/") else "/"


def client_ip(request):
    return request.headers.get("X-Real-IP") or request.remote or "?"


async def read_json(request):
    try:
        data = await request.json()
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def parse_capabilities(raw):
    if not raw:
        return list(DEFAULT_CAPABILITIES)
    try:
        caps = json.loads(raw)
        if isinstance(caps, list) and caps and all(isinstance(c, str) for c in caps):
            return caps
    except (ValueError, TypeError):
        pass
    return list(DEFAULT_CAPABILITIES)


CHAIN_FIELDS = {
    "audit_log": ("user_id", "actor_type", "actor_name", "server_id", "server_name", "action",
                  "target", "status", "client_ip", "created"),
    "activity": ("user_id", "key_name", "server_id", "server_name", "tool", "summary", "status", "created"),
}


def _chain_row_hash(table, values, prev):
    payload = json.dumps([table, prev, [values[f] for f in CHAIN_FIELDS[table]]],
                         separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _chain_insert(table, values):
    """Append a row whose row_hash covers its fields and the previous row's hash, so a
    changed or deleted row breaks the chain (checked by /api/audit/verify)."""
    prev = _chain_last.get(table)
    if prev is None:
        row = db.execute(f"SELECT row_hash FROM {table} WHERE row_hash IS NOT NULL "
                         "ORDER BY id DESC LIMIT 1").fetchone()
        prev = row["row_hash"] if row else "0" * 64
    row_hash = _chain_row_hash(table, values, prev)
    cols = list(CHAIN_FIELDS[table]) + ["prev_hash", "row_hash"]
    db.execute(f"INSERT INTO {table}({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
               [values[f] for f in CHAIN_FIELDS[table]] + [prev, row_hash])
    _chain_last[table] = row_hash


def verify_chain(table):
    prev = None
    checked = 0
    for row in db.execute(f"SELECT * FROM {table} WHERE row_hash IS NOT NULL ORDER BY id"):
        values = {f: row[f] for f in CHAIN_FIELDS[table]}
        if prev is not None and row["prev_hash"] != prev:
            return {"ok": False, "checked": checked, "row_id": row["id"],
                    "error": f"a row before #{row['id']} was deleted or changed"}
        if _chain_row_hash(table, values, row["prev_hash"]) != row["row_hash"]:
            return {"ok": False, "checked": checked, "row_id": row["id"],
                    "error": f"row #{row['id']} was modified after it was written"}
        prev = row["row_hash"]
        checked += 1
    return {"ok": True, "checked": checked}


def log_audit(user_id, actor_type, actor_name, server, action, target="", status="ok", ip=""):
    _chain_insert("audit_log", {
        "user_id": user_id,
        "actor_type": actor_type,
        "actor_name": (actor_name or "")[:120],
        "server_id": server["id"] if server else None,
        "server_name": server["name"] if server else None,
        "action": action[:80],
        "target": (target or "")[:300],
        "status": str(status)[:80],
        "client_ip": (ip or "")[:80],
        "created": now(),
    })


def current_user(request):
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    row = db.execute(
        "SELECT users.id, users.email, sessions.token AS session_token, "
        "COALESCE(sessions.reauth_until, 0) AS reauth_until, COALESCE(sessions.last_seen, 0) AS last_seen "
        "FROM sessions JOIN users ON users.id = sessions.user_id "
        "WHERE sessions.token = ? AND sessions.expires > ?", (sha(token), now())).fetchone()
    if row and now() - float(row["last_seen"] or 0) > 60:
        db.execute("UPDATE sessions SET last_seen = ? WHERE token = ?", (now(), row["session_token"]))
    return row


def owned_server(user, sid):
    return db.execute("SELECT * FROM servers WHERE id = ? AND owner_id = ?",
                      (sid, user["id"])).fetchone()


def normalize_code(code):
    return "".join(ch for ch in str(code).upper() if ch in CODE_ALPHABET)


def show_code(code):
    return f"{code[:3]}-{code[3:]}"


# --------------------------------------------------------------------------- accounts

def start_session(request, user_id):
    token = secrets.token_urlsafe(32)
    db.execute("INSERT INTO sessions(token, user_id, expires, reauth_until, created, ip, user_agent, last_seen) "
               "VALUES (?, ?, ?, 0, ?, ?, ?, ?)",
               (sha(token), user_id, now() + SESSION_DAYS * 86400, now(), client_ip(request)[:80],
                request.headers.get("User-Agent", "")[:300], now()))
    response = web.json_response({"ok": True})
    secure = request.headers.get("X-Forwarded-Proto") == "https" or request.secure
    response.set_cookie(SESSION_COOKIE, token, httponly=True, secure=secure, samesite="Strict",
                        path=prefix(request), max_age=SESSION_DAYS * 86400)
    return response


async def signup(request):
    ip = client_ip(request)
    if login_limiter.blocked(ip):
        return error(429, "Too many tries. Wait 10 minutes.")
    data = await read_json(request)
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))
    if "@" not in email or "." not in email.split("@")[-1] or len(email) > 200:
        return error(400, "Enter a valid email address.")
    if len(password) < 8:
        return error(400, "Use a password of at least 8 characters.")
    stored = await asyncio.get_running_loop().run_in_executor(None, hash_password, password)
    try:
        cursor = db.execute("INSERT INTO users(email, pw, created) VALUES (?, ?, ?)",
                            (email, stored, now()))
    except sqlite3.IntegrityError:
        login_limiter.fail(ip)
        return error(409, "An account with this email already exists. Log in instead.")
    print(f"account: created for user {cursor.lastrowid}", flush=True)
    return start_session(request, cursor.lastrowid)


async def login(request):
    ip = client_ip(request)
    if login_limiter.blocked(ip):
        return error(429, "Too many wrong tries. Wait 10 minutes.")
    data = await read_json(request)
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))
    user = db.execute("SELECT id, pw FROM users WHERE email = ?", (email,)).fetchone()
    stored = user["pw"] if user else hash_password("x")  # same work either way
    ok = await asyncio.get_running_loop().run_in_executor(None, password_matches, password, stored)
    if not (user and ok):
        login_limiter.fail(ip)
        if user:
            log_audit(user["id"], "human", email, None, "login", "", "failed", ip)
        return error(401, "Wrong email or password.")
    second = check_second_factor(user["id"], data.get("code"))
    if second == "required":
        return web.json_response({"error": "totp_required",
                                  "message": "Enter the 6-digit code from your authenticator app."}, status=401)
    if second == "bad":
        login_limiter.fail(ip)
        log_audit(user["id"], "human", email, None, "login", "2fa", "failed", ip)
        return web.json_response({"error": "totp_invalid", "message": "That code is not right. Try the newest code."},
                                 status=401)
    log_audit(user["id"], "human", email, None, "login", "2fa" if second == "ok" else "", "ok", ip)
    return start_session(request, user["id"])


async def logout(request):
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        db.execute("DELETE FROM sessions WHERE token = ?", (sha(token),))
    response = web.json_response({"ok": True})
    response.del_cookie(SESSION_COOKIE, path=prefix(request))
    return response


async def me(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    until = float(user["reauth_until"] or 0)
    twofa = db.execute("SELECT COALESCE(totp_enabled, 0) AS on_, COALESCE(recovery_codes, '') AS rc "
                       "FROM users WHERE id = ?", (user["id"],)).fetchone()
    return web.json_response({
        "email": user["email"],
        "reauth_until": until,
        "reauth_active": until > now(),
        "twofa": bool(twofa["on_"]),
        "recovery_left": len([c for c in (twofa["rc"] or "").split(",") if c]),
    })


async def reauth(request):
    """Step-up password verification unlocking root terminal for REAUTH_SECONDS (15 min)."""
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    ip = client_ip(request)
    if login_limiter.blocked(ip):
        return error(429, "Too many wrong tries. Wait 10 minutes.")
    data = await read_json(request)
    password = str(data.get("password", ""))
    row = db.execute("SELECT pw FROM users WHERE id = ?", (user["id"],)).fetchone()
    ok = bool(row) and await asyncio.get_running_loop().run_in_executor(
        None, password_matches, password, row["pw"])
    if not ok:
        login_limiter.fail(ip)
        log_audit(user["id"], "human", user["email"], None, "reauth", "root", "failed", ip)
        return error(401, "Wrong password.")
    second = check_second_factor(user["id"], data.get("code"))
    if second in ("required", "bad"):
        if second == "bad":
            login_limiter.fail(ip)
        return web.json_response({"error": "totp_required" if second == "required" else "totp_invalid",
                                  "message": "Also enter the 6-digit code from your authenticator app."}, status=401)
    until = now() + REAUTH_SECONDS
    db.execute("UPDATE sessions SET reauth_until = ? WHERE token = ?",
               (until, user["session_token"]))
    log_audit(user["id"], "human", user["email"], None, "reauth", "root", "ok", ip)
    return web.json_response({"ok": True, "reauth_until": until, "expires_in": REAUTH_SECONDS})


# --------------------------------------------------------------------------- two-factor (TOTP, RFC 6238) & sessions

TOTP_STEP = 30
TOTP_ISSUER = os.environ.get("TOTP_ISSUER", "MyServers")


def totp_code(secret_b32, step):
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1000000:06d}"


def totp_match(secret_b32, code, last_step):
    """Step that matched (window ±1, newer than last_step to stop replay), or None."""
    code = re.sub(r"\s", "", str(code or ""))
    if not re.fullmatch(r"\d{6}", code):
        return None
    cur = int(time.time() // TOTP_STEP)
    for step in (cur - 1, cur, cur + 1):
        if step > int(last_step or 0) and hmac.compare_digest(totp_code(secret_b32, step), code):
            return step
    return None


def _recovery_hash(code):
    return sha("recovery:" + re.sub(r"[^a-z0-9]", "", str(code).lower()))


def check_second_factor(user_id, code):
    """'off' (2FA not on), 'ok', 'required' (no code given) or 'bad'."""
    row = db.execute("SELECT totp_secret, COALESCE(totp_enabled, 0) AS en, COALESCE(totp_last_step, 0) AS last, "
                     "COALESCE(recovery_codes, '') AS rc FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row or not row["en"]:
        return "off"
    if not str(code or "").strip():
        return "required"
    step = totp_match(row["totp_secret"], code, row["last"])
    if step is not None:
        db.execute("UPDATE users SET totp_last_step = ? WHERE id = ?", (step, user_id))
        return "ok"
    hashes = [h for h in row["rc"].split(",") if h]
    hc = _recovery_hash(code)
    if hc in hashes:
        hashes.remove(hc)
        db.execute("UPDATE users SET recovery_codes = ? WHERE id = ?", (",".join(hashes), user_id))
        return "ok"
    return "bad"


async def _password_ok(user_id, password):
    row = db.execute("SELECT pw FROM users WHERE id = ?", (user_id,)).fetchone()
    return bool(row) and await asyncio.get_running_loop().run_in_executor(None, password_matches, str(password or ""), row["pw"])


async def twofa_setup(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    data = await read_json(request)
    if not await _password_ok(user["id"], data.get("password")):
        login_limiter.fail(client_ip(request))
        return error(401, "Wrong password.")
    row = db.execute("SELECT COALESCE(totp_enabled, 0) AS en FROM users WHERE id = ?", (user["id"],)).fetchone()
    if row["en"]:
        return error(409, "Two-step login is already on.")
    secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
    db.execute("UPDATE users SET totp_secret = ?, totp_last_step = 0 WHERE id = ?", (secret, user["id"]))
    label = quote(f"{TOTP_ISSUER}:{user['email']}")
    uri = f"otpauth://totp/{label}?secret={secret}&issuer={quote(TOTP_ISSUER)}&algorithm=SHA1&digits=6&period=30"
    return web.json_response({"secret": " ".join(secret[i:i + 4] for i in range(0, len(secret), 4)), "uri": uri})


async def twofa_enable(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    data = await read_json(request)
    row = db.execute("SELECT totp_secret, COALESCE(totp_enabled, 0) AS en FROM users WHERE id = ?", (user["id"],)).fetchone()
    if row["en"]:
        return error(409, "Two-step login is already on.")
    if not row["totp_secret"]:
        return error(400, "Start setup first.")
    step = totp_match(row["totp_secret"], data.get("code"), 0)
    if step is None:
        return error(400, "That code does not match. Check the time on your phone and use the newest code.")
    codes = ["-".join(secrets.token_hex(2) for _ in range(3)) for _ in range(10)]
    db.execute("UPDATE users SET totp_enabled = 1, totp_last_step = ?, recovery_codes = ? WHERE id = ?",
               (step, ",".join(_recovery_hash(c) for c in codes), user["id"]))
    log_audit(user["id"], "human", user["email"], None, "2fa.enable", "", "ok", client_ip(request))
    return web.json_response({"ok": True, "recovery_codes": codes})


async def twofa_disable(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    data = await read_json(request)
    if not await _password_ok(user["id"], data.get("password")):
        login_limiter.fail(client_ip(request))
        return error(401, "Wrong password.")
    if check_second_factor(user["id"], data.get("code")) != "ok":
        return error(401, "Enter a current code (or a recovery code) to turn this off.")
    db.execute("UPDATE users SET totp_enabled = 0, totp_secret = '', recovery_codes = '', totp_last_step = 0 "
               "WHERE id = ?", (user["id"],))
    log_audit(user["id"], "human", user["email"], None, "2fa.disable", "", "ok", client_ip(request))
    return web.json_response({"ok": True})


def _session_id(token_hash):
    return token_hash[:12]


async def list_sessions(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    rows = db.execute("SELECT token, created, ip, user_agent, last_seen, expires FROM sessions "
                      "WHERE user_id = ? AND expires > ? ORDER BY COALESCE(last_seen, 0) DESC",
                      (user["id"], now())).fetchall()
    return web.json_response([{
        "id": _session_id(r["token"]), "current": r["token"] == user["session_token"],
        "created": r["created"], "last_seen": r["last_seen"], "ip": r["ip"] or "",
        "user_agent": r["user_agent"] or "", "expires": r["expires"],
    } for r in rows])


async def revoke_session(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    sid = request.match_info["sid"]
    if sid == "others":
        cur = db.execute("DELETE FROM sessions WHERE user_id = ? AND token != ?", (user["id"], user["session_token"]))
    else:
        if not re.fullmatch(r"[0-9a-f]{12}", sid):
            return error(400, "Bad session id.")
        cur = db.execute("DELETE FROM sessions WHERE user_id = ? AND substr(token, 1, 12) = ? AND token != ?",
                         (user["id"], sid, user["session_token"]))
    log_audit(user["id"], "human", user["email"], None, "session.revoke", sid, "ok", client_ip(request))
    return web.json_response({"ok": True, "revoked": cur.rowcount})


# --------------------------------------------------------------------------- servers

def read_host_bundle_meta():
    meta_path = BUNDLE_DIR / "host-agent.json"
    try:
        st = meta_path.stat()
    except OSError:
        return None
    sig = (st.st_mtime_ns, st.st_size)
    if _bundle_meta_cache["sig"] == sig:
        return _bundle_meta_cache["data"]
    try:
        data = json.loads(meta_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("version"):
            _bundle_meta_cache["sig"] = sig
            _bundle_meta_cache["data"] = data
            return data
    except (OSError, ValueError):
        pass
    return None


async def list_servers(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    rows = db.execute(
        "SELECT id, name, created, last_seen, capabilities, os_info, hostname, linked_desktop_id, agent_version "
        "FROM servers WHERE owner_id = ? ORDER BY created", (user["id"],)).fetchall()
    meta = read_host_bundle_meta()
    latest_ver = str((meta or {}).get("version") or "")
    alert_counts = {
        a["server_id"]: (a["n"], a["crit"]) for a in db.execute(
            "SELECT server_id, COUNT(*) AS n, SUM(severity = 'critical') AS crit FROM alerts "
            "WHERE user_id = ? AND state = 'firing' GROUP BY server_id", (user["id"],)).fetchall()
    }
    out = []
    for r in rows:
        caps = parse_capabilities(r["capabilities"])
        is_host = "host" in caps
        ver = r["agent_version"] or ""
        out.append({
            "id": r["id"],
            "name": r["name"],
            "online": r["id"] in agents,
            "last_seen": r["last_seen"],
            "capabilities": caps,
            "os": r["os_info"] or "",
            "hostname": r["hostname"] or "",
            "linked_desktop_id": r["linked_desktop_id"],
            "version": ver,
            "latest_version": latest_ver if is_host else "",
            "update_available": bool(is_host and ver and latest_ver and ver != latest_ver),
            "alerts": alert_counts.get(r["id"], (0, 0))[0],
            "alerts_critical": int(alert_counts.get(r["id"], (0, 0))[1] or 0),
        })
    return web.json_response(out)


async def list_server_badges(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    rows = db.execute(
        "SELECT id, capabilities FROM servers WHERE owner_id = ?", (user["id"],)
    ).fetchall()
    targets = [
        r["id"] for r in rows
        if r["id"] in agents and "host" in parse_capabilities(r["capabilities"])
    ]
    if not targets:
        return web.json_response({})

    async def _fetch_one(sid):
        try:
            data = await asyncio.wait_for(agent_json(sid, "GET", "/api/ai/health-summary"), timeout=4)
            return sid, {
                "disk_max_pct": data.get("disk_max_pct", 0),
                "disk_warn": bool(data.get("disk_warn")),
                "disk_crit": bool(data.get("disk_crit")),
                "cert_min_days": data.get("cert_min_days"),
                "cert_warn": bool(data.get("cert_warn")),
            }
        except Exception:  # noqa: BLE001
            return sid, None

    results = await asyncio.gather(*[_fetch_one(sid) for sid in targets])
    return web.json_response({sid: info for sid, info in results if info is not None})


async def new_code(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    db.execute("DELETE FROM codes WHERE expires < ?", (now() - 86400,))
    while True:
        code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(6))
        try:
            db.execute("INSERT INTO codes VALUES (?, ?, ?, NULL)",
                       (code, user["id"], now() + CODE_MINUTES * 60))
            break
        except sqlite3.IntegrityError:
            continue
    shown = show_code(code)
    return web.json_response({
        "code": shown, "expires_in": CODE_MINUTES * 60,
        "command": f"curl -fsSL {PUBLIC_URL}install.sh | sudo sh -s -- {shown}",
    })


async def code_status(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    row = db.execute("SELECT * FROM codes WHERE code = ? AND user_id = ?",
                     (normalize_code(request.match_info["code"]), user["id"])).fetchone()
    if not row:
        return error(404, "Unknown code.")
    return web.json_response({"server_id": row["server_id"],
                              "expired": row["server_id"] is None and row["expires"] < now()})


async def rename_server(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    sid = request.match_info["sid"]
    server = owned_server(user, sid)
    if not server:
        return error(404, "No such server.")
    name = " ".join(str((await read_json(request)).get("name", "")).split())[:60]
    if not name:
        return error(400, "Enter a name.")
    db.execute("UPDATE servers SET name = ? WHERE id = ?", (name, sid))
    log_audit(user["id"], "human", user["email"], server, "server.rename", name, "ok",
              client_ip(request))
    return web.json_response({"ok": True})


async def remove_server(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    sid = request.match_info["sid"]
    server = owned_server(user, sid)
    if not server:
        return error(404, "No such server.")
    db.execute("UPDATE servers SET linked_desktop_id = NULL WHERE linked_desktop_id = ?", (sid,))
    db.execute("DELETE FROM servers WHERE id = ?", (sid,))
    control = agents.pop(sid, None)
    if control is not None:
        try:
            await control.send_json({"op": "unlinked"})
        except (ConnectionResetError, RuntimeError):
            pass
        await control.close()
    log_audit(user["id"], "human", user["email"], server, "server.remove", sid, "ok",
              client_ip(request))
    print(f"server {sid}: removed from its account", flush=True)
    return web.json_response({"ok": True})


async def link_server(request):
    """Combine a Host server card with one of the user's Desktop servers (or unlink it)."""
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    sid = request.match_info["sid"]
    server = owned_server(user, sid)
    if not server:
        return error(404, "No such server.")
    if "host" not in parse_capabilities(server["capabilities"]):
        return error(400, "Only a Host server can be combined with a Desktop server.")
    data = await read_json(request)
    desktop_id = str(data.get("desktop_id") or "").strip()
    if not desktop_id:
        prev = server["linked_desktop_id"] or ""
        db.execute("UPDATE servers SET linked_desktop_id = NULL WHERE id = ?", (sid,))
        log_audit(user["id"], "human", user["email"], server, "server.unlink", prev, "ok",
                  client_ip(request))
        return web.json_response({"ok": True, "linked_desktop_id": None})
    if desktop_id == sid:
        return error(400, "Cannot combine a server with itself.")
    desktop = owned_server(user, desktop_id)
    if not desktop:
        return error(404, "Desktop server not found.")
    dcaps = parse_capabilities(desktop["capabilities"])
    if "desktop" not in dcaps or "host" in dcaps:
        return error(400, "Choose one of your Desktop servers.")
    other = db.execute(
        "SELECT id, name FROM servers WHERE owner_id = ? AND linked_desktop_id = ? AND id != ?",
        (user["id"], desktop_id, sid),
    ).fetchone()
    if other:
        return error(409, f"That desktop is already combined with {other['name']}.")
    db.execute("UPDATE servers SET linked_desktop_id = ? WHERE id = ?", (desktop_id, sid))
    log_audit(user["id"], "human", user["email"], server, "server.link", desktop_id, "ok",
              client_ip(request))
    return web.json_response({"ok": True, "linked_desktop_id": desktop_id})


async def open_port(request):
    """Create a 60 s one-time ticket to open a forwarded port on the isolated port origin."""
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    sid = request.match_info["sid"]
    server = owned_server(user, sid)
    if not server:
        return error(404, "No such server.")
    if float(user["reauth_until"] or 0) <= now():
        return web.json_response({
            "error": "reauth_required",
            "message": "Re-enter your hub password to open forwarded ports.",
        }, status=403)
    if "host" not in parse_capabilities(server["capabilities"]):
        return error(400, "Port forwarding requires a Host server.")
    raw_port = request.match_info["port"]
    if not raw_port.isdigit():
        return error(400, "Invalid port.")
    port = int(raw_port)
    if port < 1 or port > 65535:
        return error(400, "Port must be between 1 and 65535.")
    ip = client_ip(request)
    if port in DENIED_PORTS:
        log_audit(user["id"], "human", user["email"], server, "port.open", f"port {port}", "denied", ip)
        return error(403, f"Port {port} is blocked from forwarding.")
    if sid not in agents:
        return error(503, "This server is offline.")
    rate_key = f"{user['id']}:{ip}"
    if port_ticket_limiter.blocked(rate_key):
        return error(429, "Too many port open requests. Wait a minute.")
    port_ticket_limiter.fail(rate_key)

    tnow = now()
    for k in [k for k, v in port_tickets.items() if v["expires"] <= tnow]:
        port_tickets.pop(k, None)
    ticket = secrets.token_urlsafe(32)
    port_tickets[ticket] = {
        "user_id": user["id"],
        "email": user["email"],
        "sid": sid,
        "port": port,
        "expires": tnow + PORT_TICKET_SECONDS,
    }
    log_audit(user["id"], "human", user["email"], server, "port.open", f"port {port}", "ok", ip)
    return web.json_response({
        "url": f"{PORT_PUBLIC_URL}/__ms/enter?t={ticket}",
        "port": port,
        "expires_in": PORT_TICKET_SECONDS,
    })


# --------------------------------------------------------------------------- server agents

async def agent_claim(request):
    """The install line on a server trades the one-time code for the server's own ID and
    secret. The code then belongs to that server and can never be used again."""
    ip = client_ip(request)
    if claim_limiter.blocked(ip):
        return error(429, "Too many wrong codes. Wait 10 minutes.")
    data = await read_json(request)
    code = normalize_code(data.get("code", ""))
    row = db.execute("SELECT * FROM codes WHERE code = ? AND server_id IS NULL AND expires > ?",
                     (code, now())).fetchone()
    if not row:
        claim_limiter.fail(ip)
        return error(400, "This code is wrong, already used or expired. "
                          "Get a new one in the app (Add server).")
    count = db.execute("SELECT COUNT(*) FROM servers WHERE owner_id = ?",
                       (row["user_id"],)).fetchone()[0]
    caps = data.get("capabilities")
    caps_json = json.dumps(caps) if isinstance(caps, list) and caps else json.dumps(DEFAULT_CAPABILITIES)
    is_host = isinstance(caps, list) and "host" in caps
    ver = str(data.get("version", ""))[:60]
    sid, secret = secrets.token_hex(5), secrets.token_urlsafe(32)
    name = f"Server {count + 1}" + (" (Host)" if is_host else "")
    db.execute(
        "INSERT INTO servers(id, owner_id, name, secret, created, last_seen, capabilities, agent_version) "
        "VALUES (?, ?, ?, ?, ?, NULL, ?, ?)",
        (sid, row["user_id"], name, sha(secret), now(), caps_json, ver),
    )
    db.execute("UPDATE codes SET server_id = ? WHERE code = ?", (sid, code))
    print(f"server {sid}: linked to user {row['user_id']}", flush=True)
    return web.json_response({"server_id": sid, "secret": secret, "name": name})


def agent_from_request(request):
    """Server id if the request carries that server's secret, else None."""
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer ") or "." not in auth:
        return None
    sid, secret = auth[7:].split(".", 1)
    row = db.execute("SELECT secret FROM servers WHERE id = ?", (sid,)).fetchone()
    if row and secrets.compare_digest(row["secret"], sha(secret)):
        return sid
    return None


async def agent_control(request):
    sid = agent_from_request(request)
    if sid is None:
        return error(401, "Unknown server.")
    pending_timer = offline_timers.pop(sid, None)
    if pending_timer is not None:
        pending_timer.cancel()
    ws = web.WebSocketResponse(heartbeat=25)
    await ws.prepare(request)
    old = agents.get(sid)
    agents[sid] = ws
    if old is not None:
        await old.close()
    db.execute("UPDATE servers SET last_seen = ? WHERE id = ?", (now(), sid))
    print(f"server {sid}: online", flush=True)
    asyncio.create_task(_resolve_offline_alert(sid))
    try:
        async for msg in ws:
            if msg.type != WSMsgType.TEXT:
                continue
            try:
                data = json.loads(msg.data)
            except ValueError:
                continue
            if isinstance(data, dict) and data.get("op") in ("alert", "alerts_sync"):
                try:
                    await handle_agent_alert(sid, data)
                except Exception as problem:  # noqa: BLE001 - one bad message must not drop the link
                    print(f"server {sid}: alert message ignored ({type(problem).__name__})", flush=True)
                continue
            if isinstance(data, dict) and data.get("op") == "hello":
                caps = data.get("capabilities")
                if isinstance(caps, list) and caps and all(isinstance(c, str) for c in caps):
                    db.execute(
                        "UPDATE servers SET capabilities = ?, os_info = ?, hostname = ?, agent_version = ? WHERE id = ?",
                        (json.dumps(caps), str(data.get("os", ""))[:120],
                         str(data.get("hostname", ""))[:120], str(data.get("version", ""))[:60], sid),
                    )
    finally:
        if agents.get(sid) is ws:
            del agents[sid]
            db.execute("UPDATE servers SET last_seen = ? WHERE id = ?", (now(), sid))
            print(f"server {sid}: offline", flush=True)
            old_t = offline_timers.pop(sid, None)
            if old_t is not None:
                old_t.cancel()
            offline_timers[sid] = asyncio.create_task(_offline_notify_after(sid))
    return ws


async def agent_stream(request):
    """A server's connector answering one forwarded request: hands this WebSocket to the
    waiting browser request and stays open until that request is finished."""
    sid = agent_from_request(request)
    entry = pending.get(request.match_info["rid"])
    if sid is None or entry is None or entry["sid"] != sid or entry["fut"].done():
        return error(404, "No such request.")
    ws = web.WebSocketResponse(max_msg_size=MAX_MSG)
    await ws.prepare(request)
    finished = asyncio.get_running_loop().create_future()
    entry["fut"].set_result((ws, finished))
    await finished
    return ws


async def open_stream(sid):
    control = agents.get(sid)
    if control is None:
        return None
    rid = secrets.token_urlsafe(12)
    fut = asyncio.get_running_loop().create_future()
    pending[rid] = {"sid": sid, "fut": fut}
    try:
        await control.send_json({"op": "open", "id": rid})
        return await asyncio.wait_for(fut, 10)
    except (asyncio.TimeoutError, ConnectionResetError, RuntimeError):
        return None
    finally:
        pending.pop(rid, None)


# --------------------------------------------------------------------------- opening a server

OFFLINE_PAGE = """<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Server offline</title><body style="background:#111418;color:#e8ecf1;font:16px system-ui;
display:grid;place-items:center;height:100vh;margin:0;text-align:center"><div>
<h2>This server is offline</h2><p style="color:#9aa5b1">It may be turned off or have lost its
internet connection.<br>It reconnects by itself when it is back.</p>
<p><a style="color:#8fb6ff" href="{back}">Back to your servers</a></p></div>"""


async def add_slash(request):
    raise web.HTTPFound(prefix(request) + f"s/{request.match_info['sid']}/")


def classify_proxy_audit(method, tail, query):
    clean = "/" + tail.strip("/")
    target = query.get("path", "") or clean
    if clean == "/api/term/sessions" and method == "POST":
        return "term.create", target
    if clean.startswith("/api/term/sessions/") and method == "DELETE":
        return "term.delete", clean.rsplit("/", 1)[-1]
    if clean.startswith("/api/term/") and clean.endswith("/ws"):
        return "term.attach", clean.split("/")[3] if len(clean.split("/")) > 3 else clean
    if clean == "/api/fs/mkdir" and method == "POST":
        return "fs.mkdir", target
    if clean == "/api/fs/rename" and method == "POST":
        return "fs.rename", target
    if clean == "/api/fs/copy" and method == "POST":
        return "fs.copy", query.get("path", "") or query.get("dst", "") or clean
    if clean == "/api/fs/chmod" and method == "POST":
        return "fs.chmod", target
    if clean == "/api/fs/chown" and method == "POST":
        return "fs.chown", target
    if clean == "/api/fs/delete" and method == "POST":
        return "fs.delete", target
    if clean == "/api/fs/write" and method == "PUT":
        return "fs.write", target
    if clean == "/api/fs/upload/init" and method == "POST":
        return "fs.upload.init", target
    if clean.startswith("/api/fs/upload/") and clean.endswith("/finish") and method == "POST":
        return "fs.upload.finish", clean
    if clean == "/api/fs/download" and method == "GET":
        return "fs.download", target
    if clean == "/api/fs/archive" and method == "GET":
        return "fs.archive", query.get("path", "") or query.get("paths", "") or clean
    parts = clean.split("/")
    if len(parts) == 6 and parts[:4] == ["", "api", "sys", "services"] and method == "POST":
        unit = parts[4]
        act = (query.get("action", "") if parts[5] == "action" else parts[5]).strip().lower()
        if act in ("start", "stop", "restart", "reload", "enable", "disable"):
            return f"service.{act}", unit
        return "service.action", unit
    if len(parts) == 6 and parts[:4] == ["", "api", "sys", "processes"] and parts[5] == "signal" and method == "POST":
        pid = parts[4]
        sig = query.get("signal", "").strip().upper()
        return "process.signal", (f"{pid} ({sig})" if sig else pid)
    if len(parts) == 6 and parts[:4] == ["", "api", "sys", "docker"] and method == "POST":
        name = parts[4]
        act = (query.get("action", "") if parts[5] == "action" else parts[5]).strip().lower()
        if act == "rm":
            act = "remove"
        if act in ("start", "stop", "restart", "remove"):
            return f"docker.{act}", name
        return "docker.action", name
    if clean == "/api/sys/health/config/apply" and method == "POST":
        return "config.apply", query.get("path", "") or clean
    if clean == "/api/sys/health/config/restore" and method == "POST":
        return "config.restore", query.get("path", "") or clean
    if clean == "/api/sys/health/app-restart" and method == "POST":
        return "app.restart", query.get("target", "") or clean
    if clean == "/api/sys/health/cleanup/run" and method == "POST":
        return "cleanup.run", query.get("categories", "") or clean
    if clean == "/api/sys/health/cert/renew" and method == "POST":
        act = "cert.renew_dry_run" if query.get("dry_run") == "1" else "cert.renew"
        return act, query.get("cert_name", "") or clean
    if clean == "/api/sys/health/firewall/block" and method == "POST":
        return "firewall.block", query.get("ip", "") or clean
    if clean == "/api/sys/health/firewall/unblock" and method == "POST":
        return "firewall.unblock", query.get("ip", "") or clean
    if clean == "/api/sys/health/snapshot" and method == "GET":
        return "snapshot.view", query.get("unit", "") or clean
    return None, ""


async def proxy(request):
    user = current_user(request)
    if not user:
        if request.method == "GET" and "text/html" in request.headers.get("Accept", ""):
            raise web.HTTPFound(prefix(request))
        return error(401, "Not signed in.")
    sid = request.match_info["sid"]
    server = owned_server(user, sid)
    if not server:
        return error(404, "No such server.")
    tail = request.match_info["tail"]
    clean = "/" + tail.lstrip("/")
    if clean == "/_port" or clean.startswith("/_port/"):
        return error(403, "Forbidden.")
    opened = await open_stream(sid)
    if opened is None:
        if request.method == "GET" and "text/html" in request.headers.get("Accept", ""):
            return web.Response(text=OFFLINE_PAGE.format(back=prefix(request)),
                                content_type="text/html", status=503)
        return error(503, "This server is offline.")
    stream, finished = opened
    path = "/" + tail
    if request.query_string:
        path += "?" + request.query_string
    reauth_active = float(user["reauth_until"] or 0) > now()
    ip = client_ip(request)
    headers = {
        k: v for k, v in request.headers.items()
        if k.lower() not in REQUEST_DROP and not k.lower().startswith("x-hub-")
    }
    headers.update({
        "X-Forwarded-Prefix": prefix(request) + f"s/{sid}/",
        "X-Forwarded-Proto": request.headers.get("X-Forwarded-Proto", request.scheme),
        "X-Real-IP": ip,
        "X-Hub-User": str(user["id"]),
        "X-Hub-Role": "owner",
        "X-Hub-Reauth": "1" if reauth_active else "0",
        # Seconds left on the unlock (relative, so host clock skew does not matter): the host
        # closes root terminals that were opened under it once it runs out (nightly review M4).
        "X-Hub-Reauth-Left": str(int(max(0.0, float(user["reauth_until"] or 0) - now()))) if reauth_active else "0",
        "X-Hub-Actor": "owner",
    })
    is_ws = request.headers.get("Upgrade", "").lower() == "websocket"
    audit_action, audit_target = classify_proxy_audit(request.method, tail, request.query)
    status_box = {"status": 200}
    try:
        await stream.send_json({"method": request.method, "path": path, "headers": headers,
                                "host": request.host, "ws": is_ws, "has_body": request.body_exists})
        if is_ws:
            resp = await pipe_websocket(request, stream)
            status_box["status"] = resp.status
            return resp
        return await pipe_http(request, stream, status_box)
    finally:
        if audit_action:
            log_audit(user["id"], "human", user["email"], server, audit_action,
                      audit_target, str(status_box["status"]), ip)
        if not finished.done():
            finished.set_result(None)


def filter_cookie_header(raw_cookie, drop_names):
    if not raw_cookie:
        return ""
    kept = []
    for part in raw_cookie.split(";"):
        piece = part.strip()
        if not piece or "=" not in piece:
            continue
        name = piece.split("=", 1)[0].strip().lower()
        if name not in drop_names:
            kept.append(piece)
    return "; ".join(kept)


def rewrite_port_location(value, port):
    try:
        parsed = urlparse(value)
    except ValueError:
        return value
    host = (parsed.hostname or "").lower()
    if (
        parsed.scheme.lower() in ("http", "https")
        and host in ("127.0.0.1", "localhost", "::1")
        and parsed.port == port
    ):
        path = parsed.path or "/"
        if not path.startswith("/"):
            path = "/" + path
        out = PORT_PUBLIC_URL + path
        if parsed.query:
            out += "?" + parsed.query
        if parsed.fragment:
            out += "#" + parsed.fragment
        return out
    return value


async def pipe_http(request, stream, status_box=None, port_mode=False, forward_port=None):
    if request.body_exists:
        async for chunk in request.content.iter_chunked(CHUNK):
            await stream.send_bytes(chunk)
    await stream.send_str('{"end":true}')
    msg = await stream.receive()
    if msg.type != WSMsgType.TEXT:
        if status_box is not None:
            status_box["status"] = 502
        return error(502, "The server did not answer.")
    head = json.loads(msg.data)
    if status_box is not None:
        status_box["status"] = head["status"]
    response = web.StreamResponse(status=head["status"])
    drop = PORT_RESPONSE_DROP if port_mode else RESPONSE_DROP
    for key, value in head["headers"]:
        kl = key.lower()
        if kl in drop:
            continue
        if port_mode:
            if kl == "set-cookie":
                cname = value.split("=", 1)[0].strip().lower()
                if cname in (SESSION_COOKIE, PORT_COOKIE):
                    continue
            elif kl == "location" and forward_port is not None:
                value = rewrite_port_location(value, forward_port)
        response.headers.add(key, value)
    await response.prepare(request)
    while True:
        msg = await stream.receive()
        if msg.type != WSMsgType.BINARY:
            break
        await response.write(msg.data)
    await response.write_eof()
    return response


async def pipe_websocket(request, stream):
    browser = web.WebSocketResponse(heartbeat=20, max_msg_size=MAX_MSG)
    await browser.prepare(request)

    async def pipe(source, target):
        async for msg in source:
            if msg.type == WSMsgType.TEXT:
                await target.send_str(msg.data)
            elif msg.type == WSMsgType.BINARY:
                await target.send_bytes(msg.data)

    tasks = [asyncio.ensure_future(pipe(browser, stream)),
             asyncio.ensure_future(pipe(stream, browser))]
    await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for task in tasks:
        task.cancel()
    await stream.close()
    await browser.close()
    return browser



# --------------------------------------------------------------------------- AI connector
# An AI (Claude Code, Cursor, ...) connects with an AI key the owner makes in the app, over
# MCP at /hub/mcp. No SSH key is ever handed out. Each key has a mode:
#   read - may look (health, files, screenshots) but never change anything
#   ask  - looking is free; every change waits for the owner's Allow in the app
#   full - may change things without asking (except protected actions on Host servers)
# Everything any AI does is written to the activity history.
# Pattern matching on commands is a speed bump, not a sandbox: a full key is trusted
# with root by the owner's choice.

KEY_MODES = {"read", "ask", "full"}
APPROVAL_WAIT = float(os.environ.get("APPROVAL_WAIT", "100"))  # seconds a change waits inline
APPROVAL_EXPIRE_SECONDS = int(os.environ.get("APPROVAL_EXPIRE_SECONDS", "86400"))  # 24 h
TRUST_MINUTES = 10         # "Allow for 10 min" skips asking for non-protected actions
ACTION_TOOLS = {
    "run_command", "shell_open", "command_input", "command_kill",
    "write_file", "manage_file", "service_control", "docker_control",
    "signal_process", "use_screen",
}
approval_waiters = {}      # approval_id -> asyncio.Future (only while inline MCP call waits)
trusted = {}               # (key id, server id) -> time until non-protected changes skip ask
_vapid_cache = None        # {"public_key": str, "pem_path": Path}

MCP_INSTRUCTIONS = (
    "Tools for the user's own servers. Call list_servers first to see each server's type "
    "(Host vs Desktop) and pass a server's name or id to the other tools. "
    "On Host servers: use shell_open for multi-step work that needs persistent cwd and exported "
    "env vars, passing the returned session_id to run_command; poll command_status when a long "
    "command returns status='running' and a job_id (and use command_input/command_kill if needed); "
    "read or write big/binary files in chunks with offset, max_bytes (<= 262144), and encoding='base64'. "
    "Protected actions (protected units/containers, sensitive paths/secrets, and high-risk command "
    "patterns) ALWAYS wait for owner approval even with a full key (command pattern matching is a "
    "speed bump, not a sandbox). If an approval waits longer than ~100 s, the tool returns "
    "waiting_approval with an approval_id; call approval_status(approval_id) later to get the "
    "result once the owner taps Allow. "
    "Good practice: start with ops_overview (alerts, backups, scheduled tasks, apps) or "
    "investigate_problem before changing anything; check recent_changes when something broke after a "
    "change; say what you will change and why before an action; prefer the smallest reversible fix; "
    "copy a config file before editing it and validate it (e.g. nginx -t) before reloading; verify the "
    "result afterwards (server_health, investigate_problem, or an HTTP check). Never print secrets."
)

SERVER_ARG = {"type": "string", "description": "Server name or id from list_servers"}
MCP_TOOLS = [
    {"name": "list_servers",
     "description": "List the user's servers, their type (Host/Desktop), linked desktop, and online status.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "approval_status",
     "description": "Check the status of a pending/approved/denied approval by approval_id and return its execution result once approved.",
     "inputSchema": {"type": "object", "properties": {
         "approval_id": {"type": "string", "description": "Approval ID returned when a tool timed out waiting for owner approval"}},
         "required": ["approval_id"]}},
    {"name": "server_health",
     "description": "CPU load, memory, disk space, uptime and the busiest processes.",
     "inputSchema": {"type": "object", "properties": {"server": SERVER_ARG},
                     "required": ["server"]}},
    {"name": "server_snapshot",
     "description": "Full diagnostic health snapshot for a Host server (CPU, RAM, disk, failed units, "
                    "restart loops, OOM events, PM2 status, non-running Docker containers, nginx -t, "
                    "redacted nginx error log and optional unit journal).",
     "inputSchema": {"type": "object", "properties": {
         "server": SERVER_ARG,
         "unit": {"type": "string", "description": "Optional systemd unit to include last 50 redacted journal lines"}},
         "required": ["server"]}},
    {"name": "server_metrics",
     "description": "History of CPU, memory, swap, disk, network, CPU steal and pressure (avg/max/last) "
                    "for the last N hours on a Host server, plus active alerts and website uptime checks.",
     "inputSchema": {"type": "object", "properties": {
         "server": SERVER_ARG,
         "hours": {"type": "integer", "minimum": 1, "maximum": 168, "default": 24}},
         "required": ["server"]}},
    {"name": "investigate_problem",
     "description": "Read-only failure investigation ('why did my app break?') on a Host server. Give a "
                    "website domain, systemd service, Docker container, PM2 app or port (or nothing for the "
                    "whole server). Returns verified evidence with sources and UTC times, one timeline, "
                    "ranked hypotheses with confidence and evidence gaps, and safe next actions. It never "
                    "changes anything; secrets are redacted.",
     "inputSchema": {"type": "object", "properties": {
         "server": SERVER_ARG,
         "target": {"type": "string", "description": "Domain, service, container, PM2 app or port; empty = whole server"},
         "symptom": {"type": "string", "description": "What the user sees, e.g. '502 error' or 'site slow'"},
         "window_minutes": {"type": "integer", "minimum": 5, "maximum": 1440, "default": 60}},
         "required": ["server"]}},
    {"name": "ops_overview",
     "description": "One read-only picture of a Host server's operations: active alerts, backup jobs (last "
                    "snapshot age, damaged snapshots), scheduled tasks (schedule, next run, last result, failing "
                    "streak and output tail of a failed run), apps launched with My Servers, pending safe "
                    "changes, and a needs_attention list. Start here for 'is everything OK?' questions.",
     "inputSchema": {"type": "object", "properties": {"server": SERVER_ARG}, "required": ["server"]}},
    {"name": "recent_changes",
     "description": "Tamper-evident change ledger of a Host server: every change made through My Servers "
                    "by people in the app or by AI keys, newest first.",
     "inputSchema": {"type": "object", "properties": {
         "server": SERVER_ARG,
         "hours": {"type": "integer", "minimum": 1, "maximum": 720, "default": 24},
         "limit": {"type": "integer", "minimum": 1, "maximum": 300, "default": 50}},
         "required": ["server"]}},
    {"name": "shell_open",
     "description": "Open a persistent bash shell session on a Host server (keeps cwd and exported env "
                    "between run_command calls; expires after 30 min idle; max 8 sessions).",
     "inputSchema": {"type": "object", "properties": {
         "server": SERVER_ARG,
         "user": {"type": "string", "default": "root", "description": "Login user (default: root)"},
         "cwd": {"type": "string", "description": "Optional starting working directory"}},
         "required": ["server"]}},
    {"name": "run_command",
     "description": "Run a shell command (bash) on the server. On Host servers, runs outside the agent "
                    "cgroup as a transient job; pass session_id to preserve cwd/env, and wait_seconds "
                    "(default 30, max 110) before returning job_id if still running. Protected/high-risk "
                    "commands always ask the owner even in full mode (pattern matching is a speed bump, not a sandbox).",
     "inputSchema": {"type": "object", "properties": {
         "server": SERVER_ARG,
         "command": {"type": "string"},
         "session_id": {"type": "string", "description": "Optional session_id from shell_open (Host only)"},
         "wait_seconds": {"type": "integer", "minimum": 0, "maximum": 110, "default": 30},
         "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 86400, "default": 60}},
         "required": ["server", "command"]}},
    {"name": "command_status",
     "description": "Poll a running or finished Host job by job_id (returns new output from byte offset, "
                    "status, exit_code), or list recent jobs if job_id is omitted.",
     "inputSchema": {"type": "object", "properties": {
         "server": SERVER_ARG,
         "job_id": {"type": "string", "description": "Job ID from run_command (omit to list jobs)"},
         "offset": {"type": "integer", "minimum": 0, "default": 0}},
         "required": ["server"]}},
    {"name": "command_input",
     "description": "Send stdin text (e.g. prompt answers, include \\n) to a running Host job.",
     "inputSchema": {"type": "object", "properties": {
         "server": SERVER_ARG,
         "job_id": {"type": "string"},
         "text": {"type": "string"}},
         "required": ["server", "job_id", "text"]}},
    {"name": "command_kill",
     "description": "Send a signal (TERM, KILL, INT, HUP) to a running Host job.",
     "inputSchema": {"type": "object", "properties": {
         "server": SERVER_ARG,
         "job_id": {"type": "string"},
         "signal": {"type": "string", "enum": ["TERM", "KILL", "INT", "HUP"], "default": "TERM"}},
         "required": ["server", "job_id"]}},
    {"name": "list_files", "description": "List a folder on the server (default: home).",
     "inputSchema": {"type": "object", "properties": {
         "server": SERVER_ARG, "path": {"type": "string", "default": "~"}},
         "required": ["server"]}},
    {"name": "read_file",
     "description": "Read a file on the server (read in chunks with offset and max_bytes <= 262144; "
                    "use encoding='base64' for binary files on Host servers). Reading sensitive/secret "
                    "files (.env, /etc/shadow, private keys, /etc/myservers/*, /root/.ssh/*) requires owner approval.",
     "inputSchema": {"type": "object", "properties": {
         "server": SERVER_ARG, "path": {"type": "string"},
         "offset": {"type": "integer", "minimum": 0, "default": 0},
         "max_bytes": {"type": "integer", "minimum": 1, "default": 200000},
         "encoding": {"type": "string", "enum": ["text", "base64"], "default": "text"}},
         "required": ["server", "path"]}},
    {"name": "write_file",
     "description": "Create, overwrite, append, or chunk-write a file. On Host servers supports "
                    "mode='overwrite'|'append'|'chunk', offset, and encoding='text'|'base64'. "
                    "Protected system paths always require owner approval.",
     "inputSchema": {"type": "object", "properties": {
         "server": SERVER_ARG, "path": {"type": "string"}, "content": {"type": "string"},
         "append": {"type": "boolean", "default": False},
         "mode": {"type": "string", "enum": ["overwrite", "append", "chunk"]},
         "offset": {"type": "integer", "minimum": 0, "default": 0},
         "encoding": {"type": "string", "enum": ["text", "base64"], "default": "text"}},
         "required": ["server", "path", "content"]}},
    {"name": "manage_file",
     "description": "Manage files/folders on a Host server: mkdir, move, copy, delete, chmod, chown. "
                    "Protected paths always require owner approval; deleting /etc/myservers or / is blocked.",
     "inputSchema": {"type": "object", "properties": {
         "server": SERVER_ARG,
         "op": {"type": "string", "enum": ["mkdir", "move", "copy", "delete", "chmod", "chown"]},
         "path": {"type": "string"},
         "dest": {"type": "string"},
         "mode": {"type": "string", "description": "Octal mode for chmod, e.g. '0755'"},
         "owner": {"type": "string", "description": "User or user:group for chown"},
         "group": {"type": "string"},
         "recursive": {"type": "boolean", "default": False},
         "overwrite": {"type": "boolean", "default": False}},
         "required": ["server", "op", "path"]}},
    {"name": "service_status",
     "description": "List systemd services and timers on a Host server, or inspect a single unit.",
     "inputSchema": {"type": "object", "properties": {
         "server": SERVER_ARG,
         "unit": {"type": "string", "description": "Optional specific systemd unit name"}},
         "required": ["server"]}},
    {"name": "service_logs",
     "description": "Get redacted recent journald logs for a systemd unit on a Host server.",
     "inputSchema": {"type": "object", "properties": {
         "server": SERVER_ARG,
         "unit": {"type": "string"},
         "lines": {"type": "integer", "minimum": 1, "maximum": 500, "default": 50}},
         "required": ["server", "unit"]}},
    {"name": "service_control",
     "description": "Control a systemd unit on a Host server (start, stop, restart, reload, enable, disable, mask, kill). "
                    "Stopping/restarting/disabling/masking/killing protected units always asks the owner.",
     "inputSchema": {"type": "object", "properties": {
         "server": SERVER_ARG,
         "unit": {"type": "string"},
         "action": {"type": "string", "enum": ["start", "stop", "restart", "reload", "enable", "disable", "mask", "kill"]}},
         "required": ["server", "unit", "action"]}},
    {"name": "docker_status",
     "description": "List Docker containers and live stats on a Host server.",
     "inputSchema": {"type": "object", "properties": {"server": SERVER_ARG},
                     "required": ["server"]}},
    {"name": "docker_control",
     "description": "Control a Docker container on a Host server (start, stop, restart, remove, kill). "
                    "Protected containers always ask the owner.",
     "inputSchema": {"type": "object", "properties": {
         "server": SERVER_ARG,
         "name": {"type": "string", "description": "Container name or ID"},
         "action": {"type": "string", "enum": ["start", "stop", "restart", "remove", "kill"]}},
         "required": ["server", "name", "action"]}},
    {"name": "list_ports",
     "description": "List listening TCP ports on loopback/all interfaces on a Host server.",
     "inputSchema": {"type": "object", "properties": {"server": SERVER_ARG},
                     "required": ["server"]}},
    {"name": "list_processes",
     "description": "List running processes on a Host server sorted by CPU or memory.",
     "inputSchema": {"type": "object", "properties": {
         "server": SERVER_ARG,
         "sort": {"type": "string", "enum": ["cpu", "mem"], "default": "cpu"}},
         "required": ["server"]}},
    {"name": "signal_process",
     "description": "Send a signal (TERM, KILL, HUP, INT) to a process on a Host server. "
                    "PID 1 is hard-blocked; processes inside protected units/containers always ask the owner.",
     "inputSchema": {"type": "object", "properties": {
         "server": SERVER_ARG,
         "pid": {"type": "integer", "minimum": 1},
         "signal": {"type": "string", "enum": ["TERM", "KILL", "HUP", "INT"], "default": "TERM"}},
         "required": ["server", "pid"]}},
    {"name": "screenshot", "description": "See the server's desktop screen (or linked Desktop for a Host server).",
     "inputSchema": {"type": "object", "properties": {"server": SERVER_ARG},
                     "required": ["server"]}},
    {"name": "use_screen",
     "description": "Use the server's desktop (or linked Desktop) like a person: a list of actions, then returns "
                    "a fresh screenshot. Action types: click {x, y, button: left|right|middle, "
                    "double}, move {x, y}, type {text}, key {keys: e.g. 'ctrl+l', 'Enter'}, "
                    "scroll {x, y, dy: positive = down}, wait {seconds}.",
     "inputSchema": {"type": "object", "properties": {
         "server": SERVER_ARG,
         "actions": {"type": "array", "items": {"type": "object"}, "minItems": 1}},
         "required": ["server", "actions"]}},
]

for _t in MCP_TOOLS:
    _ro = _t["name"] not in ACTION_TOOLS
    _t["annotations"] = {
        "title": _t["name"].replace("_", " ").capitalize(),
        "readOnlyHint": _ro,
        "destructiveHint": not _ro,
        "idempotentHint": _ro,
        "openWorldHint": False,
    }

# Guided workflows: MCP clients (e.g. Claude) show these as ready-made prompts / slash commands.
MCP_PROMPTS = {
    "daily_checkup": {
        "description": "Morning check of one server: problems first, then trends and recent changes.",
        "arguments": [{"name": "server", "description": "Server name or id", "required": True}],
        "text": ("Do a read-only daily check-up of my server '{server}'. 1) Call ops_overview and list everything in "
                 "needs_attention first. 2) Call server_metrics for 24 hours and point out anything unusual (sustained "
                 "high CPU/memory/disk, CPU steal, pressure). 3) Call recent_changes for 24 hours. Finish with a short "
                 "verdict (all good / watch / act now) and, for each issue, the single next step. Do not change anything."),
    },
    "diagnose_site": {
        "description": "Find out why a website, service or app is broken, with evidence, before touching anything.",
        "arguments": [{"name": "server", "description": "Server name or id", "required": True},
                      {"name": "target", "description": "Domain, service, container, PM2 app or port", "required": True},
                      {"name": "symptom", "description": "What you see, e.g. '502 error'", "required": False}],
        "text": ("My '{target}' on server '{server}' has a problem: {symptom}. Call investigate_problem with that target and "
                 "symptom. Explain the most likely cause in plain words with the evidence that supports it, what is still "
                 "unknown, and the safest fix. If a change is needed, show me the exact commands and wait for my OK before "
                 "running them. After a fix, verify it with investigate_problem again."),
    },
    "safe_change": {
        "description": "Make a configuration change the careful way: plan, back up, validate, apply, verify.",
        "arguments": [{"name": "server", "description": "Server name or id", "required": True},
                      {"name": "goal", "description": "What you want changed", "required": True}],
        "text": ("On server '{server}' I want: {goal}. Work carefully: 1) look first (read the relevant files and status), "
                 "2) tell me the plan and the exact files and commands, 3) copy every file before editing it, 4) validate "
                 "(e.g. nginx -t, sshd -t, a dry run) before reloading anything, 5) apply the smallest change, 6) verify "
                 "it works and tell me how to undo it. Stop and ask if anything is unexpected."),
    },
    "fix_failed_task": {
        "description": "Explain why a scheduled task or backup is failing and propose a fix.",
        "arguments": [{"name": "server", "description": "Server name or id", "required": True},
                      {"name": "task", "description": "Task or backup name (optional)", "required": False}],
        "text": ("On server '{server}', find out why the scheduled task or backup '{task}' is failing (if no name is "
                 "given, look at every failing one). Call ops_overview and read the output tail of the failed run, then "
                 "check what it depends on (files, services, disk space, credentials) with read-only tools. Explain the "
                 "cause and propose a fix; ask before changing anything."),
    },
    "security_review": {
        "description": "Read-only security review: open ports, logins, updates, risky settings.",
        "arguments": [{"name": "server", "description": "Server name or id", "required": True}],
        "text": ("Do a read-only security review of server '{server}': list_ports (what is reachable from outside), "
                 "server_snapshot, recent_changes for 7 days, and read /etc/ssh/sshd_config. Report risky findings ranked "
                 "by severity with a concrete fix for each. Do not change anything and never print secrets."),
    },
}


def mcp_prompt_list():
    return [{"name": n, "description": p["description"], "arguments": p["arguments"]} for n, p in MCP_PROMPTS.items()]


def mcp_prompt_get(name, arguments):
    p = MCP_PROMPTS.get(str(name))
    if p is None:
        raise KeyError(name)
    args = arguments if isinstance(arguments, dict) else {}
    vals = {}
    for a in p["arguments"]:
        v = " ".join(str(args.get(a["name"]) or "").split())[:300]
        if a.get("required") and not v:
            raise ValueError(f"Missing argument: {a['name']}")
        vals[a["name"]] = v or ("(not given)" if a["name"] != "task" else "")
    return {"description": p["description"],
            "messages": [{"role": "user", "content": {"type": "text", "text": p["text"].format(**vals)}}]}


_SECRET_REDACT_PATTERNS = (
    (re.compile(r"(?i)(Authorization\s*:\s*Bearer\s+)\S+"), r"\1[hidden]"),
    (re.compile(r"(?i)(Authorization\s*:\s*(?:Basic|Token|Digest|ApiKey)\s+)\S+"), r"\1[hidden]"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{6,}"), "Bearer [hidden]"),
    (re.compile(r'(?i)(["\']?(?:password|passwd|pwd|secret|token|access_token|refresh_token|api_key|apikey|private_key|auth_token)["\']?\s*[:=]\s*)(["\'])(?:\\.|[^"\'\\])*\2'), r'\1\2[hidden]\2'),
    (re.compile(r"(?i)\b(password|passwd|pwd|secret|token|access_token|refresh_token|api_key|apikey|private_key|auth_token)(\s*[=:]\s*)([^\s,;\]})&\"']+)"), r"\1\2[hidden]"),
    (re.compile(r"\bsrvai_[A-Za-z0-9_-]{10,}\b"), "[hidden]"),
    (re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{16,})\b"), "[hidden]"),
)


def redact_secrets(text):
    out = str(text or "")
    for pat, repl in _SECRET_REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


# --------------------------------------------------------------------------- VAPID & Web Push

def ensure_vapid_keys():
    """Generate VAPID key pair once into the hub data volume (/data, mode 0600)."""
    global _vapid_cache
    if _vapid_cache is not None:
        return _vapid_cache
    data_dir = Path(DB_PATH).parent
    data_dir.mkdir(parents=True, exist_ok=True)
    meta_path = data_dir / "vapid.json"
    pem_path = data_dir / "vapid_private.pem"
    if meta_path.is_file() and pem_path.is_file():
        try:
            meta = json.loads(meta_path.read_text())
            if meta.get("public_key"):
                os.chmod(meta_path, 0o600)
                os.chmod(pem_path, 0o600)
                _vapid_cache = {"public_key": meta["public_key"], "pem_path": pem_path}
                return _vapid_cache
        except (OSError, ValueError):
            pass
    if Vapid is None or serialization is None:
        return None
    v = Vapid()
    v.generate_keys()
    priv_pem = v.private_pem()
    pub_raw = v.public_key.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    pub_b64 = base64.urlsafe_b64encode(pub_raw).rstrip(b"=").decode("ascii")
    pem_tmp = pem_path.with_suffix(".pem.tmp")
    pem_tmp.write_bytes(priv_pem)
    os.chmod(pem_tmp, 0o600)
    pem_tmp.replace(pem_path)
    meta_tmp = meta_path.with_suffix(".json.tmp")
    meta_tmp.write_text(json.dumps({"public_key": pub_b64}))
    os.chmod(meta_tmp, 0o600)
    meta_tmp.replace(meta_path)
    _vapid_cache = {"public_key": pub_b64, "pem_path": pem_path}
    return _vapid_cache


def _send_webpush_sync(sub, payload_json, pem_path):
    if webpush is None:
        return "unavailable"
    try:
        webpush(
            subscription_info={
                "endpoint": sub["endpoint"],
                "keys": {"p256dh": sub["p256dh"], "auth": sub["auth"]},
            },
            data=payload_json,
            vapid_private_key=str(pem_path),
            vapid_claims={"sub": VAPID_SUBJECT},
            timeout=10,
        )
        return "ok"
    except WebPushException as err:
        code = getattr(getattr(err, "response", None), "status_code", None)
        if code in (404, 410):
            return "gone"
        return f"error:{code or type(err).__name__}"
    except Exception as err:  # noqa: BLE001 - never log endpoint/key material
        return f"error:{type(err).__name__}"


async def send_user_push(user_id, payload):
    vapid = ensure_vapid_keys()
    if not vapid or webpush is None:
        return {"sent": 0, "removed": 0}
    rows = db.execute(
        "SELECT id, endpoint, p256dh, auth FROM push_subscriptions WHERE user_id = ?",
        (user_id,),
    ).fetchall()
    if not rows:
        return {"sent": 0, "removed": 0}
    payload_json = json.dumps(payload)
    loop = asyncio.get_running_loop()
    sent = 0
    removed = 0
    for row in rows:
        sub = dict(row)
        res = await loop.run_in_executor(None, _send_webpush_sync, sub, payload_json, vapid["pem_path"])
        if res == "gone":
            db.execute("DELETE FROM push_subscriptions WHERE id = ?", (sub["id"],))
            removed += 1
        elif res == "ok":
            db.execute("UPDATE push_subscriptions SET last_used = ? WHERE id = ?", (now(), sub["id"]))
            sent += 1
    return {"sent": sent, "removed": removed}


ALERT_ICONS = {"critical": "🔴", "warning": "🟠", "info": "🔵", "ok": "✅"}


def _clean_alert_field(value, limit):
    text = redact_secrets(str(value or ""))
    return "".join(ch for ch in text if ch == "\n" or ch >= " ")[:limit]


async def _push_alert(server, akey, state, severity, title, body):
    rk = (server["id"], akey, state)
    if now() - alert_push_times.get(rk, 0) < ALERT_PUSH_EVERY:
        return
    alert_push_times[rk] = now()
    icon = ALERT_ICONS.get(severity, "🔔")
    await send_user_push(server["owner_id"], {
        "title": f"{icon} {server['name']}: {title}"[:120],
        "body": body[:240],
        "tag": f"alert-{server['id']}-{akey}"[:120],
        "url": "./#alerts",
    })


async def handle_agent_alert(sid, data):
    times = alert_rate.setdefault(sid, collections.deque())
    tnow = now()
    while times and tnow - times[0] > 60:
        times.popleft()
    if len(times) >= 30:
        return
    times.append(tnow)
    server = db.execute("SELECT id, owner_id, name FROM servers WHERE id = ?", (sid,)).fetchone()
    if not server:
        return
    if data.get("op") == "alerts_sync":
        active = data.get("active") if isinstance(data.get("active"), list) else []
        keys = set()
        for ev in active[:100]:
            if not isinstance(ev, dict):
                continue
            akey = _clean_alert_field(ev.get("key"), 120)
            if not akey:
                continue
            keys.add(akey)
            exists = db.execute("SELECT id FROM alerts WHERE server_id = ? AND akey = ? AND state = 'firing'",
                                (sid, akey)).fetchone()
            if not exists:
                await _store_alert(server, {**ev, "state": "firing"}, push=True)
        for row in db.execute("SELECT id, akey FROM alerts WHERE server_id = ? AND state = 'firing' AND akey != 'offline'",
                              (sid,)).fetchall():
            if row["akey"] not in keys:
                db.execute("UPDATE alerts SET state = 'resolved', resolved_at = ?, updated = ? WHERE id = ?",
                           (tnow, tnow, row["id"]))
        return
    await _store_alert(server, data, push=True)


async def _store_alert(server, ev, push=True):
    sid = server["id"]
    akey = _clean_alert_field(ev.get("key"), 120)
    state = ev.get("state") if ev.get("state") in ("firing", "resolved", "event") else None
    if not akey or not state:
        return
    severity = ev.get("severity") if ev.get("severity") in ("critical", "warning", "info", "ok") else "warning"
    title = _clean_alert_field(ev.get("title"), 160) or akey
    body = _clean_alert_field(ev.get("body"), 600)
    detail = _clean_alert_field(ev.get("detail"), 2000)
    tnow = now()
    if state == "firing":
        row = db.execute("SELECT id FROM alerts WHERE server_id = ? AND akey = ? AND state = 'firing'",
                         (sid, akey)).fetchone()
        if row:
            db.execute("UPDATE alerts SET body = ?, updated = ? WHERE id = ?", (body, tnow, row["id"]))
            return
        db.execute("INSERT INTO alerts(user_id, server_id, server_name, akey, state, severity, title, body, "
                   "detail, created, updated) VALUES (?, ?, ?, ?, 'firing', ?, ?, ?, ?, ?, ?)",
                   (server["owner_id"], sid, server["name"], akey, severity, title, body, detail, tnow, tnow))
    elif state == "resolved":
        cur = db.execute("UPDATE alerts SET state = 'resolved', resolved_at = ?, updated = ? "
                         "WHERE server_id = ? AND akey = ? AND state = 'firing'", (tnow, tnow, sid, akey))
        if cur.rowcount == 0:
            push = False
    else:
        db.execute("INSERT INTO alerts(user_id, server_id, server_name, akey, state, severity, title, body, "
                   "detail, created, updated, resolved_at) VALUES (?, ?, ?, ?, 'event', ?, ?, ?, ?, ?, ?, ?)",
                   (server["owner_id"], sid, server["name"], akey, severity, title, body, detail, tnow, tnow, tnow))
    db.execute("DELETE FROM alerts WHERE state != 'firing' AND created < ?", (tnow - ALERT_KEEP_DAYS * 86400,))
    if push:
        await _push_alert(server, akey, state, severity, title, body)


async def _resolve_offline_alert(sid):
    server = db.execute("SELECT id, owner_id, name FROM servers WHERE id = ?", (sid,)).fetchone()
    if not server:
        return
    row = db.execute("SELECT id, created FROM alerts WHERE server_id = ? AND akey = 'offline' AND state = 'firing'",
                     (sid,)).fetchone()
    if row:
        mins = max(1, int((now() - row["created"]) // 60) + OFFLINE_NOTIFY_SECONDS // 60)
        await _store_alert(server, {"key": "offline", "state": "resolved", "severity": "ok",
                                    "title": "Back online", "body": f"{server['name']} is reachable again (down about {mins} min)."})


async def _offline_notify_after(sid):
    try:
        await asyncio.sleep(OFFLINE_NOTIFY_SECONDS)
    except asyncio.CancelledError:
        return
    if sid in agents:
        return
    if now() - last_offline_push.get(sid, 0) < OFFLINE_RATE_LIMIT_SECONDS:
        return
    server = db.execute("SELECT id, owner_id, name FROM servers WHERE id = ?", (sid,)).fetchone()
    if not server:
        return
    last_offline_push[sid] = now()
    db.execute("INSERT INTO alerts(user_id, server_id, server_name, akey, state, severity, title, body, "
               "detail, created, updated) SELECT ?, ?, ?, 'offline', 'firing', 'critical', 'Server offline', ?, '', ?, ? "
               "WHERE NOT EXISTS (SELECT 1 FROM alerts WHERE server_id = ? AND akey = 'offline' AND state = 'firing')",
               (server["owner_id"], sid, server["name"],
                f"{server['name']} stopped answering. It may be turned off or lost its internet connection.",
                now(), now(), sid))
    await send_user_push(server["owner_id"], {
        "title": "Server offline",
        "body": f"{server['name']} has been offline for over 2 minutes.",
        "tag": f"offline-{sid}",
        "url": "./",
    })


# --------------------------------------------------------------------------- agent RPC & classification

async def agent_call(sid, method, path, body=None, extra_headers=None):
    """One request to a server's agent through its link: (status, headers, body bytes)."""
    opened = await open_stream(sid)
    if opened is None:
        raise RuntimeError("This server is offline.")
    stream, finished = opened
    try:
        headers = {"X-Hub-Internal-RPC": "1"}
        actor = _actor_ctx.get()
        if actor:
            headers["X-Hub-Actor"] = actor
        if extra_headers:
            for hk, hv in extra_headers.items():
                headers[hk] = hv
        if body is not None:
            headers["Content-Type"] = "application/json"
        await stream.send_json({"method": method, "path": path, "headers": headers, "ws": False})
        if body is not None:
            await stream.send_bytes(json.dumps(body).encode())
        await stream.send_str('{"end":true}')
        msg = await stream.receive()
        if msg.type != WSMsgType.TEXT:
            raise RuntimeError("The server did not answer.")
        head = json.loads(msg.data)
        chunks = []
        while True:
            msg = await stream.receive()
            if msg.type != WSMsgType.BINARY:
                break
            chunks.append(msg.data)
        return head["status"], dict(head["headers"]), b"".join(chunks)
    finally:
        if not finished.done():
            finished.set_result(None)


async def agent_json(sid, method, path, body=None, extra_headers=None):
    status, _, data = await agent_call(sid, method, path, body, extra_headers=extra_headers)
    parsed = json.loads(data or b"{}")
    if status != 200:
        err = RuntimeError(parsed.get("error") or f"The server answered {status}.")
        err.status = status
        err.payload = parsed
        raise err
    return parsed


def log_activity(user_id, key_name, server, tool, summary, status):
    safe_summary = redact_secrets(summary)[:500]
    _chain_insert("activity", {
        "user_id": user_id, "key_name": key_name,
        "server_id": server["id"] if server else None,
        "server_name": server["name"] if server else None,
        "tool": tool, "summary": safe_summary, "status": str(status)[:120], "created": now(),
    })


def _summarize_and_detail(tool, args, extra=None):
    """Return (summary, detail) in plain English; never include secrets or file contents."""
    extra = extra or {}
    if tool == "server_snapshot":
        s = f"diagnostic snapshot ({args.get('unit') or 'full'})"
        return s, s
    if tool == "shell_open":
        u = args.get("user") or "root"
        cwd = args.get("cwd")
        s = f"open shell session as {u}" + (f" in {cwd}" if cwd else "")
        return s, s
    if tool == "run_command":
        cmd = str(args.get("command", ""))
        u = extra.get("session_user") or "root"
        cwd = extra.get("session_cwd")
        prefix_txt = f"run as {u}" + (f" in {cwd}" if cwd else "") + ": "
        return prefix_txt + cmd, prefix_txt + cmd
    if tool == "command_input":
        txt = str(args.get("text") if "text" in args else args.get("input", ""))
        jid = args.get("job_id")
        return f"send input to job {jid} ({len(txt)} chars)", f"send input to job {jid}:\n{txt}"
    if tool == "command_kill":
        sig = str(args.get("signal") or "TERM").upper()
        s = f"send SIG{sig} to job {args.get('job_id')}"
        return s, s
    if tool == "list_files":
        s = str(args.get("path", "~"))
        return s, s
    if tool == "read_file":
        s = f"read protected file {args.get('path')}" if extra.get("protected") else str(args.get("path", "~"))
        return s, s
    if tool == "write_file":
        mode = str(args.get("mode") or ("append" if args.get("append") else "overwrite"))
        verb = {"append": "append to", "chunk": "chunk-write"}.get(mode, "write")
        n = len(str(args.get("content", "")))
        unit = "chars" if args.get("encoding", "text") == "text" else "base64 chars"
        s = f"{verb} {args.get('path')} ({n} {unit})"
        return s, s
    if tool == "manage_file":
        op = str(args.get("op") or "").lower()
        p = args.get("path")
        rec = " (folder, recursive)" if args.get("recursive") else ""
        if op == "delete":
            s = f"delete {p}{rec}"
        elif op == "mkdir":
            s = f"create folder {p}"
        elif op in ("move", "copy"):
            s = f"{op} {p} to {args.get('dest')}"
        elif op == "chmod":
            s = f"chmod {args.get('mode')} {p}{' (recursive)' if args.get('recursive') else ''}"
        elif op == "chown":
            who = args.get("owner") or ""
            if args.get("group"):
                who = f"{who}:{args.get('group')}" if who else f":{args.get('group')}"
            s = f"chown {who} {p}{' (recursive)' if args.get('recursive') else ''}"
        else:
            s = f"{op} {p}"
        return s, s
    if tool == "service_control":
        s = f"{args.get('action')} service {args.get('unit')}"
        return s, s
    if tool == "docker_control":
        s = f"{args.get('action')} container {args.get('name')}"
        return s, s
    if tool == "signal_process":
        sig = str(args.get("signal") or "TERM").upper()
        s = f"send SIG{sig} to PID {args.get('pid')}"
        return s, s
    if tool == "use_screen":
        parts = []
        for action in args.get("actions", [])[:8]:
            kind = action.get("type")
            if kind == "click":
                parts.append(f"click at {action.get('x')},{action.get('y')}")
            elif kind == "type":
                parts.append(f"type \"{str(action.get('text', ''))[:40]}\"")
            elif kind == "key":
                parts.append(f"press {action.get('keys')}")
            else:
                parts.append(str(kind))
        s = ", ".join(parts)
        return s, s
    return str(args.get("path") or args.get("unit") or args.get("name") or ""), ""


def summarize(tool, args):
    return _summarize_and_detail(tool, args)[0]


_HUB_HARD_CMD_PATS = (
    (re.compile(r"(?:^|[;&|\n]\s*|sudo\s+)kill(?:\s+-[A-Za-z0-9]+)*\s+1(?=$|[;\s|&\n])"),
     "Hard-blocked: killing PID 1 is refused."),
    (re.compile(r"\bsystemctl\b[^\n;|&]*\b(?:stop|disable|mask)\b[^\n;|&]*\bmyservers-host(?:\.service)?\b"),
     "Hard-blocked: cannot stop/disable/mask myservers-host."),
    (re.compile(r"\brm\b[^\n;|&]*(?:\s-[A-Za-z]*[rR][A-Za-z]*f|\s-[A-Za-z]*f[A-Za-z]*[rR]|\s--recursive[^\n;|&]*--force|\s--force[^\n;|&]*--recursive)[^\n;|&]*\s+/(?:\*)?(?=$|[\s;|&])"),
     "Hard-blocked: rm -rf / or /* is refused."),
    (re.compile(r"\b(?:rm|rmdir|unlink)\b[^\n;|&]*\s+/etc/myservers(?:/\*?)?(?=$|[\s;|&])"),
     "Hard-blocked: deleting /etc/myservers is refused."),
)


def classify_local_decision(is_host, tool, args):
    """Hub-side fast classification for hard blocks and obvious protected actions."""
    if not is_host:
        return {"hard_blocked": False, "protected": False, "reason": ""}
    if tool in ("run_command", "command_input"):
        raw = str(args.get("command") if tool == "run_command" else (args.get("text") or args.get("input") or ""))
        for pat, reason in _HUB_HARD_CMD_PATS:
            if pat.search(raw):
                return {"hard_blocked": True, "protected": True, "reason": reason}
    if tool == "signal_process":
        try:
            if int(args.get("pid")) == 1:
                return {"hard_blocked": True, "protected": True, "reason": "Hard-blocked: cannot signal PID 1."}
        except (TypeError, ValueError):
            pass
    if tool == "service_control":
        u = str(args.get("unit") or "").strip().removesuffix(".service")
        act = str(args.get("action") or "").strip().lower()
        if u == "myservers-host" and act in ("stop", "disable", "mask", "kill"):
            return {"hard_blocked": True, "protected": True,
                    "reason": "Hard-blocked: cannot stop or disable myservers-host."}
    if tool == "manage_file" and str(args.get("op") or "").lower() == "delete":
        p = os.path.normpath(str(args.get("path") or ""))
        if p in ("/", "/*", "/etc/myservers", "/etc/myservers/hub.json"):
            return {"hard_blocked": True, "protected": True,
                    "reason": f"Hard-blocked: deleting {p} is refused."}
    return {"hard_blocked": False, "protected": False, "reason": ""}


async def ask_owner(user_id, key, server, tool, args, summary, detail, is_protected=False, reason=""):
    """Insert a persistent approval, push notify, and wait up to APPROVAL_WAIT seconds.

    Returns (decision, approval_id) where decision is:
      "trusted", "allow", "allow10", "deny", or "timeout".
    """
    if not is_protected:
        until = trusted.get((key["id"], server["id"]), 0)
        if until > now():
            return "trusted", None

    approval_id = secrets.token_urlsafe(9)
    created = now()
    expires = created + APPROVAL_EXPIRE_SECONDS
    args_json = json.dumps(args, sort_keys=True)
    db.execute(
        "INSERT INTO approvals(id, user_id, key_id, key_name, server_id, server_name, tool, "
        "args_json, summary, detail, protected, reason, status, decision, created, expires_at, "
        "args_hash, tier) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', '', ?, ?, ?, ?)",
        (approval_id, user_id, key["id"], key["name"], server["id"], server["name"], tool,
         args_json, summary[:500], redact_secrets(detail)[:20000], 1 if is_protected else 0,
         reason[:300], created, expires, approval_args_hash(tool, args), TOOL_TIERS.get(tool, 2)),
    )

    fut = asyncio.get_running_loop().create_future()
    approval_waiters[approval_id] = fut

    push_summary = redact_secrets(summary)[:160]
    push_title = "Protected action · Approval needed" if is_protected else "Approval needed"
    asyncio.create_task(send_user_push(user_id, {
        "title": push_title,
        "body": f"{key['name']} wants to {push_summary} on {server['name']}",
        "approval_id": approval_id,
        "protected": bool(is_protected),
        "tag": f"approval-{approval_id}",
        "url": f"./#approval={approval_id}",
    }))

    try:
        decision = await asyncio.wait_for(fut, APPROVAL_WAIT)
    except asyncio.TimeoutError:
        decision = "timeout"
    finally:
        approval_waiters.pop(approval_id, None)

    if decision == "allow10" and not is_protected:
        trusted[(key["id"], server["id"])] = now() + TRUST_MINUTES * 60
    return decision, approval_id


TOOL_TIERS = {
    # 0 = look only, 1 = reversible service/process action, 2 = changes files, config or data
    "service_control": 1, "docker_control": 1, "signal_process": 1, "command_kill": 1,
    "command_input": 2, "run_command": 2, "shell_open": 2, "write_file": 2, "manage_file": 2,
    "use_screen": 2,
}
TIER_LABELS = {0: "Look only", 1: "Reversible action", 2: "Changes files, settings or data"}


def approval_args_hash(tool, args):
    canonical = json.dumps({"tool": tool, "args": args}, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def find_server(user_id, name):
    rows = db.execute("SELECT * FROM servers WHERE owner_id = ? ORDER BY created",
                      (user_id,)).fetchall()
    wanted = str(name or "").strip().lower()
    for row in rows:
        if row["id"] == wanted or row["name"].lower() == wanted:
            return row, rows
    matches = [row for row in rows if wanted and wanted in row["name"].lower()]
    return (matches[0] if len(matches) == 1 else None), rows


def text_result(text, is_error=False):
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def _host_only(server, tool):
    caps = parse_capabilities(server["capabilities"])
    if "host" not in caps:
        raise RuntimeError(f"{tool} is only supported on Host servers (not Desktop containers).")


def _desktop_target_sid(server):
    caps = parse_capabilities(server["capabilities"])
    if "host" not in caps:
        return server["id"]
    linked_id = server["linked_desktop_id"]
    if not linked_id:
        raise RuntimeError("This is a Host server with no linked Desktop. Link a Desktop server in the app to use screen tools.")
    desk = db.execute("SELECT * FROM servers WHERE id = ? AND owner_id = ?",
                      (linked_id, server["owner_id"])).fetchone()
    if not desk:
        raise RuntimeError("Linked Desktop server was not found.")
    return desk["id"]


async def _run_and_record_approval(server, tool, args, approval_id=None, approved=False):
    try:
        result = await run_tool(server, tool, args, approved=approved)
        if approval_id:
            db.execute(
                "UPDATE approvals SET status = ?, result_json = ?, executed_at = ? WHERE id = ?",
                ("error" if result.get("isError") else "executed", json.dumps(result), now(), approval_id),
            )
        return result, None
    except (RuntimeError, ValueError, KeyError) as problem:
        err_res = text_result(str(problem), True)
        if approval_id:
            db.execute(
                "UPDATE approvals SET status = 'error', result_json = ?, executed_at = ? WHERE id = ?",
                (json.dumps(err_res), now(), approval_id),
            )
        return None, problem


async def _execute_deferred_approval(approval_id):
    row = db.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
    if not row:
        return
    _actor_ctx.set(("ai:" + str(row["key_name"]) + " (approved)")[:60])
    server = db.execute("SELECT * FROM servers WHERE id = ? AND owner_id = ?",
                        (row["server_id"], row["user_id"])).fetchone()
    if not server:
        err_res = text_result("Server no longer exists.", True)
        db.execute("UPDATE approvals SET status = 'error', result_json = ?, executed_at = ? WHERE id = ?",
                   (json.dumps(err_res), now(), approval_id))
        return
    try:
        args = json.loads(row["args_json"] or "{}")
    except ValueError:
        args = {}
    # Re-check at run time: the key may have been revoked since, and hard blocks are never
    # lifted by an approval (the host agent enforces them too).
    key_row = db.execute("SELECT revoked FROM ai_keys WHERE id = ?", (row["key_id"],)).fetchone()
    refusal = None
    stored_hash = row["args_hash"] if "args_hash" in row.keys() else ""
    if stored_hash and approval_args_hash(row["tool"], args) != stored_hash:
        refusal = "The approved request no longer matches what was shown to the owner, so it was not run."
    elif not key_row or key_row["revoked"]:
        refusal = "The AI key was revoked, so this approved request was not run."
    else:
        verdict = classify_local_decision("host" in parse_capabilities(server["capabilities"]),
                                          row["tool"], args)
        if verdict["hard_blocked"]:
            refusal = verdict["reason"] or "This operation is hard-blocked."
    if refusal:
        db.execute("UPDATE approvals SET status = 'error', result_json = ?, executed_at = ? WHERE id = ?",
                   (json.dumps(text_result(refusal, True)), now(), approval_id))
        log_activity(row["user_id"], row["key_name"], server, row["tool"], row["summary"],
                     "blocked (revoked key)" if "revoked" in refusal else "blocked (hard-blocked)")
        return
    result, problem = await _run_and_record_approval(server, row["tool"], args, approval_id=approval_id, approved=True)
    if problem is not None:
        log_activity(row["user_id"], row["key_name"], server, row["tool"], row["summary"], f"error: {problem}")
    else:
        log_activity(row["user_id"], row["key_name"], server, row["tool"], row["summary"], "ok")


async def _classify_for_call(server, tool, args):
    caps = parse_capabilities(server["capabilities"])
    is_host = "host" in caps
    local = classify_local_decision(is_host, tool, args)
    if local["hard_blocked"]:
        return local
    if is_host and tool in (
        "run_command", "command_input", "read_file", "write_file",
        "manage_file", "service_control", "docker_control", "signal_process",
    ):
        return await agent_json(server["id"], "POST", "/api/ai/classify", {"tool": tool, "args": args})
    return local


async def _handle_approval_status(key, args):
    aid = str(args.get("approval_id") or "").strip()
    if not aid:
        return text_result("Missing approval_id.", True)
    row = db.execute("SELECT * FROM approvals WHERE id = ? AND user_id = ?",
                     (aid, key["user_id"])).fetchone()
    if not row:
        return text_result(f"Unknown approval_id: {aid}", True)
    if row["status"] == "pending" and float(row["expires_at"]) <= now():
        db.execute("UPDATE approvals SET status = 'expired' WHERE id = ?", (aid,))
        row = db.execute("SELECT * FROM approvals WHERE id = ?", (aid,)).fetchone()
    status = row["status"]
    if status in ("executed", "error") and row["result_json"]:
        try:
            stored = json.loads(row["result_json"])
            content = list(stored.get("content") or [])
            prefix_txt = f"approval_id={aid} status={status}\n"
            if content and content[0].get("type") == "text":
                content[0] = {"type": "text", "text": prefix_txt + content[0]["text"]}
            else:
                content.insert(0, {"type": "text", "text": prefix_txt})
            return {"content": content, "isError": bool(stored.get("isError"))}
        except (ValueError, TypeError):
            pass
    return text_result(json.dumps({
        "approval_id": aid,
        "status": status,
        "tool": row["tool"],
        "server": row["server_name"],
        "summary": row["summary"],
        "protected": bool(row["protected"]),
    }, indent=1), is_error=(status in ("denied", "expired")))


async def call_tool(key, tool, args):
    user_id = key["user_id"]
    _actor_ctx.set(("ai:" + str(key["name"]))[:60])
    if tool == "list_servers":
        rows = db.execute(
            "SELECT id, name, capabilities, os_info, linked_desktop_id FROM servers WHERE owner_id = ? ORDER BY created",
            (user_id,),
        ).fetchall()
        log_activity(user_id, key["name"], None, tool, "", "ok")
        if not rows:
            return text_result("No servers yet. The owner adds one in the app with Add server.")
        lines = []
        for r in rows:
            caps = parse_capabilities(r["capabilities"])
            kind = "Host" if "host" in caps else "Desktop"
            link = f", linked_desktop={r['linked_desktop_id']}" if r["linked_desktop_id"] else ""
            lines.append(f"- {r['name']} (id {r['id']}, {kind}{link}): {'online' if r['id'] in agents else 'offline'}")
        return text_result("Servers:\n" + "\n".join(lines))
    if tool == "approval_status":
        return await _handle_approval_status(key, args)
    if tool not in {t["name"] for t in MCP_TOOLS}:
        return text_result(f"Unknown tool {tool}.", True)
    server, rows = find_server(user_id, args.get("server"))
    if server is None:
        names = ", ".join(r["name"] for r in rows) or "none"
        return text_result(f"No server called \"{args.get('server')}\". Servers: {names}.", True)

    # Read-only keys are immediately blocked for mutating tools.
    if tool in ACTION_TOOLS and key["mode"] == "read":
        summary, _ = _summarize_and_detail(tool, args)
        log_activity(user_id, key["name"], server, tool, summary, "blocked (read-only key)")
        return text_result("This AI key may only look, not change anything. The owner can "
                           "make a key that asks first in the app (AI access).", True)

    try:
        verdict = await _classify_for_call(server, tool, args)
    except RuntimeError as problem:
        summary, _ = _summarize_and_detail(tool, args)
        log_activity(user_id, key["name"], server, tool, summary, f"error: {problem}")
        return text_result(str(problem), True)

    summary, detail = _summarize_and_detail(tool, args, verdict)
    if verdict.get("hard_blocked"):
        log_activity(user_id, key["name"], server, tool, summary, "blocked (hard-blocked)")
        return text_result(verdict.get("reason") or "This operation is hard-blocked.", True)

    is_prot = bool(verdict.get("protected"))
    reason = str(verdict.get("reason") or "")

    # Protected secret reads are blocked on read-only keys and ask on ask/full keys.
    if tool == "read_file" and is_prot and key["mode"] == "read":
        log_activity(user_id, key["name"], server, tool, summary, "blocked (protected read)")
        return text_result(
            f"Blocked: {reason}. Look-only keys cannot read protected secret files.", True)

    needs_approval = (tool in ACTION_TOOLS and key["mode"] == "ask") or is_prot
    approval_id = None
    approved_header = False

    if needs_approval:
        decision, approval_id = await ask_owner(
            user_id, key, server, tool, args, summary, detail,
            is_protected=is_prot, reason=reason,
        )
        if decision == "deny":
            log_activity(user_id, key["name"], server, tool, summary, "denied")
            return text_result("The owner denied this. Do not try it again unless they ask.", True)
        if decision == "timeout":
            log_activity(user_id, key["name"], server, tool, summary, "waiting")
            return text_result(json.dumps({
                "status": "waiting_approval",
                "approval_id": approval_id,
                "protected": is_prot,
                "reason": reason,
                "message": "The owner has been notified and can approve this in the app for 24 hours. "
                           f"Call approval_status(approval_id='{approval_id}') later to get the result.",
            }, indent=1))
        approved_header = decision in ("allow", "allow10")
        if approval_id:
            row = db.execute("SELECT args_hash FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            if row and row["args_hash"] and row["args_hash"] != approval_args_hash(tool, args):
                log_activity(user_id, key["name"], server, tool, summary, "blocked (changed after approval)")
                return text_result("The request changed after the owner approved it, so it was not run.", True)

    result, problem = await _run_and_record_approval(
        server, tool, args, approval_id=approval_id, approved=approved_header,
    )
    # Fallback: if host agent still returned 403 approval_required (e.g., race/symlink), ask owner.
    if problem is not None and getattr(problem, "status", None) == 403:
        payload = getattr(problem, "payload", {}) or {}
        if payload.get("error") == "approval_required" and key["mode"] in ("ask", "full") and not approved_header:
            prot_reason = str(payload.get("reason") or "Protected operation")
            decision, approval_id = await ask_owner(
                user_id, key, server, tool, args, summary, detail,
                is_protected=True, reason=prot_reason,
            )
            if decision == "deny":
                log_activity(user_id, key["name"], server, tool, summary, "denied")
                return text_result("The owner denied this. Do not try it again unless they ask.", True)
            if decision == "timeout":
                log_activity(user_id, key["name"], server, tool, summary, "waiting")
                return text_result(json.dumps({
                    "status": "waiting_approval",
                    "approval_id": approval_id,
                    "protected": True,
                    "reason": prot_reason,
                    "message": "Call approval_status(approval_id=...) later to get the result.",
                }, indent=1))
            result, problem = await _run_and_record_approval(
                server, tool, args, approval_id=approval_id, approved=True,
            )

    if problem is not None:
        log_activity(user_id, key["name"], server, tool, summary, f"error: {problem}")
        return text_result(str(problem), True)
    log_activity(user_id, key["name"], server, tool, summary, "ok")
    return result


async def screenshot_content(sid):
    status, headers, png = await agent_call(sid, "GET", "/api/ai/screenshot")
    if status != 200:
        raise RuntimeError("Could not take a screenshot.")
    size = f"{headers.get('X-Width', '?')}x{headers.get('X-Height', '?')}"
    return [{"type": "image", "data": base64.b64encode(png).decode(), "mimeType": "image/png"},
            {"type": "text", "text": f"Screen size {size} pixels."}]


async def run_tool(server, tool, args, approved=False):
    sid = server["id"]
    caps = parse_capabilities(server["capabilities"])
    is_host = "host" in caps
    hdrs = {"X-Hub-AI-Approved": "1"} if approved else None

    if tool == "server_health":
        return text_result(json.dumps(await agent_json(sid, "GET", "/api/ai/health"), indent=1))
    if tool == "server_metrics":
        _host_only(server, tool)
        hours = max(1, min(168, int(args.get("hours") or 24)))
        return text_result(json.dumps(await agent_json(sid, "GET", f"/api/ai/metrics?hours={hours}"), indent=1))
    if tool == "investigate_problem":
        _host_only(server, tool)
        rep_ = await agent_json(sid, "POST", "/api/ai/investigate", {
            "target": str(args.get("target") or "")[:300],
            "symptom": str(args.get("symptom") or "")[:300],
            "window_minutes": max(5, min(1440, int(args.get("window_minutes") or 60))),
        })
        rep_["evidence"] = rep_.get("evidence", [])[:50]
        rep_["timeline"] = rep_.get("timeline", [])[-50:]
        return text_result(json.dumps(rep_, indent=1))
    if tool == "ops_overview":
        _host_only(server, tool)
        return text_result(json.dumps(await agent_json(sid, "GET", "/api/ai/ops"), indent=1))
    if tool == "recent_changes":
        _host_only(server, tool)
        hours = max(1, min(720, int(args.get("hours") or 24)))
        limit = max(1, min(300, int(args.get("limit") or 50)))
        data = await agent_json(sid, "GET", f"/api/ai/changes?limit={limit}&since={now() - hours * 3600:.0f}")
        lines = [f"{time.strftime('%Y-%m-%d %H:%M:%SZ', time.gmtime(e.get('ts', 0)))} #{e.get('seq')} "
                 f"{e.get('actor')}: {e.get('action')} {e.get('detail') or e.get('target') or ''} [{e.get('status')}]"
                 for e in data.get("entries", [])]
        return text_result("\n".join(lines) or "No changes recorded in that time.")
    if tool == "server_snapshot":
        _host_only(server, tool)
        unit = str(args.get("unit") or "").strip()
        path = "/api/ai/snapshot" + (f"?unit={quote(unit)}" if unit else "")
        return text_result(json.dumps(await agent_json(sid, "GET", path), indent=1))
    if tool == "shell_open":
        _host_only(server, tool)
        body = {"user": args.get("user", "root")}
        if args.get("cwd"):
            body["cwd"] = args["cwd"]
        return text_result(json.dumps(await agent_json(sid, "POST", "/api/ai/shell/open", body, extra_headers=hdrs), indent=1))
    if tool == "run_command":
        if is_host:
            body = {
                "command": args["command"],
                "wait_seconds": args.get("wait_seconds", 30),
                "timeout_seconds": args.get("timeout_seconds", 60),
            }
            if args.get("session_id"):
                body["session_id"] = args["session_id"]
            r = await agent_json(sid, "POST", "/api/ai/exec", body, extra_headers=hdrs)
            if r.get("status") == "running":
                return text_result(json.dumps(r, indent=1))
            parts = [
                f"exit code {r['exit_code']}" + (" (timed out)" if r.get("timed_out") else "")
                + f", {r['seconds']} s, cwd={r.get('cwd', '')}"
            ]
            if r.get("stdout"):
                parts.append("stdout:\n" + r["stdout"])
            if r.get("stderr"):
                parts.append("stderr:\n" + r["stderr"])
            return text_result("\n".join(parts), r["exit_code"] != 0)
        if args.get("session_id"):
            raise RuntimeError("Persistent shell sessions require a Host server.")
        r = await agent_json(sid, "POST", "/api/ai/exec", {
            "command": args["command"], "timeout": args.get("timeout_seconds", 60)})
        parts = [f"exit code {r['exit_code']}" + (" (timed out)" if r["timed_out"] else "")
                 + f", {r['seconds']} s"]
        if r["stdout"]:
            parts.append("stdout:\n" + r["stdout"])
        if r["stderr"]:
            parts.append("stderr:\n" + r["stderr"])
        return text_result("\n".join(parts), r["exit_code"] != 0)
    if tool == "command_status":
        _host_only(server, tool)
        jid = str(args.get("job_id") or "").strip()
        if not jid:
            return text_result(json.dumps(await agent_json(sid, "GET", "/api/ai/jobs"), indent=1))
        offset = max(0, int(args.get("offset") or 0))
        r = await agent_json(sid, "GET", f"/api/ai/jobs/{quote(jid, safe='')}?offset={offset}")
        return text_result(json.dumps(r, indent=1))
    if tool == "command_input":
        _host_only(server, tool)
        jid = str(args["job_id"]).strip()
        txt = args.get("text") if "text" in args else args.get("input", "")
        r = await agent_json(sid, "POST", f"/api/ai/jobs/{quote(jid, safe='')}/input",
                             {"text": txt}, extra_headers=hdrs)
        return text_result(json.dumps(r, indent=1))
    if tool == "command_kill":
        _host_only(server, tool)
        jid = str(args["job_id"]).strip()
        r = await agent_json(sid, "POST", f"/api/ai/jobs/{quote(jid, safe='')}/kill",
                             {"signal": args.get("signal", "TERM")}, extra_headers=hdrs)
        return text_result(json.dumps(r, indent=1))
    if tool == "list_files":
        r = await agent_json(sid, "POST", "/api/ai/list", {"path": args.get("path", "~")})
        lines = []
        for e in r["entries"]:
            tag = "[dir] " if e.get("dir") else ""
            meta_txt = "" if e.get("dir") else f"  ({e['size']} bytes)"
            if is_host and e.get("mode_octal"):
                meta_txt += f" [{e['mode_octal']}]"
            lines.append(f"{tag}{e['name']}{meta_txt}")
        return text_result(f"{r['path']}:\n" + ("\n".join(lines) or "(empty)"))
    if tool == "read_file":
        offset = int(args.get("offset") or 0)
        encoding = str(args.get("encoding") or "text").lower()
        if is_host:
            r = await agent_json(sid, "POST", "/api/ai/read", {
                "path": args["path"],
                "offset": offset,
                "max_bytes": args.get("max_bytes", 200000),
                "encoding": encoding,
            }, extra_headers=hdrs)
            if encoding == "base64" or offset > 0:
                return text_result(json.dumps(r, indent=1))
            note = f"\n\n[cut: read {r['bytes_read']} of {r['size']} bytes, eof={r['eof']}]" if not r["eof"] else ""
            return text_result(r["content"] + note)
        if encoding == "base64" or offset > 0:
            raise RuntimeError("Chunked/base64 read_file requires a Host server.")
        r = await agent_json(sid, "POST", "/api/ai/read",
                             {"path": args["path"], "max_bytes": args.get("max_bytes", 200000)})
        note = f"\n\n[cut: file is {r['size']} bytes]" if r["truncated"] else ""
        return text_result(r["content"] + note)
    if tool == "write_file":
        encoding = str(args.get("encoding") or "text").lower()
        mode = args.get("mode")
        offset = int(args.get("offset") or 0)
        if is_host:
            body = {
                "path": args["path"],
                "content": args["content"],
                "append": bool(args.get("append", False)),
                "encoding": encoding,
                "offset": offset,
            }
            if mode:
                body["mode"] = mode
            r = await agent_json(sid, "POST", "/api/ai/write", body, extra_headers=hdrs)
            return text_result(f"Saved {r['path']} ({r['size']} bytes, wrote {r.get('bytes_written', r['size'])} bytes).")
        if encoding == "base64" or mode == "chunk" or offset > 0:
            raise RuntimeError("Chunked/base64 write_file requires a Host server.")
        r = await agent_json(sid, "POST", "/api/ai/write", {
            "path": args["path"], "content": args["content"], "append": args.get("append", False)})
        return text_result(f"Saved {r['path']} ({r['size']} bytes).")
    if tool == "manage_file":
        _host_only(server, tool)
        r = await agent_json(sid, "POST", "/api/ai/fs/manage", args, extra_headers=hdrs)
        return text_result(json.dumps(r, indent=1))
    if tool == "service_status":
        _host_only(server, tool)
        unit = str(args.get("unit") or "").strip()
        path = "/api/ai/services" + (f"?unit={quote(unit)}" if unit else "")
        return text_result(json.dumps(await agent_json(sid, "GET", path), indent=1))
    if tool == "service_logs":
        _host_only(server, tool)
        unit = quote(str(args["unit"]).strip(), safe="")
        lines = int(args.get("lines") or 50)
        return text_result(json.dumps(await agent_json(sid, "GET", f"/api/ai/services/{unit}/logs?lines={lines}"), indent=1))
    if tool == "service_control":
        _host_only(server, tool)
        unit = quote(str(args["unit"]).strip(), safe="")
        r = await agent_json(sid, "POST", f"/api/ai/services/{unit}/action",
                             {"action": args["action"]}, extra_headers=hdrs)
        return text_result(json.dumps(r, indent=1))
    if tool == "docker_status":
        _host_only(server, tool)
        return text_result(json.dumps(await agent_json(sid, "GET", "/api/ai/docker"), indent=1))
    if tool == "docker_control":
        _host_only(server, tool)
        cname = quote(str(args["name"]).strip(), safe="")
        r = await agent_json(sid, "POST", f"/api/ai/docker/{cname}/action",
                             {"action": args["action"]}, extra_headers=hdrs)
        return text_result(json.dumps(r, indent=1))
    if tool == "list_ports":
        _host_only(server, tool)
        return text_result(json.dumps(await agent_json(sid, "GET", "/api/ai/ports"), indent=1))
    if tool == "list_processes":
        _host_only(server, tool)
        sort = quote(str(args.get("sort") or "cpu"), safe="")
        return text_result(json.dumps(await agent_json(sid, "GET", f"/api/ai/processes?sort={sort}"), indent=1))
    if tool == "signal_process":
        _host_only(server, tool)
        pid = int(args["pid"])
        r = await agent_json(sid, "POST", f"/api/ai/processes/{pid}/signal",
                             {"signal": args.get("signal", "TERM")}, extra_headers=hdrs)
        return text_result(json.dumps(r, indent=1))
    if tool == "screenshot":
        target_sid = _desktop_target_sid(server)
        return {"content": await screenshot_content(target_sid), "isError": False}
    if tool == "use_screen":
        target_sid = _desktop_target_sid(server)
        await agent_json(target_sid, "POST", "/api/ai/input", {"actions": args["actions"]})
        return {"content": await screenshot_content(target_sid), "isError": False}
    raise ValueError(f"Unknown tool {tool}.")


def key_from_request(request):
    """The AI key comes inside the connector link (/mcp/<key>: connector screens such as
    claude.ai's only take a link) or in an Authorization header (Claude Code, Cursor)."""
    key = request.match_info.get("key")
    auth = request.headers.get("Authorization", "")
    if not key and auth.startswith("Bearer "):
        key = auth[7:].strip()
    if not key:
        return None
    row = db.execute("SELECT * FROM ai_keys WHERE key_hash = ? AND revoked = 0",
                     (sha(key),)).fetchone()
    if row:
        db.execute("UPDATE ai_keys SET last_used = ? WHERE id = ?", (now(), row["id"]))
    return row


async def handle_rpc(key, message):
    if not isinstance(message, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Bad request"}}
    method, rpc_id = message.get("method"), message.get("id")
    params = message.get("params") or {}
    if rpc_id is None:  # a notification: nothing to answer
        return None
    if method == "initialize":
        result = {"protocolVersion": params.get("protocolVersion") or "2025-06-18",
                  "capabilities": {"tools": {"listChanged": False}, "prompts": {"listChanged": False}},
                  "serverInfo": {"name": "my-servers", "version": "0.2"},
                  "instructions": MCP_INSTRUCTIONS}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": MCP_TOOLS}
    elif method == "tools/call":
        result = await call_tool(key, str(params.get("name")), params.get("arguments") or {})
    elif method == "prompts/list":
        result = {"prompts": mcp_prompt_list()}
    elif method == "prompts/get":
        try:
            result = mcp_prompt_get(params.get("name"), params.get("arguments"))
        except KeyError:
            return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32602, "message": "Unknown prompt"}}
        except ValueError as err:
            return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32602, "message": str(err)}}
    else:
        return {"jsonrpc": "2.0", "id": rpc_id,
                "error": {"code": -32601, "message": f"Unknown method {method}"}}
    return {"jsonrpc": "2.0", "id": rpc_id, "result": result}


async def mcp_endpoint(request):
    key = key_from_request(request)
    if key is None:
        return web.json_response({"error": "Missing or revoked AI key."}, status=401,
                                 headers={"WWW-Authenticate": "Bearer"})
    try:
        body = await request.json()
    except ValueError:
        return web.json_response({"jsonrpc": "2.0", "id": None,
                                  "error": {"code": -32700, "message": "Parse error"}}, status=400)
    messages = body if isinstance(body, list) else [body]
    replies = [r for r in [await handle_rpc(key, m) for m in messages] if r is not None]
    if not replies:
        return web.Response(status=202)
    return web.json_response(replies if isinstance(body, list) else replies[0])


async def mcp_not_streaming(request):
    return web.Response(status=405, headers={"Allow": "POST"})


# --- the owner's side, in the app

async def list_keys(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    rows = db.execute("SELECT id, name, mode, created, last_used FROM ai_keys "
                      "WHERE user_id = ? AND revoked = 0 ORDER BY created", (user["id"],)).fetchall()
    return web.json_response([dict(r) for r in rows])


async def new_key(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    data = await read_json(request)
    name = " ".join(str(data.get("name", "")).split())[:40] or "My AI"
    mode = data.get("mode") if data.get("mode") in KEY_MODES else "ask"
    key = "srvai_" + secrets.token_urlsafe(30)
    db.execute("INSERT INTO ai_keys(user_id, name, mode, key_hash, created, revoked) "
               "VALUES (?, ?, ?, ?, ?, 0)", (user["id"], name, mode, sha(key), now()))
    link = PUBLIC_URL + "mcp/" + key  # private connector link: the key is inside it
    slug = "".join(ch for ch in name.lower().replace(" ", "-") if ch.isalnum() or ch == "-") or "my-servers"
    return web.json_response({
        "name": name, "mode": mode, "link": link,
        "claude_code": f"claude mcp add --scope user --transport http {slug} {link}",
    })


async def revoke_key(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    kid = int(request.match_info["kid"])
    db.execute("UPDATE ai_keys SET revoked = 1 WHERE id = ? AND user_id = ?", (kid, user["id"]))
    # A revoked key's waiting requests must never run later.
    db.execute("UPDATE approvals SET status = 'expired' WHERE key_id = ? AND user_id = ? "
               "AND status = 'pending'", (kid, user["id"]))
    for aid, fut in list(approval_waiters.items()):
        row = db.execute("SELECT key_id FROM approvals WHERE id = ?", (aid,)).fetchone()
        if row and row["key_id"] == kid and not fut.done():
            fut.set_result("deny")
    return web.json_response({"ok": True})


async def list_approvals(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    tnow = now()
    db.execute("UPDATE approvals SET status = 'expired' WHERE status = 'pending' AND expires_at <= ?", (tnow,))
    rows = db.execute(
        "SELECT id, user_id, key_id, key_name, server_id, server_name, tool, summary, detail, "
        "protected, reason, status, created, expires_at, args_hash, tier "
        "FROM approvals WHERE user_id = ? AND status = 'pending' AND expires_at > ? "
        "ORDER BY created ASC",
        (user["id"], tnow),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["protected"] = bool(d["protected"])
        d["tier_label"] = TIER_LABELS.get(d.get("tier") if d.get("tier") is not None else 2, "")
        d["fingerprint"] = (d.pop("args_hash", "") or "")[:12]
        out.append(d)
    return web.json_response(out)


async def answer_approval(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    aid = request.match_info["aid"]
    row = db.execute("SELECT * FROM approvals WHERE id = ? AND user_id = ?",
                     (aid, user["id"])).fetchone()
    if not row:
        return error(404, "This request is no longer waiting.")
    if row["status"] != "pending" or float(row["expires_at"]) <= now():
        if row["status"] == "pending":
            db.execute("UPDATE approvals SET status = 'expired' WHERE id = ?", (aid,))
        return error(404, "This request is no longer waiting.")
    decision = (await read_json(request)).get("decision")
    if decision not in ("allow", "allow10", "deny"):
        return error(400, "Answer allow, allow10 or deny.")
    is_prot = bool(row["protected"])
    if is_prot and decision == "allow10":
        decision = "allow"

    fut = approval_waiters.get(aid)
    if fut is not None and not fut.done():
        new_status = "denied" if decision == "deny" else "approved"
        db.execute("UPDATE approvals SET status = ?, decision = ?, answered_at = ? WHERE id = ?",
                   (new_status, decision, now(), aid))
        fut.set_result(decision)
        return web.json_response({"ok": True, "status": new_status})

    # Wait already timed out (or hub restarted): handle directly from persistent queue.
    if decision == "deny":
        db.execute(
            "UPDATE approvals SET status = 'denied', decision = 'deny', answered_at = ? "
            "WHERE id = ? AND status = 'pending'",
            (now(), aid),
        )
        srv = db.execute("SELECT id, name FROM servers WHERE id = ?", (row["server_id"],)).fetchone()
        log_activity(user["id"], row["key_name"], srv, row["tool"], row["summary"], "denied")
        return web.json_response({"ok": True, "status": "denied"})

    if decision == "allow10" and not is_prot:
        trusted[(row["key_id"], row["server_id"])] = now() + TRUST_MINUTES * 60
    cur = db.execute(
        "UPDATE approvals SET status = 'running', decision = ?, answered_at = ? "
        "WHERE id = ? AND status = 'pending'",
        (decision, now(), aid),
    )
    if cur.rowcount == 0:
        return error(409, "This approval was already answered.")
    srv = db.execute("SELECT id, name FROM servers WHERE id = ?", (row["server_id"],)).fetchone()
    log_activity(user["id"], row["key_name"], srv, row["tool"], row["summary"], "approved")
    task = asyncio.create_task(_execute_deferred_approval(aid))
    try:
        await asyncio.wait_for(asyncio.shield(task), timeout=5.0)
    except asyncio.TimeoutError:
        pass
    latest = db.execute("SELECT status FROM approvals WHERE id = ?", (aid,)).fetchone()
    return web.json_response({"ok": True, "status": latest["status"] if latest else "running"})


async def push_vapid_key(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    vapid = ensure_vapid_keys()
    if not vapid:
        return error(503, "Web Push is not available on this hub.")
    return web.json_response({"publicKey": vapid["public_key"]})


async def push_subscribe(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    data = await read_json(request)
    endpoint = str(data.get("endpoint") or "").strip()
    keys = data.get("keys") if isinstance(data.get("keys"), dict) else {}
    p256dh = str(keys.get("p256dh") or "").strip()
    auth = str(keys.get("auth") or "").strip()
    if not endpoint.startswith(("https://", "http://127.0.0.1", "http://localhost")) or not p256dh or not auth:
        return error(400, "Invalid push subscription.")
    if len(endpoint) > 1000 or len(p256dh) > 300 or len(auth) > 200:
        return error(400, "Push subscription fields too long.")
    ua = str(request.headers.get("User-Agent") or "")[:200]
    db.execute(
        "INSERT INTO push_subscriptions(user_id, endpoint, p256dh, auth, user_agent, created) "
        "VALUES (?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(user_id, endpoint) DO UPDATE SET p256dh=excluded.p256dh, "
        "auth=excluded.auth, user_agent=excluded.user_agent",
        (user["id"], endpoint, p256dh, auth, ua, now()),
    )
    return web.json_response({"ok": True})


async def push_unsubscribe(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    data = await read_json(request)
    endpoint = str(data.get("endpoint") or "").strip()
    if endpoint:
        db.execute("DELETE FROM push_subscriptions WHERE user_id = ? AND endpoint = ?",
                   (user["id"], endpoint))
    return web.json_response({"ok": True})


async def push_test(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    res = await send_user_push(user["id"], {
        "title": "My Servers · Test notification",
        "body": "Push notifications are active on this device.",
        "tag": "myservers-test",
        "url": "./",
    })
    return web.json_response({"ok": True, **res})


async def list_activity(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    rows = db.execute("SELECT key_name, server_name, tool, summary, status, created FROM activity "
                      "WHERE user_id = ? ORDER BY id DESC LIMIT 100", (user["id"],)).fetchall()
    return web.json_response([dict(r) for r in rows])


async def list_alerts(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    cols = "id, server_id, server_name, akey, state, severity, title, body, detail, created, updated, resolved_at"
    active = db.execute(f"SELECT {cols} FROM alerts WHERE user_id = ? AND state = 'firing' "
                        "ORDER BY created DESC LIMIT 100", (user["id"],)).fetchall()
    recent = db.execute(f"SELECT {cols} FROM alerts WHERE user_id = ? AND state != 'firing' "
                        "ORDER BY updated DESC LIMIT 60", (user["id"],)).fetchall()
    return web.json_response({"active": [dict(r) for r in active], "recent": [dict(r) for r in recent]})


async def clear_alerts(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    db.execute("DELETE FROM alerts WHERE user_id = ? AND state != 'firing'", (user["id"],))
    return web.json_response({"ok": True})


async def verify_audit(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    # sqlite connection is bound to the event-loop thread; the scan is fast (indexed by id)
    return web.json_response({
        "audit_log": verify_chain("audit_log"),
        "activity": verify_chain("activity"),
    })


async def list_audit(request):
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    rows = db.execute(
        "SELECT actor_type, actor_name, server_id, server_name, action, target, status, "
        "client_ip, created FROM audit_log WHERE user_id = ? ORDER BY id DESC LIMIT 100",
        (user["id"],),
    ).fetchall()
    return web.json_response([dict(r) for r in rows])


# --------------------------------------------------------------------------- pages

async def app_page(request):
    return web.FileResponse(STATIC / "app.html", headers={"Cache-Control": "no-store"})


async def sw_js(request):
    return web.FileResponse(
        STATIC / "sw.js",
        headers={
            "Content-Type": "application/javascript",
            "Cache-Control": "no-store",
            "Service-Worker-Allowed": prefix(request),
        },
    )


async def update_server(request):
    """Owner-only, re-auth-gated trigger telling a Host agent to self-update."""
    user = current_user(request)
    if not user:
        return error(401, "Not signed in.")
    sid = request.match_info["sid"]
    server = owned_server(user, sid)
    if not server:
        return error(404, "No such server.")
    if "host" not in parse_capabilities(server["capabilities"]):
        return error(400, "Only Host servers support self-update.")
    if float(user["reauth_until"] or 0) <= now():
        return web.json_response({
            "error": "reauth_required",
            "message": "Re-enter your hub password to update the host agent.",
        }, status=403)
    ip = client_ip(request)
    if sid not in agents:
        log_audit(user["id"], "human", user["email"], server, "agent.update",
                  server["agent_version"] or "", "offline", ip)
        return error(503, "This server is offline.")
    try:
        res = await asyncio.wait_for(
            agent_json(sid, "POST", "/api/sys/update/apply", {}, extra_headers={"X-Hub-Reauth": "1"}),
            timeout=60,
        )
    except (RuntimeError, asyncio.TimeoutError) as err:
        log_audit(user["id"], "human", user["email"], server, "agent.update",
                  server["agent_version"] or "", f"failed: {str(err)[:50]}", ip)
        return error(getattr(err, "status", None) or 502, str(err) or "Agent update failed.")
    target_txt = f"{res.get('from_version', '?')} -> {res.get('to_version', '?')}"
    log_audit(user["id"], "human", user["email"], server, "agent.update", target_txt, "ok", ip)
    return web.json_response(res)


async def install_script(request):
    text = (STATIC / "install.sh").read_text().replace("__HUB_URL__", PUBLIC_URL)
    return web.Response(text=text, content_type="text/plain")


async def download_host_meta(request):
    meta_path = BUNDLE_DIR / "host-agent.json"
    if not meta_path.is_file():
        return error(404, "Host agent bundle metadata not available.")
    return web.FileResponse(meta_path, headers={"Content-Type": "application/json", "Cache-Control": "no-store"})


async def download_host_bundle(request):
    bundle_path = BUNDLE_DIR / "host-agent.tar.gz"
    if not bundle_path.is_file():
        return error(404, "Host agent bundle not available.")
    return web.FileResponse(bundle_path, headers={"Content-Type": "application/gzip", "Cache-Control": "no-store"})


PORT_NO_SESSION_PAGE = """<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Port session closed</title><body style="background:#111418;color:#e8ecf1;font:16px system-ui;
display:grid;place-items:center;height:100vh;margin:0;text-align:center"><div>
<h2>No active port forward</h2><p style="color:#9aa5b1">Open a port from your server's Ports tab first.</p>
<p><a style="color:#8fb6ff" href="{hub}">Back to My Servers</a></p></div>"""

PORT_EXPIRED_PAGE = """<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Link expired</title><body style="background:#111418;color:#e8ecf1;font:16px system-ui;
display:grid;place-items:center;height:100vh;margin:0;text-align:center"><div>
<h2>Port link invalid or expired</h2><p style="color:#9aa5b1">One-time port links expire in 60 seconds.
Go back and click Open again.</p>
<p><a style="color:#8fb6ff" href="{hub}">Back to My Servers</a></p></div>"""

PORT_EXITED_PAGE = """<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Port closed</title><body style="background:#111418;color:#e8ecf1;font:16px system-ui;
display:grid;place-items:center;height:100vh;margin:0;text-align:center"><div>
<h2>Port forward closed</h2><p style="color:#9aa5b1">Your port session cookie has been cleared.</p>
<p><a style="color:#8fb6ff" href="{hub}">Back to My Servers</a></p></div>"""


async def port_enter(request):
    ticket = request.query.get("t", "").strip()
    entry = port_tickets.pop(ticket, None) if ticket else None
    tnow = now()
    if not entry or entry["expires"] <= tnow:
        return web.Response(text=PORT_EXPIRED_PAGE.format(hub=PUBLIC_URL),
                            content_type="text/html", status=401)
    server = db.execute("SELECT id FROM servers WHERE id = ? AND owner_id = ?",
                        (entry["sid"], entry["user_id"])).fetchone()
    if not server:
        return web.Response(text=PORT_EXPIRED_PAGE.format(hub=PUBLIC_URL),
                            content_type="text/html", status=404)
    old_psid = request.cookies.get(PORT_COOKIE)
    if old_psid:
        port_sessions.pop(old_psid, None)
    for k in [k for k, v in port_sessions.items() if v["expires"] <= tnow]:
        port_sessions.pop(k, None)
    psid = secrets.token_urlsafe(32)
    port_sessions[psid] = {
        "user_id": entry["user_id"],
        "sid": entry["sid"],
        "port": entry["port"],
        "expires": tnow + PORT_SESSION_SECONDS,
    }
    resp = web.HTTPFound("/")
    secure = (
        request.headers.get("X-Forwarded-Proto") == "https"
        or request.secure
        or PORT_PUBLIC_URL.startswith("https://")
    )
    resp.set_cookie(PORT_COOKIE, psid, httponly=True, secure=secure, samesite="Lax",
                    path="/", max_age=PORT_SESSION_SECONDS)
    return resp


async def port_exit(request):
    psid = request.cookies.get(PORT_COOKIE)
    if psid:
        port_sessions.pop(psid, None)
    resp = web.Response(text=PORT_EXITED_PAGE.format(hub=PUBLIC_URL),
                        content_type="text/html", status=200)
    resp.del_cookie(PORT_COOKIE, path="/")
    return resp


async def port_ms_reserved(request):
    return error(404, "Not found.")


async def port_proxy(request):
    psid = request.cookies.get(PORT_COOKIE)
    tnow = now()
    sess = port_sessions.get(psid) if psid else None
    if sess and sess["expires"] <= tnow:
        port_sessions.pop(psid, None)
        sess = None
    if not sess:
        if request.method == "GET" and "text/html" in request.headers.get("Accept", ""):
            return web.Response(text=PORT_NO_SESSION_PAGE.format(hub=PUBLIC_URL),
                                content_type="text/html", status=401)
        return error(401, "No active port session.")
    server = db.execute("SELECT id, capabilities FROM servers WHERE id = ? AND owner_id = ?",
                        (sess["sid"], sess["user_id"])).fetchone()
    if not server:
        return error(404, "Server no longer available.")
    port = sess["port"]
    if port in DENIED_PORTS:
        return error(403, f"Port {port} is blocked from forwarding.")
    opened = await open_stream(sess["sid"])
    if opened is None:
        if request.method == "GET" and "text/html" in request.headers.get("Accept", ""):
            return web.Response(text=OFFLINE_PAGE.format(back=PUBLIC_URL),
                                content_type="text/html", status=503)
        return error(503, "This server is offline.")
    stream, finished = opened
    tail = request.match_info["tail"]
    target_path = "/" + tail.lstrip("/")
    if request.query_string:
        target_path += "?" + request.query_string
    agent_path = f"/_port/{port}{target_path}"
    headers = {
        k: v for k, v in request.headers.items()
        if k.lower() not in PORT_REQUEST_DROP and not k.lower().startswith("x-hub-")
    }
    filtered_cookie = filter_cookie_header(request.headers.get("Cookie", ""),
                                           {SESSION_COOKIE, PORT_COOKIE})
    if filtered_cookie:
        headers["Cookie"] = filtered_cookie
    headers["X-Hub-Port-Forward"] = "1"
    is_ws = request.headers.get("Upgrade", "").lower() == "websocket"
    try:
        await stream.send_json({"method": request.method, "path": agent_path,
                                "headers": headers, "ws": is_ws, "has_body": request.body_exists})
        if is_ws:
            return await pipe_websocket(request, stream)
        return await pipe_http(request, stream, port_mode=True, forward_port=port)
    finally:
        if not finished.done():
            finished.set_result(None)


async def serve_both(app, host, port, port_app, port_host, port_num):
    main_runner = web.AppRunner(app, access_log=None)
    await main_runner.setup()
    await web.TCPSite(main_runner, host, port).start()

    port_runner = web.AppRunner(port_app, access_log=None)
    await port_runner.setup()
    await web.TCPSite(port_runner, port_host, port_num).start()

    print(f"hub ready on {host}:{port}; port origin on {port_host}:{port_num}", flush=True)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass
    try:
        await stop.wait()
    finally:
        await port_runner.cleanup()
        await main_runner.cleanup()


def main():
    global db, DENIED_PORTS
    db = open_db()
    ensure_vapid_keys()
    host = os.environ.get("HOST", "0.0.0.0")
    port_host, port_num = parse_listen(PORT_LISTEN, host, 8096)
    DENIED_PORTS = compute_denied_ports(PORT, port_num)

    app = web.Application(middlewares=[csrf_middleware], client_max_size=1024 * 1024)
    app.add_routes([
        web.get("/", app_page),
        web.get("/sw.js", sw_js),
        web.get("/install.sh", install_script),
        web.get("/dl/host-agent.json", download_host_meta),
        web.get("/dl/host-agent.tar.gz", download_host_bundle),
        web.post("/api/signup", signup),
        web.post("/api/login", login),
        web.post("/api/logout", logout),
        web.post("/api/reauth", reauth),
        web.post("/api/2fa/setup", twofa_setup),
        web.post("/api/2fa/enable", twofa_enable),
        web.post("/api/2fa/disable", twofa_disable),
        web.get("/api/sessions", list_sessions),
        web.delete("/api/sessions/{sid}", revoke_session),
        web.get("/api/me", me),
        web.get("/api/servers", list_servers),
        web.get("/api/servers/badges", list_server_badges),
        web.post("/api/codes", new_code),
        web.get("/api/codes/{code}", code_status),
        web.patch("/api/servers/{sid}", rename_server),
        web.delete("/api/servers/{sid}", remove_server),
        web.post("/api/servers/{sid}/link", link_server),
        web.post("/api/servers/{sid}/update", update_server),
        web.post("/api/servers/{sid}/ports/{port}/open", open_port),
        web.post("/agent/claim", agent_claim),
        web.get("/agent/control", agent_control),
        web.get("/agent/stream/{rid}", agent_stream),
        web.post("/mcp", mcp_endpoint),
        web.get("/mcp", mcp_not_streaming),
        web.delete("/mcp", mcp_not_streaming),
        web.post("/mcp/{key}", mcp_endpoint),
        web.get("/mcp/{key}", mcp_not_streaming),
        web.delete("/mcp/{key}", mcp_not_streaming),
        web.get("/api/ai/keys", list_keys),
        web.post("/api/ai/keys", new_key),
        web.delete("/api/ai/keys/{kid}", revoke_key),
        web.get("/api/approvals", list_approvals),
        web.post("/api/approvals/{aid}", answer_approval),
        web.get("/api/push/vapid-public-key", push_vapid_key),
        web.post("/api/push/subscribe", push_subscribe),
        web.post("/api/push/unsubscribe", push_unsubscribe),
        web.post("/api/push/test", push_test),
        web.get("/api/activity", list_activity),
        web.get("/api/audit", list_audit),
        web.get("/api/audit/verify", verify_audit),
        web.get("/api/alerts", list_alerts),
        web.post("/api/alerts/clear", clear_alerts),
        web.get("/s/{sid}", add_slash),
        web.route("*", "/s/{sid}/{tail:.*}", proxy),
    ])

    port_app = web.Application(client_max_size=1024 * 1024)
    port_app.add_routes([
        web.get("/__ms/enter", port_enter),
        web.route("*", "/__ms/exit", port_exit),
        web.route("*", "/__ms/{tail:.*}", port_ms_reserved),
        web.route("*", "/{tail:.*}", port_proxy),
    ])

    asyncio.run(serve_both(app, host, PORT, port_app, port_host, port_num))


if __name__ == "__main__":
    main()
