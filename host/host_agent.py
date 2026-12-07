#!/usr/bin/env python3
"""Native host agent for My Servers (Phase 1 & 2: terminal, files, system controls).

Connects outbound to the hub (/agent/control and /agent/stream/{rid}) like
agent/connector.py, while serving an internal aiohttp application strictly on a
0600 Unix domain socket (/run/myservers/agent.sock). Exposes zero TCP ports.
"""
import argparse
import asyncio
import base64
import collections
import difflib
from datetime import datetime, timezone
import email.utils
import fcntl
import fnmatch
import grp
import hashlib
import ipaddress
import json
import os
import pty
import pwd
import re
import secrets
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import termios
import time
from pathlib import Path
from urllib.parse import urlparse

import aiohttp
from aiohttp import WSMsgType, web

# --------------------------------------------------------------------------- configuration & protection policy

VERSION = "2026.12.03-p6.1"
INSTALL_DIR = Path(os.environ.get("INSTALL_DIR", str(Path(__file__).resolve().parent)))
UPDATE_CHECK_INTERVAL = max(5, int(os.environ.get("UPDATE_CHECK_INTERVAL", str(6 * 3600))))
UPDATE_ROLLBACK_TIMEOUT = max(5, int(os.environ.get("UPDATE_ROLLBACK_TIMEOUT", "60")))

HUB_URL_ENV = os.environ.get("HUB_URL", "").strip()
HUB_STATE = Path(os.environ.get("HUB_STATE", "/etc/myservers/hub.json"))
SOCK_PATH = Path(os.environ.get("SOCK_PATH", "/run/myservers/agent.sock"))
DATA_DIR = Path(os.environ.get("DATA_DIR", "/var/lib/myservers"))
JOBS_DIR_MAX_BYTES = max(1024 * 1024, int(os.environ.get("JOBS_DIR_MAX_BYTES", str(200 * 1024 * 1024))))
DATA_LOG_MAX_BYTES = max(65536, int(os.environ.get("DATA_LOG_MAX_BYTES", str(10 * 1024 * 1024))))
DATA_LOG_KEEP = 2
TMUX_SOCKET = os.environ.get("TMUX_SOCKET", "myservers")
TMUX_BIN = shutil.which("tmux") or "/usr/bin/tmux"
SYSTEMD_RUN_BIN = shutil.which("systemd-run") or "/usr/bin/systemd-run"
SETPRIV_BIN = shutil.which("setpriv") or "/usr/bin/setpriv"
JOBS_DIR = Path(os.environ.get("JOBS_DIR", str(DATA_DIR / "jobs")))
AI_SESSIONS_DIR = Path(os.environ.get("AI_SESSIONS_DIR", str(DATA_DIR / "ai-sessions")))
JOB_SLICE = os.environ.get("JOB_SLICE", "myservers-jobs.slice").strip() or "myservers-jobs.slice"
JOB_UNIT_PREFIX = os.environ.get("JOB_UNIT_PREFIX", "myservers-job-").strip() or "myservers-job-"
TERM_SLICE = os.environ.get("TERM_SLICE", "myservers-term.slice").strip() or "myservers-term.slice"
TERM_UNIT_PREFIX = os.environ.get("TERM_UNIT_PREFIX", "myservers-term-").strip() or "myservers-term-"
JOB_LOG_MAX_BYTES = max(65536, int(os.environ.get("JOB_LOG_MAX_BYTES", str(50 * 1024 * 1024))))
AI_SESSION_IDLE_SECONDS = 1800
AI_SESSION_MAX = 8
JOB_TTL_SECONDS = 86400
AI_OUTPUT_LIMIT = 60_000
AI_READ_MAX_BYTES = 262144
STATIC = Path(__file__).resolve().parent / "static"

# Phase 2b configurable paths/commands (defaults target standard host locations; overridable for isolated tests).
CONFIG_BACKUP_DIR = Path(os.environ.get("CONFIG_BACKUP_DIR", str(DATA_DIR / "config-backups")))
NGINX_BIN = os.environ.get("NGINX_BIN", "").strip() or shutil.which("nginx") or "/usr/sbin/nginx"
NGINX_PREFIX = os.environ.get("NGINX_PREFIX", "").strip()
NGINX_CONF = os.environ.get("NGINX_CONF", "").strip()
NGINX_SITES_DIRS = [
    p.strip() for p in os.environ.get("NGINX_SITES_DIRS", "/etc/nginx/sites-enabled:/etc/nginx/conf.d").split(":")
    if p.strip()
]
NGINX_ERROR_LOG = os.environ.get("NGINX_ERROR_LOG", "/var/log/nginx/error.log").strip()
NGINX_TEST_CMD = os.environ.get("NGINX_TEST_CMD", "").strip()
NGINX_RELOAD_CMD = os.environ.get("NGINX_RELOAD_CMD", "").strip()
CONFIG_APPLY_ROOTS = [
    p.strip() for p in os.environ.get(
        "CONFIG_APPLY_ROOTS",
        NGINX_PREFIX if NGINX_PREFIX else "/etc/nginx",
    ).split(":")
    if p.strip()
]
CLEANUP_LOG_ROOT = os.environ.get("CLEANUP_LOG_ROOT", "/var/log").strip()
CLEANUP_APT_ARCHIVE_DIR = os.environ.get("CLEANUP_APT_ARCHIVE_DIR", "/var/cache/apt/archives").strip()
LOGROTATE_CONF = os.environ.get("LOGROTATE_CONF", "/etc/logrotate.conf").strip()
LOGROTATE_D_DIR = os.environ.get("LOGROTATE_D_DIR", "/etc/logrotate.d").strip()
APP_LOG_DIRS = [
    p.strip() for p in os.environ.get("APP_LOG_DIRS", "/var/log:/root/.pm2/logs:/opt").split(":")
    if p.strip()
]
UFW_BIN = os.environ.get("UFW_BIN", "").strip() or shutil.which("ufw") or "/usr/sbin/ufw"
CERTBOT_BIN = os.environ.get("CERTBOT_BIN", "").strip() or shutil.which("certbot") or "/usr/bin/certbot"
PM2_BIN = os.environ.get("PM2_BIN", "").strip() or shutil.which("pm2") or ""
IONICE_BIN = shutil.which("ionice") or ""
EXTRA_SNAPSHOT_LOGS = [
    p.strip() for p in os.environ.get("EXTRA_SNAPSHOT_LOGS", "").split(":")
    if p.strip()
]
HEALTH_BADGE_CACHE_SECONDS = int(os.environ.get("HEALTH_BADGE_CACHE_SECONDS", "600"))
DU_CACHE_SECONDS = int(os.environ.get("DU_CACHE_SECONDS", "300"))
PROTECTED_PUBLIC_DOMAINS = [
    d.strip() for d in os.environ.get("PROTECTED_PUBLIC_DOMAINS", "example.com").split(",")
    if d.strip()
]
PROTECTED_PM2_PATTERNS = ("pm2-root*",) + tuple(
    p.strip() for p in os.environ.get("EXTRA_PROTECTED_PM2", "").split(",") if p.strip()
)

CHUNK = 64 * 1024
MAX_MSG = 8 * 1024 * 1024
UPLOAD_CHUNK_SIZE = 2 * 1024 * 1024
MIN_FREE_BYTES = int(os.environ.get("MIN_FREE_MB", "3072")) * 1024 * 1024
MAX_EDIT_BYTES = 2 * 1024 * 1024
UPLOAD_TTL_SECONDS = 3600 * 6
DROP_HEADERS = {"host", "content-length", "transfer-encoding", "connection", "upgrade"}
PORT_ALLOWED_ADDRS = {"127.0.0.1", "::1", "0.0.0.0", "::"}
PORT_PROBE_TTL = 30
PORT_CONNECT_TIMEOUT = 5
PORT_REQ_DROP = DROP_HEADERS | {
    "proxy-authorization", "sec-websocket-key", "sec-websocket-version",
    "sec-websocket-extensions", "sec-websocket-protocol",
    "x-agent-internal", "x-forwarded-prefix", "x-forwarded-for",
    "x-forwarded-proto", "x-real-ip",
}
PORT_RESP_DROP = {"connection", "keep-alive", "transfer-encoding"}
PORT_PROBE_CACHE = {}  # port -> (monotonic_ts, scheme)
DENIED_FORWARD_PORTS = {22, 8095, 8096}
for _p in os.environ.get("FORWARD_DENY", "").split(","):
    _p = _p.strip()
    if _p.isdigit() and 1 <= int(_p) <= 65535:
        DENIED_FORWARD_PORTS.add(int(_p))

# Shared protection policy (Phase 1 file guard + Phase 2 service/docker controls + Phase 4 AI).
PROTECTED_UNIT_PATTERNS = (
    "pm2-root*",
    "nginx*",
    "docker*",
    "ssh*",
    "sshd*",
    "myservers-host*",
) + tuple(
    u.strip() for u in os.environ.get("EXTRA_PROTECTED_UNITS", "").split(",") if u.strip()
)
PROTECTED_CONTAINERS = (
    "workspace-hub",
    "workspace-proto",
    "workspace-1",
) + tuple(
    c.strip() for c in os.environ.get("EXTRA_PROTECTED_CONTAINERS", "").split(",") if c.strip()
)
EXTRA_PROTECTED_PATHS = tuple(
    os.path.normpath(os.path.abspath(p.strip()))
    for p in os.environ.get("EXTRA_PROTECTED_PATHS", "").split(":")
    if p.strip()
)
AI_PROTECTED_WRITE_PATHS = (
    "/etc/myservers",
    "/opt/myservers",
    "/etc/ssh",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/root/.ssh",
    "/etc/nginx",
    "/etc/letsencrypt",
    "/etc/systemd/system",
    "/etc/ufw",
) + EXTRA_PROTECTED_PATHS
PROTECTED_DELETE_EXACT = {
    "/",
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/boot",
    "/proc",
    "/sys",
    "/dev",
    "/var/lib/docker",
    "/root/.ssh",
    # Ancestors whose deletion would wipe /var/lib/docker or /root/.ssh.
    "/root",
    "/var",
    "/var/lib",
}
PROTECTED_DELETE_SUBTREES = (
    "/proc/",
    "/sys/",
    "/dev/",
    "/var/lib/docker/",
    "/root/.ssh/",
)
PROTECTED_RENAME_SUBTREES = PROTECTED_DELETE_SUBTREES + (
    "/usr/",
    "/bin/",
    "/sbin/",
    "/boot/",
)

# Per-process secret injected by our own hub-stream relay into Unix socket requests.
INTERNAL_TOKEN = secrets.token_urlsafe(24)

# In-memory state for active chunked uploads: upload_id -> metadata dict.
uploads = {}
term_meta_lock = asyncio.Lock()


def log(message):
    print(f"hub: {message}", flush=True)


def get_os_pretty_name():
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return f"{os.uname().sysname} {os.uname().release}"


def path_variants(target_path):
    """Return deduplicated normalized, realpath, and realpath-of-parent target variants."""
    norm = os.path.normpath(os.path.abspath(target_path))
    real = os.path.realpath(norm)
    variants = [norm, real]
    if norm != "/":
        parent_real = os.path.realpath(os.path.dirname(norm))
        via_parent = os.path.normpath(os.path.join(parent_real, os.path.basename(norm)))
        variants.append(via_parent)
    return list(dict.fromkeys(variants))


def _matches_lib_path(candidate, include_subtree=False):
    parts = candidate.split("/")
    if len(parts) < 2 or not parts[1].startswith("lib"):
        return False
    return include_subtree or len(parts) == 2


def is_protected_delete_path(target_path):
    """Return True if deleting target_path would remove a protected system path."""
    raw = str(target_path or "").strip()
    if not raw:
        return True
    for candidate in path_variants(raw):
        if candidate in PROTECTED_DELETE_EXACT:
            return True
        # Protect /lib, /lib32, /lib64, /libx32, etc.
        if _matches_lib_path(candidate, include_subtree=False):
            return True
        for prefix in PROTECTED_DELETE_SUBTREES:
            if candidate.startswith(prefix):
                return True
    return False


def is_protected_write_target(target_path):
    """Return True if writing/uploading to target_path hits a protected path or subtree."""
    return is_protected_delete_path(target_path)


def is_protected_rename_dst(target_path):
    """Return True if rename dst resolves to a protected path or protected system subtree."""
    raw = str(target_path or "").strip()
    if not raw:
        return True
    if is_protected_delete_path(raw):
        return True
    for candidate in path_variants(raw):
        if _matches_lib_path(candidate, include_subtree=True):
            return True
        for prefix in PROTECTED_RENAME_SUBTREES:
            if candidate.startswith(prefix):
                return True
    return False


def is_protected_existing_file(target_path):
    """Return True if an existing rename dst is a protected system/config file."""
    if is_protected_rename_dst(target_path):
        return True
    for candidate in path_variants(target_path):
        if candidate == "/etc" or candidate.startswith("/etc/"):
            return True
    return False


def json_error(status, error_msg, /, **extra):
    payload = {"error": error_msg}
    payload.update(extra)
    return web.json_response(payload, status=status)


async def read_json(request):
    try:
        data = await request.json()
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def is_reauth(request):
    return request.headers.get("X-Hub-Reauth") == "1"


# An older hub sends no X-Hub-Reauth-Left; assume a full unlock window (the hub's is 15 min).
REAUTH_FALLBACK_SECONDS = max(1, int(os.environ.get("REAUTH_FALLBACK_SECONDS", "900")))
TERM_UNLOCK_WARN_SECONDS = 60


def reauth_seconds_left(request):
    """Seconds left on the hub password unlock this request was made under (0 = not unlocked)."""
    if not is_reauth(request):
        return 0.0
    try:
        left = float(request.headers.get("X-Hub-Reauth-Left", ""))
    except ValueError:
        return float(REAUTH_FALLBACK_SECONDS)
    if left != left:  # NaN
        return 0.0
    return max(0.0, min(left, 4 * 3600.0))


# --------------------------------------------------------------------------- user & tmux helpers

def valid_shells():
    shells = set()
    try:
        for line in Path("/etc/shells").read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                shells.add(line)
    except OSError:
        pass
    return shells


def list_login_users():
    """Return login-capable host users (uid 0 or uid >= 1000 with a valid shell)."""
    allowed_shells = valid_shells()
    users = []
    for pw in pwd.getpwall():
        if pw.pw_uid != 0 and (pw.pw_uid < 1000 or pw.pw_name == "nobody"):
            continue
        shell = pw.pw_shell or ""
        if shell.endswith(("/nologin", "/false", "/sync", "/halt", "/shutdown")):
            continue
        if allowed_shells and shell not in allowed_shells and not os.path.exists(shell):
            continue
        users.append({
            "name": pw.pw_name,
            "uid": pw.pw_uid,
            "gid": pw.pw_gid,
            "home": pw.pw_dir,
            "shell": shell,
        })
    users.sort(key=lambda u: (0 if u["uid"] != 0 else 1, u["uid"]))
    return users


def resolve_user(username):
    for u in list_login_users():
        if u["name"] == username:
            return pwd.getpwnam(username)
    return None


def drop_privs_fn(pw, slave_fd=None):
    """Build a preexec_fn that attaches the controlling tty and drops to pw."""
    def _preexec():
        if slave_fd is not None:
            fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
        if pw.pw_uid != 0:
            os.initgroups(pw.pw_name, pw.pw_gid)
            os.setgid(pw.pw_gid)
            os.setuid(pw.pw_uid)
    return _preexec


def user_env(pw):
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        "TERM": "xterm-256color",
        "COLORTERM": "truecolor",
        "HOME": pw.pw_dir,
        "USER": pw.pw_name,
        "LOGNAME": pw.pw_name,
        "SHELL": pw.pw_shell or "/bin/bash",
        "LANG": os.environ.get("LANG", "C.UTF-8"),
    }
    return env


def meta_path():
    return DATA_DIR / "term-meta.json"


def load_term_meta():
    path = meta_path()
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_term_meta(meta):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    path = meta_path()
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(meta, indent=2))
    os.chmod(tmp, 0o600)
    tmp.replace(path)


async def _tmux_server_exists(pw):
    proc = await asyncio.create_subprocess_exec(
        TMUX_BIN, "-L", TMUX_SOCKET, "list-sessions",
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
        env=user_env(pw),
        preexec_fn=drop_privs_fn(pw) if pw.pw_uid != 0 else None,
    )
    await proc.wait()
    return proc.returncode == 0


async def run_tmux(pw, args):
    """Run a quick non-interactive tmux control command as pw.

    When starting a brand-new tmux server (no existing server on TMUX_SOCKET),
    launch it inside TERM_SLICE via systemd-run --scope so terminal workloads do
    not share myservers-host.service's 256M cgroup cap. Existing servers are
    attached/messaged directly without touching live sessions.
    """
    if (
        args
        and args[0] == "new-session"
        and os.geteuid() == 0
        and os.path.exists(SYSTEMD_RUN_BIN)
        and not await _tmux_server_exists(pw)
    ):
        scope_unit = f"{TERM_UNIT_PREFIX}{pw.pw_uid}-{secrets.token_hex(4)}"
        cmd = [
            SYSTEMD_RUN_BIN, "--scope", f"--slice={TERM_SLICE}",
            f"--unit={scope_unit}", "--quiet",
        ]
        if pw.pw_uid != 0 and os.path.exists(SETPRIV_BIN):
            cmd.extend([SETPRIV_BIN, f"--reuid={pw.pw_uid}", f"--regid={pw.pw_gid}", "--init-groups"])
            cmd.extend([TMUX_BIN, "-L", TMUX_SOCKET, *args])
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=user_env(pw),
                preexec_fn=lambda: os.nice(5),
            )
            out, err = await proc.communicate()
            return proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")
        if pw.pw_uid == 0:
            cmd.extend([TMUX_BIN, "-L", TMUX_SOCKET, *args])
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=user_env(pw),
                preexec_fn=lambda: os.nice(5),
            )
            out, err = await proc.communicate()
            return proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")

    proc = await asyncio.create_subprocess_exec(
        TMUX_BIN, "-L", TMUX_SOCKET, *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=user_env(pw),
        preexec_fn=drop_privs_fn(pw) if pw.pw_uid != 0 else None,
    )
    out, err = await proc.communicate()
    return proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


async def list_tmux_sessions_for_user(pw):
    rc, out, _ = await run_tmux(
        pw,
        ["list-sessions", "-F", "#{session_name}\t#{session_windows}\t#{session_attached}\t#{session_created}"],
    )
    if rc != 0:
        return {}
    found = {}
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 4 or not parts[0].startswith("ms-"):
            continue
        tid = parts[0][3:]
        found[tid] = {
            "id": tid,
            "user": pw.pw_name,
            "windows": int(parts[1] or 1),
            "attached": parts[2] != "0",
            "created": int(parts[3] or 0),
        }
    return found


async def collect_all_sessions():
    """Discover active ms-* tmux sessions across root and any users in metadata."""
    async with term_meta_lock:
        meta = load_term_meta()
    usernames = {"root"}
    for info in meta.values():
        if isinstance(info, dict) and info.get("user"):
            usernames.add(info["user"])
    # Also scan /tmp/tmux-<uid>/<TMUX_SOCKET> in case metadata was cleared.
    for sock in Path("/tmp").glob(f"tmux-*/{TMUX_SOCKET}"):
        try:
            uid = int(sock.parent.name.split("-", 1)[1])
            usernames.add(pwd.getpwuid(uid).pw_name)
        except (ValueError, KeyError, OSError):
            pass

    live = {}
    for uname in sorted(usernames):
        try:
            pw = pwd.getpwnam(uname)
        except KeyError:
            continue
        sessions = await list_tmux_sessions_for_user(pw)
        live.update(sessions)

    result = []
    changed = False
    async with term_meta_lock:
        meta = load_term_meta()
        for tid in list(meta.keys()):
            if tid not in live:
                meta.pop(tid, None)
                changed = True
        for tid, info in live.items():
            m = meta.get(tid, {})
            entry = {
                "id": tid,
                "name": m.get("name") or f"{info['user']}@{socket.gethostname().split('.')[0]}",
                "user": info["user"],
                "windows": info["windows"],
                "attached": info["attached"],
                "created": m.get("created") or info["created"] or time.time(),
                "last_attached": m.get("last_attached") or 0,
            }
            if tid not in meta:
                meta[tid] = entry
                changed = True
            result.append(entry)
        if changed:
            save_term_meta(meta)
    result.sort(key=lambda s: s["created"])
    return result


# --------------------------------------------------------------------------- terminal endpoints

async def term_users(request):
    users = list_login_users()
    non_root = next((u["name"] for u in users if u["uid"] != 0), None)
    default_user = non_root or (users[0]["name"] if users else "root")
    return web.json_response({
        "users": users,
        "default_user": default_user,
        "reauth_active": is_reauth(request),
    })


async def term_list_sessions(request):
    sessions = await collect_all_sessions()
    return web.json_response({
        "sessions": sessions,
        "reauth_active": is_reauth(request),
    })


async def term_create_session(request):
    data = await read_json(request)
    users = list_login_users()
    if not users:
        return json_error(500, "No valid login users found.")
    default_user = next((u["name"] for u in users if u["uid"] != 0), users[0]["name"])
    username = str(data.get("user") or default_user).strip()
    pw = resolve_user(username)
    if pw is None:
        return json_error(400, f"Invalid or non-login user: {username}")
    if pw.pw_uid == 0 and not is_reauth(request):
        return json_error(403, "reauth_required",
                          message="Re-enter your hub password to open a root terminal.")

    cols = max(20, min(int(data.get("cols") or 80), 400))
    rows = max(5, min(int(data.get("rows") or 24), 200))
    cwd = str(data.get("cwd") or "").strip()
    if not cwd or not os.path.isdir(cwd):
        cwd = pw.pw_dir if os.path.isdir(pw.pw_dir) else "/"
    tid = secrets.token_hex(4)
    tmux_name = f"ms-{tid}"
    name = " ".join(str(data.get("name") or "").split())[:40] or f"{pw.pw_name}"

    rc, _, err = await run_tmux(
        pw,
        ["new-session", "-d", "-s", tmux_name, "-x", str(cols), "-y", str(rows), "-c", cwd],
    )
    if rc != 0:
        return json_error(500, f"Failed to start tmux session: {err.strip()}")
    await run_tmux(pw, ["set-option", "-t", tmux_name, "status", "off"])
    await run_tmux(pw, ["set-option", "-t", tmux_name, "history-limit", "10000"])
    await run_tmux(pw, ["set-option", "-t", tmux_name, "default-terminal", "xterm-256color"])

    entry = {
        "id": tid,
        "name": name,
        "user": pw.pw_name,
        "created": time.time(),
        "last_attached": 0,
    }
    async with term_meta_lock:
        meta = load_term_meta()
        meta[tid] = entry
        save_term_meta(meta)
    return web.json_response(entry)


async def term_rename_session(request):
    tid = request.match_info["tid"]
    data = await read_json(request)
    name = " ".join(str(data.get("name") or "").split())[:40]
    if not name:
        return json_error(400, "Enter a tab name.")
    async with term_meta_lock:
        meta = load_term_meta()
        if tid not in meta:
            return json_error(404, "Terminal session not found.")
        meta[tid]["name"] = name
        save_term_meta(meta)
        return web.json_response(meta[tid])


async def term_delete_session(request):
    tid = request.match_info["tid"]
    sessions = await collect_all_sessions()
    sess = next((s for s in sessions if s["id"] == tid), None)
    if sess is None:
        return json_error(404, "Terminal session not found.")
    pw = resolve_user(sess["user"])
    if pw is not None:
        if pw.pw_uid == 0 and not is_reauth(request):
            return json_error(403, "reauth_required",
                              message="Re-enter your hub password to close a root terminal.")
        await run_tmux(pw, ["kill-session", "-t", f"ms-{tid}"])
    async with term_meta_lock:
        meta = load_term_meta()
        meta.pop(tid, None)
        save_term_meta(meta)
    return web.json_response({"ok": True})


def set_winsize(fd, rows, cols):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


async def term_ws(request):
    tid = request.match_info["tid"]
    sessions = await collect_all_sessions()
    sess = next((s for s in sessions if s["id"] == tid), None)
    if sess is None:
        return json_error(404, "Terminal session not found.")
    pw = resolve_user(sess["user"])
    if pw is None:
        return json_error(404, "Session user no longer exists.")
    # A root terminal lives only as long as the unlock it was opened under (nightly review M4).
    unlock_left = reauth_seconds_left(request) if pw.pw_uid == 0 else None
    if unlock_left is not None and unlock_left < 1:
        return json_error(403, "reauth_required",
                          message="Re-enter your hub password to attach to a root terminal.")
    unlock_deadline = time.monotonic() + unlock_left if unlock_left is not None else None

    cols = max(20, min(int(request.query.get("cols") or 80), 400))
    rows = max(5, min(int(request.query.get("rows") or 24), 200))

    ws = web.WebSocketResponse(heartbeat=25, max_msg_size=MAX_MSG)
    await ws.prepare(request)

    master_fd, slave_fd = pty.openpty()
    set_winsize(slave_fd, rows, cols)
    proc = None
    loop = asyncio.get_running_loop()
    read_queue = asyncio.Queue()
    reader_added = False
    writer_added = False
    write_buf = bytearray()

    def on_pty_read():
        try:
            data = os.read(master_fd, 65536)
        except OSError:
            data = b""
        if not data:
            if reader_added:
                loop.remove_reader(master_fd)
            read_queue.put_nowait(None)
            return
        read_queue.put_nowait(data)

    def on_pty_write():
        nonlocal writer_added
        if not write_buf:
            if writer_added:
                loop.remove_writer(master_fd)
                writer_added = False
            return
        try:
            n = os.write(master_fd, write_buf)
            del write_buf[:n]
        except BlockingIOError:
            return
        except OSError:
            write_buf.clear()
        if not write_buf and writer_added:
            loop.remove_writer(master_fd)
            writer_added = False

    def queue_pty_write(data):
        nonlocal writer_added
        if not data:
            return
        if not write_buf:
            try:
                n = os.write(master_fd, data)
                if n == len(data):
                    return
                write_buf.extend(data[n:])
            except BlockingIOError:
                write_buf.extend(data)
            except OSError:
                return
        else:
            write_buf.extend(data)
        if write_buf and not writer_added:
            loop.add_writer(master_fd, on_pty_write)
            writer_added = True

    try:
        proc = await asyncio.create_subprocess_exec(
            TMUX_BIN, "-L", TMUX_SOCKET, "attach-session", "-t", f"ms-{tid}",
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            start_new_session=True,
            env=user_env(pw),
            preexec_fn=drop_privs_fn(pw, slave_fd),
        )
        os.close(slave_fd)
        slave_fd = -1
        os.set_blocking(master_fd, False)
        loop.add_reader(master_fd, on_pty_read)
        reader_added = True

        async with term_meta_lock:
            meta = load_term_meta()
            if tid in meta:
                meta[tid]["last_attached"] = time.time()
                save_term_meta(meta)

        ready = {"op": "ready", "tid": tid, "user": pw.pw_name}
        if unlock_deadline is not None:
            ready["unlock_left"] = round(unlock_left)
        await ws.send_json(ready)

        def unlock_expired():
            return unlock_deadline is not None and time.monotonic() >= unlock_deadline

        async def expire_unlock():
            # Warn a minute ahead, then close the root terminal when the unlock runs out.
            # The tmux session keeps running; re-entering the password reattaches to it.
            warn_at = unlock_deadline - TERM_UNLOCK_WARN_SECONDS
            if warn_at > time.monotonic():
                await asyncio.sleep(warn_at - time.monotonic())
                if not ws.closed:
                    await ws.send_json({"op": "unlock_warning",
                                        "left": round(max(0.0, unlock_deadline - time.monotonic()))})
            await asyncio.sleep(max(0.0, unlock_deadline - time.monotonic()))
            await close_expired()

        async def close_expired():
            if not ws.closed:
                await ws.send_json({"op": "unlock_expired",
                                    "message": "Unlock expired - re-enter your password to keep using this root terminal."})
                await ws.close(code=4401, message=b"Unlock expired - re-enter your password")

        async def pump_stdout():
            while True:
                chunk = await read_queue.get()
                if chunk is None:
                    break
                await ws.send_bytes(chunk)
            code = await proc.wait()
            if not ws.closed:
                await ws.send_json({"op": "exit", "code": code})
                await ws.close()

        async def pump_stdin():
            async for msg in ws:
                if unlock_expired():
                    # Never forward keystrokes past the unlock, even if the timed close is racing.
                    await close_expired()
                    break
                if msg.type == WSMsgType.BINARY:
                    queue_pty_write(msg.data)
                elif msg.type == WSMsgType.TEXT:
                    try:
                        cmd = json.loads(msg.data)
                    except ValueError:
                        continue
                    op = cmd.get("op")
                    if op == "resize":
                        c = max(20, min(int(cmd.get("cols") or cols), 400))
                        r = max(5, min(int(cmd.get("rows") or rows), 200))
                        try:
                            set_winsize(master_fd, r, c)
                        except OSError:
                            pass
                    elif op == "ping":
                        await ws.send_json({"op": "pong", "t": cmd.get("t")})

        tasks = [
            asyncio.create_task(pump_stdout()),
            asyncio.create_task(pump_stdin()),
        ]
        if unlock_deadline is not None:
            tasks.append(asyncio.create_task(expire_unlock()))
        _, pending_tasks = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in pending_tasks:
            t.cancel()
        await asyncio.gather(*pending_tasks, return_exceptions=True)
    finally:
        if reader_added:
            try:
                loop.remove_reader(master_fd)
            except Exception:
                pass
        if writer_added:
            try:
                loop.remove_writer(master_fd)
            except Exception:
                pass
        if slave_fd >= 0:
            os.close(slave_fd)
        try:
            os.close(master_fd)
        except OSError:
            pass
        if proc is not None and proc.returncode is None:
            # Detach ONLY the attach-session client; the tmux session itself survives.
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), 2)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
    return ws


# --------------------------------------------------------------------------- file manager endpoints

def format_stat(st):
    mode_octal = f"{stat.S_IMODE(st.st_mode):04o}"
    try:
        owner = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        owner = str(st.st_uid)
    try:
        group = grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        group = str(st.st_gid)
    return {
        "size": st.st_size,
        "mode_octal": mode_octal,
        "mode_str": stat.filemode(st.st_mode),
        "uid": st.st_uid,
        "gid": st.st_gid,
        "owner": owner,
        "gid_name": group,
        "mtime": st.st_mtime,
    }


def prune_stale_uploads():
    cutoff = time.time() - UPLOAD_TTL_SECONDS
    for uid in list(uploads.keys()):
        info = uploads[uid]
        if info["updated"] < cutoff:
            uploads.pop(uid, None)
            try:
                Path(info["part_path"]).unlink(missing_ok=True)
            except OSError:
                pass


async def fs_list(request):
    raw_path = request.query.get("path", "/") or "/"
    show_hidden = request.query.get("hidden", "1") != "0"
    target = os.path.normpath(os.path.abspath(raw_path))
    if not os.path.exists(target):
        return json_error(404, f"Path does not exist: {target}")
    if not os.path.isdir(target):
        return json_error(400, f"Not a directory: {target}")

    entries = []
    try:
        with os.scandir(target) as it:
            for entry in it:
                if not show_hidden and entry.name.startswith("."):
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                is_link = stat.S_ISLNK(st.st_mode)
                is_dir = stat.S_ISDIR(st.st_mode) or (is_link and os.path.isdir(entry.path))
                kind = "link" if is_link else ("dir" if is_dir else "file")
                item = {
                    "name": entry.name,
                    "type": kind,
                    "is_dir": is_dir,
                    "link_target": os.readlink(entry.path) if is_link else "",
                }
                item.update(format_stat(st))
                entries.append(item)
    except PermissionError as err:
        return json_error(403, f"Permission denied: {err}")
    except OSError as err:
        return json_error(500, f"Cannot list directory: {err}")

    entries.sort(key=lambda e: (0 if e["is_dir"] else 1, e["name"].lower()))
    real = os.path.realpath(target)
    parent = os.path.dirname(target) if target != "/" else None
    free_bytes = shutil.disk_usage(real).free
    return web.json_response({
        "path": target,
        "realpath": real,
        "parent": parent,
        "free_bytes": free_bytes,
        "min_free_bytes": MIN_FREE_BYTES,
        "entries": entries,
    })


async def fs_stat(request):
    target = os.path.normpath(os.path.abspath(request.query.get("path", "")))
    if not target or not os.path.lexists(target):
        return json_error(404, "Path does not exist.")
    st = os.lstat(target)
    info = {
        "path": target,
        "realpath": os.path.realpath(target),
        "type": "link" if stat.S_ISLNK(st.st_mode) else ("dir" if stat.S_ISDIR(st.st_mode) else "file"),
        "is_text": False,
    }
    info.update(format_stat(st))
    if os.path.isfile(target):
        try:
            with open(target, "rb") as fh:
                sample = fh.read(8192)
            if b"\x00" not in sample:
                # Trim up to 3 trailing bytes in case 8192 cut a UTF-8 sequence.
                for trim in range(4):
                    try:
                        (sample[:-trim] if trim else sample).decode("utf-8")
                        info["is_text"] = True
                        break
                    except UnicodeDecodeError:
                        continue
        except OSError:
            pass
    return web.json_response(info)


async def fs_download(request):
    target = os.path.normpath(os.path.abspath(request.query.get("path", "")))
    if not target or not os.path.exists(target):
        return json_error(404, "File not found.")
    if not os.path.isfile(target):
        return json_error(400, "Not a regular file.")
    filename = os.path.basename(target).replace('"', "_")
    return web.FileResponse(
        target,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


async def fs_upload_init(request):
    prune_stale_uploads()
    data = await read_json(request)
    dir_path = os.path.normpath(os.path.abspath(str(data.get("dir") or "")))
    name = str(data.get("name") or "").strip()
    size = int(data.get("size") or 0)
    overwrite = bool(data.get("overwrite"))

    if not dir_path or not os.path.isdir(dir_path):
        return json_error(404, "Target folder does not exist.")
    if not name or "/" in name or "\\" in name or name in (".", ".."):
        return json_error(400, "Invalid filename.")
    if size < 0:
        return json_error(400, "Invalid file size.")

    target = os.path.normpath(os.path.abspath(os.path.join(dir_path, name)))
    if is_protected_write_target(target):
        return json_error(403, f"Refused: {target} is a protected system path.")
    if os.path.exists(target) and not overwrite:
        return json_error(409, f"File already exists: {name}")

    free = shutil.disk_usage(dir_path).free
    if free - size < MIN_FREE_BYTES:
        min_gb = MIN_FREE_BYTES / (1024 ** 3)
        return json_error(
            507,
            f"Not enough free disk space (must keep at least {min_gb:.1f} GB free).",
            free_bytes=free,
            min_free_bytes=MIN_FREE_BYTES,
        )

    upload_id = secrets.token_hex(12)
    part_path = os.path.join(dir_path, f".ms-upload-{upload_id}.part")
    try:
        with open(part_path, "wb"):
            pass
    except OSError as err:
        return json_error(500, f"Cannot create upload part file: {err}")

    uploads[upload_id] = {
        "id": upload_id,
        "dir": dir_path,
        "name": name,
        "target": target,
        "part_path": part_path,
        "size": size,
        "overwrite": overwrite,
        "received": 0,
        "updated": time.time(),
    }
    return web.json_response({
        "upload_id": upload_id,
        "chunk_size": UPLOAD_CHUNK_SIZE,
        "offset": 0,
    })


async def fs_upload_chunk(request):
    upload_id = request.match_info["uid"]
    info = uploads.get(upload_id)
    if not info:
        return json_error(404, "Upload session not found or expired.")
    try:
        offset = int(request.query.get("offset", "0"))
    except ValueError:
        return json_error(400, "Invalid offset.")
    if offset < 0:
        return json_error(400, "Negative offset.")

    part_path = info["part_path"]
    if not os.path.exists(part_path):
        uploads.pop(upload_id, None)
        return json_error(404, "Upload part file is missing.")

    written = 0
    try:
        with open(part_path, "r+b") as fh:
            fh.seek(offset)
            async for chunk in request.content.iter_chunked(CHUNK):
                if shutil.disk_usage(info["dir"]).free - len(chunk) < MIN_FREE_BYTES:
                    fh.close()
                    uploads.pop(upload_id, None)
                    Path(part_path).unlink(missing_ok=True)
                    return json_error(507, "Upload aborted: free disk space dropped below 3 GB guard.")
                fh.write(chunk)
                written += len(chunk)
    except OSError as err:
        return json_error(500, f"Write error: {err}")

    info["received"] = max(info["received"], offset + written)
    info["updated"] = time.time()
    return web.json_response({"received": written, "offset": offset + written})


async def fs_upload_finish(request):
    upload_id = request.match_info["uid"]
    info = uploads.get(upload_id)
    if not info:
        return json_error(404, "Upload session not found or expired.")
    part_path = info["part_path"]
    target = info["target"]
    if is_protected_write_target(target):
        uploads.pop(upload_id, None)
        Path(part_path).unlink(missing_ok=True)
        return json_error(403, f"Refused: {target} is a protected system path.")
    if not os.path.exists(part_path):
        uploads.pop(upload_id, None)
        return json_error(404, "Upload part file missing.")
    actual_size = os.path.getsize(part_path)
    if info["size"] and actual_size != info["size"]:
        return json_error(
            400,
            f"Incomplete upload: got {actual_size} bytes, expected {info['size']}.",
        )
    if os.path.exists(target) and not info["overwrite"]:
        return json_error(409, f"File already exists: {info['name']}")
    try:
        os.replace(part_path, target)
    except OSError as err:
        return json_error(500, f"Cannot finalize upload: {err}")
    uploads.pop(upload_id, None)
    return web.json_response({"path": target, "size": actual_size})


async def fs_upload_abort(request):
    upload_id = request.match_info["uid"]
    info = uploads.pop(upload_id, None)
    if info:
        Path(info["part_path"]).unlink(missing_ok=True)
    return web.json_response({"ok": True})


async def fs_read(request):
    target = os.path.normpath(os.path.abspath(request.query.get("path", "")))
    max_bytes = max(1024, min(int(request.query.get("max_bytes") or MAX_EDIT_BYTES), MAX_EDIT_BYTES))
    force = request.query.get("force") == "1"
    if not target or not os.path.exists(target):
        return json_error(404, "File not found.")
    if not os.path.isfile(target):
        return json_error(400, "Not a regular file.")
    st = os.stat(target)
    try:
        with open(target, "rb") as fh:
            raw = fh.read(max_bytes)
    except OSError as err:
        return json_error(500, f"Cannot read file: {err}")
    if b"\x00" in raw and not force:
        return json_error(400, "File appears to be binary.")
    try:
        text = raw.decode("utf-8", errors="replace" if force else "strict")
    except UnicodeDecodeError:
        return json_error(400, "File is not valid UTF-8 text.")
    return web.json_response({
        "path": target,
        "content": text,
        "size": st.st_size,
        "truncated": st.st_size > max_bytes,
        "mode_octal": f"{stat.S_IMODE(st.st_mode):04o}",
    })


async def fs_write(request):
    data = await read_json(request)
    raw_path = str(data.get("path") or "").strip()
    if not raw_path:
        return json_error(400, "Missing file path.")
    target = os.path.normpath(os.path.abspath(raw_path))
    if is_protected_write_target(target):
        return json_error(403, f"Refused: {target} is a protected system path.")
    content = data.get("content")
    if not isinstance(content, str):
        return json_error(400, "Content must be a string.")
    create = bool(data.get("create"))
    existed = os.path.lexists(target)
    if not existed and not create:
        return json_error(404, "File does not exist.")
    parent = os.path.dirname(target)
    if not os.path.isdir(parent):
        return json_error(404, "Parent directory does not exist.")

    encoded = content.encode("utf-8")
    if shutil.disk_usage(parent).free - len(encoded) < MIN_FREE_BYTES:
        return json_error(507, "Refused: free disk space would drop below 3 GB guard.")

    orig_stat = os.stat(target) if existed and os.path.isfile(target) else None
    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".ms-edit-", dir=parent)
        with os.fdopen(fd, "wb") as fh:
            fh.write(encoded)
        if orig_stat is not None:
            os.chmod(tmp_path, stat.S_IMODE(orig_stat.st_mode))
            if os.geteuid() == 0:
                os.chown(tmp_path, orig_stat.st_uid, orig_stat.st_gid)
        os.replace(tmp_path, target)
        tmp_path = None
    except OSError as err:
        return json_error(500, f"Cannot write file: {err}")
    finally:
        if tmp_path:
            Path(tmp_path).unlink(missing_ok=True)

    final_stat = os.stat(target)
    return web.json_response({
        "ok": True,
        "path": target,
        "size": final_stat.st_size,
        "mode_octal": f"{stat.S_IMODE(final_stat.st_mode):04o}",
    })


async def fs_mkdir(request):
    data = await read_json(request)
    raw_path = str(data.get("path") or "").strip()
    if not raw_path:
        return json_error(400, "Missing directory path.")
    target = os.path.normpath(os.path.abspath(raw_path))
    if os.path.lexists(target):
        return json_error(409, "Path already exists.")
    try:
        os.makedirs(target, exist_ok=False)
    except OSError as err:
        return json_error(500, f"Cannot create directory: {err}")
    return web.json_response({"ok": True, "path": target})


async def fs_rename(request):
    data = await read_json(request)
    src_raw = str(data.get("src") or "").strip()
    dst_raw = str(data.get("dst") or "").strip()
    if not src_raw or not dst_raw:
        return json_error(400, "Provide both src and dst paths.")
    src = os.path.normpath(os.path.abspath(src_raw))
    dst = os.path.normpath(os.path.abspath(dst_raw))
    if is_protected_delete_path(src):
        return json_error(403, f"Refused: {src} is a protected system path.")
    if is_protected_rename_dst(dst):
        return json_error(403, f"Refused: {dst} is a protected system path.")
    if not os.path.lexists(src):
        return json_error(404, f"Source not found: {src}")
    if os.path.lexists(dst):
        if is_protected_existing_file(dst):
            return json_error(403, f"Refused: {dst} is a protected system file.")
        if not data.get("overwrite"):
            return json_error(409, f"Destination already exists: {dst}")
    try:
        shutil.move(src, dst)
    except OSError as err:
        return json_error(500, f"Cannot rename/move: {err}")
    return web.json_response({"ok": True, "src": src, "dst": dst})


async def fs_delete(request):
    data = await read_json(request)
    paths = data.get("paths")
    if not isinstance(paths, list) or not paths:
        return json_error(400, "Provide a non-empty list of paths.")
    normalized = []
    for raw in paths:
        p = os.path.normpath(os.path.abspath(str(raw or "").strip()))
        if is_protected_delete_path(p):
            return json_error(403, f"Refused: {p} is a protected system path.")
        normalized.append(p)
    deleted = []
    for p in normalized:
        if not os.path.lexists(p):
            return json_error(404, f"Path not found: {p}")
        try:
            if os.path.isdir(p) and not os.path.islink(p):
                shutil.rmtree(p)
            else:
                os.unlink(p)
            deleted.append(p)
        except OSError as err:
            return json_error(500, f"Cannot delete {p}: {err}")
    return web.json_response({"ok": True, "deleted": deleted})


def is_virtual_fs_path(target_path):
    for candidate in path_variants(target_path):
        if candidate in ("/", "/proc", "/sys", "/dev"):
            return True
        if candidate.startswith(("/proc/", "/sys/", "/dev/")):
            return True
    return False


def _estimate_copy_size(src):
    if os.path.islink(src):
        return 0
    if not os.path.isdir(src):
        try:
            return os.lstat(src).st_size
        except OSError:
            return 0
    total = 0
    for root_dir, _, files in os.walk(src, followlinks=False):
        for fn in files:
            fp = os.path.join(root_dir, fn)
            try:
                if not os.path.islink(fp):
                    total += os.lstat(fp).st_size
            except OSError:
                pass
    return total


def _copy_sync(src, dst, overwrite):
    if os.path.islink(src):
        if overwrite and os.path.lexists(dst) and not os.path.isdir(dst):
            os.unlink(dst)
        os.symlink(os.readlink(src), dst)
    elif os.path.isdir(src):
        shutil.copytree(src, dst, symlinks=True, dirs_exist_ok=bool(overwrite))
    else:
        shutil.copy2(src, dst)


async def fs_copy(request):
    data = await read_json(request)
    src_raw = str(data.get("src") or "").strip()
    dst_raw = str(data.get("dst") or "").strip()
    overwrite = bool(data.get("overwrite"))
    if not src_raw or not dst_raw:
        return json_error(400, "Provide both src and dst paths.")
    src = os.path.normpath(os.path.abspath(src_raw))
    dst = os.path.normpath(os.path.abspath(dst_raw))
    if is_virtual_fs_path(src):
        return json_error(403, f"Refused: cannot copy special path {src}.")
    if is_protected_rename_dst(dst):
        return json_error(403, f"Refused: {dst} is a protected system path.")
    if not os.path.lexists(src):
        return json_error(404, f"Source not found: {src}")
    dst_parent = os.path.dirname(dst)
    if not os.path.isdir(dst_parent):
        return json_error(404, f"Destination parent folder does not exist: {dst_parent}")

    src_is_dir = os.path.isdir(src) and not os.path.islink(src)
    src_real = os.path.realpath(src)
    dst_real = os.path.realpath(dst)
    dst_parent_real = os.path.realpath(dst_parent)
    if src_real == dst_real or (src_is_dir and (dst_parent_real == src_real or dst_parent_real.startswith(src_real + "/"))):
        return json_error(400, "Cannot copy a folder into itself.")

    if os.path.lexists(dst):
        if is_protected_existing_file(dst):
            return json_error(403, f"Refused: {dst} is a protected system file.")
        if not overwrite:
            return json_error(409, f"Destination already exists: {dst}")
        dst_is_dir = os.path.isdir(dst) and not os.path.islink(dst)
        if src_is_dir != dst_is_dir:
            return json_error(400, "Cannot overwrite a folder with a file or vice versa.")

    loop = asyncio.get_running_loop()
    needed = await loop.run_in_executor(None, _estimate_copy_size, src)
    free = shutil.disk_usage(dst_parent).free
    if free - needed < MIN_FREE_BYTES:
        return json_error(507, "Refused: free disk space would drop below 3 GB guard.")

    try:
        await loop.run_in_executor(None, _copy_sync, src, dst, overwrite)
    except OSError as err:
        return json_error(500, f"Cannot copy: {err}")
    return web.json_response({"ok": True, "src": src, "dst": dst})


def _extract_target_paths(data):
    raw_list = data.get("paths")
    if isinstance(raw_list, list) and raw_list:
        items = raw_list
    elif data.get("path"):
        items = [data.get("path")]
    else:
        return []
    out = []
    for raw in items:
        s = str(raw or "").strip()
        if s:
            out.append(os.path.normpath(os.path.abspath(s)))
    return list(dict.fromkeys(out))


async def fs_chmod(request):
    data = await read_json(request)
    paths = _extract_target_paths(data)
    if not paths:
        return json_error(400, "Missing target path.")
    mode_raw = str(data.get("mode") or "").strip()
    if not re.fullmatch(r"0?[0-7]{3,4}", mode_raw):
        return json_error(400, "Invalid mode (use octal like 755 or 0644).")
    mode_int = int(mode_raw, 8)
    if not 0 <= mode_int <= 0o7777:
        return json_error(400, "Mode out of range.")
    recursive = bool(data.get("recursive"))

    for p in paths:
        if is_protected_rename_dst(p):
            return json_error(403, f"Refused: {p} is a protected system path.")
        if not os.path.lexists(p):
            return json_error(404, f"Path not found: {p}")

    changed = 0
    try:
        for p in paths:
            if os.path.islink(p):
                if len(paths) == 1:
                    return json_error(400, "Cannot chmod a symbolic link.")
                continue
            os.chmod(p, mode_int)
            changed += 1
            if recursive and os.path.isdir(p):
                for root_dir, dirs, files in os.walk(p, followlinks=False):
                    for name in dirs + files:
                        child = os.path.join(root_dir, name)
                        if os.path.islink(child) or is_protected_rename_dst(child):
                            continue
                        os.chmod(child, mode_int)
                        changed += 1
    except OSError as err:
        return json_error(500, f"Cannot chmod: {err}")
    return web.json_response({"ok": True, "mode_octal": f"{mode_int:04o}", "count": changed})


def _resolve_uid(val):
    if val is None:
        return -1
    s = str(val).strip()
    if not s:
        return -1
    if s.isdigit():
        return int(s)
    return pwd.getpwnam(s).pw_uid


def _resolve_gid(val):
    if val is None:
        return -1
    s = str(val).strip()
    if not s:
        return -1
    if s.isdigit():
        return int(s)
    return grp.getgrnam(s).gr_gid


async def fs_chown(request):
    data = await read_json(request)
    paths = _extract_target_paths(data)
    if not paths:
        return json_error(400, "Missing target path.")
    try:
        uid = _resolve_uid(data.get("owner"))
    except KeyError:
        return json_error(400, f"Unknown user: {data.get('owner')}")
    try:
        gid = _resolve_gid(data.get("group"))
    except KeyError:
        return json_error(400, f"Unknown group: {data.get('group')}")
    if uid == -1 and gid == -1:
        return json_error(400, "Provide owner and/or group.")
    recursive = bool(data.get("recursive"))

    for p in paths:
        if is_protected_rename_dst(p):
            return json_error(403, f"Refused: {p} is a protected system path.")
        if not os.path.lexists(p):
            return json_error(404, f"Path not found: {p}")

    changed = 0
    try:
        for p in paths:
            os.chown(p, uid, gid, follow_symlinks=False)
            changed += 1
            if recursive and os.path.isdir(p) and not os.path.islink(p):
                for root_dir, dirs, files in os.walk(p, followlinks=False):
                    for name in dirs + files:
                        child = os.path.join(root_dir, name)
                        if is_protected_rename_dst(child):
                            continue
                        os.chown(child, uid, gid, follow_symlinks=False)
                        changed += 1
    except OSError as err:
        return json_error(500, f"Cannot chown: {err}")
    return web.json_response({"ok": True, "uid": uid, "gid": gid, "count": changed})


async def fs_archive(request):
    raw_paths = []
    for v in request.query.getall("path", []):
        if v.strip():
            raw_paths.append(v.strip())
    paths_param = request.query.get("paths", "").strip()
    if paths_param:
        if paths_param.startswith("["):
            try:
                arr = json.loads(paths_param)
                if isinstance(arr, list):
                    raw_paths.extend(str(x).strip() for x in arr if str(x).strip())
            except ValueError:
                return json_error(400, "Invalid paths parameter.")
        else:
            raw_paths.append(paths_param)

    paths = list(dict.fromkeys(os.path.normpath(os.path.abspath(p)) for p in raw_paths if p))
    if not paths:
        return json_error(400, "Provide path or paths to archive.")
    for p in paths:
        if is_virtual_fs_path(p):
            return json_error(403, f"Refused: cannot archive special path {p}.")
        if not os.path.lexists(p):
            return json_error(404, f"Path not found: {p}")

    if len(paths) == 1:
        base_name = os.path.basename(paths[0]) or "archive"
    else:
        parent_name = os.path.basename(os.path.dirname(paths[0])) or "files"
        base_name = f"{parent_name}-bundle"
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", base_name).strip("._") or "archive"

    tar_args = ["tar", "-czf", "-"]
    for p in paths:
        parent = os.path.dirname(p) or "/"
        name = os.path.basename(p)
        tar_args.extend(["-C", parent, name])

    proc = await asyncio.create_subprocess_exec(
        *tar_args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
        preexec_fn=lambda: os.nice(15),
    )

    resp = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "application/gzip",
            "Content-Disposition": f'attachment; filename="{safe_name}.tar.gz"',
            "Cache-Control": "no-store",
        },
    )
    await resp.prepare(request)
    try:
        while True:
            chunk = await proc.stdout.read(CHUNK)
            if not chunk:
                break
            await resp.write(chunk)
        await resp.write_eof()
    finally:
        if proc.returncode is None:
            try:
                proc.terminate()
                await asyncio.wait_for(proc.wait(), 0.5)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
            except ProcessLookupError:
                pass
        else:
            await proc.wait()
    return resp


# --------------------------------------------------------------------------- Phase 2: system helpers & secret redaction

UNIT_RE = re.compile(r"^[A-Za-z0-9@._:-]+$")
CONTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
LOG_BATCH_MAX = 50
LOG_BATCH_INTERVAL = 0.2
LOG_BUFFER_MAX = 2000

SECRET_PATTERNS = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"), "[hidden private key]"),
    (re.compile(r"(?i)\b((?:set-)?cookie\s*:\s*)[^\r\n]+"), r"\1[hidden]"),
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,20}://[^/\s:@'\"]{1,80}:)[^@\s/'\"]{1,200}@"), r"\1[hidden]@"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[hidden token]"),
    (re.compile(r"\b(?:xox[abposr]-[A-Za-z0-9-]{10,}|(?:sk|rk|pk)_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{30,}|glpat-[A-Za-z0-9_-]{16,})\b"), "[hidden]"),
    (re.compile(r"(?i)(Authorization\s*:\s*Bearer\s+)\S+"), r"\1[hidden]"),
    (re.compile(r"(?i)(Authorization\s*:\s*(?:Basic|Token|Digest|ApiKey)\s+)\S+"), r"\1[hidden]"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{6,}"), "Bearer [hidden]"),
    (re.compile(r'(?i)(["\']?(?:password|passwd|pwd|secret|token|access_token|refresh_token|id_token|api_key|apikey|api_secret|client_secret|private_key|auth_token|session_token|aws_secret_access_key|aws_session_token)["\']?\s*[:=]\s*)(["\'])(?:\\.|[^"\'\\])*\2'), r'\1\2[hidden]\2'),
    (re.compile(r"(?i)\b(password|passwd|pwd|secret|token|access_token|refresh_token|id_token|api_key|apikey|api_secret|client_secret|private_key|auth_token|session_token|aws_secret_access_key|aws_session_token)(\s*[=:]\s*)([^\s,;\]})&\"']+)"), r"\1\2[hidden]"),
    (re.compile(r"(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY|CREDENTIALS?)[A-Z0-9_]*)(\s*[=:]\s*)(?!\[hidden)([^\s,;'\"]+)"), r"\1\2[hidden]"),
    (re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b"), "[hidden]"),
    (re.compile(r"\bsrvai_[A-Za-z0-9_-]{10,}\b"), "[hidden]"),
    (re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{16,})\b"), "[hidden]"),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "[hidden private key]"),
)


def redact_secrets(text):
    out = text
    for pat, repl in SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def is_protected_unit(unit):
    u = str(unit or "").strip()
    if not u:
        return False
    base = u.rsplit(".", 1)[0] if "." in u else u
    for pat in PROTECTED_UNIT_PATTERNS:
        pat_base = pat.rsplit(".", 1)[0] if "." in pat else pat
        if fnmatch.fnmatchcase(u, pat) or fnmatch.fnmatchcase(base, pat) or fnmatch.fnmatchcase(base, pat_base):
            return True
    return False


def is_self_unit(unit):
    u = str(unit or "").strip()
    base = u.rsplit(".", 1)[0] if "." in u else u
    return base == "myservers-host"


async def run_cmd(cmd, timeout=20, nice_val=0, ionice=False):
    def _pre():
        if nice_val:
            os.nice(nice_val)

    full_cmd = ["ionice", "-c3", *cmd] if (ionice and IONICE_BIN) else list(cmd)
    proc = await asyncio.create_subprocess_exec(
        *full_cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        preexec_fn=_pre if nice_val else None,
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return -1, "", f"Command timed out after {timeout}s."
    return proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


async def run_heavy_cmd(cmd, timeout=30):
    """Run an I/O- or CPU-heavy diagnostic command under nice 15 and ionice -c3."""
    return await run_cmd(cmd, timeout=timeout, nice_val=15, ionice=True)


async def canonical_unit(unit):
    """Resolve aliases (e.g. sshd -> ssh.service) so protection checks can't be skipped."""
    rc, out, _ = await run_cmd(["systemctl", "show", "-p", "Id", "--value", "--", unit], timeout=10)
    resolved = out.strip() if rc == 0 else ""
    return resolved or unit


async def canonical_container(name):
    """Resolve a container ID or ID prefix to its name so protection checks can't be skipped."""
    rc, out, _ = await run_cmd(
        ["docker", "inspect", "--type", "container", "--format", "{{.Name}}", "--", name], timeout=10)
    resolved = out.strip().lstrip("/") if rc == 0 else ""
    return resolved or name


# --------------------------------------------------------------------------- Phase 2: systemd services & timers

async def sys_services_list(request):
    (rc_u, out_u, err_u), (rc_f, out_f, _) = await asyncio.gather(
        run_cmd(["systemctl", "list-units", "--type=service,timer", "--all", "--output=json", "--no-pager"], timeout=15),
        run_cmd(["systemctl", "list-unit-files", "--type=service,timer", "--output=json", "--no-pager"], timeout=15),
    )
    if rc_u != 0 and not out_u.strip():
        return json_error(500, f"systemctl failed: {err_u.strip()}")

    enabled_map = {}
    try:
        for item in json.loads(out_f or "[]"):
            uf = item.get("unit_file")
            if uf:
                enabled_map[uf] = item.get("state") or ""
    except ValueError:
        pass

    units = {}
    try:
        loaded_list = json.loads(out_u or "[]")
    except ValueError:
        loaded_list = []

    for item in loaded_list:
        unit = item.get("unit") or ""
        if not unit:
            continue
        load_state = item.get("load") or ""
        if load_state == "not-found" and item.get("active") == "inactive":
            continue
        enabled = enabled_map.get(unit) or ("transient" if load_state == "loaded" else "")
        units[unit] = {
            "name": unit,
            "type": "timer" if unit.endswith(".timer") else "service",
            "load": load_state,
            "state": item.get("active") or "",
            "sub_state": item.get("sub") or "",
            "enabled": enabled,
            "description": item.get("description") or "",
            "protected": is_protected_unit(unit),
            "is_self": is_self_unit(unit),
        }

    for uf, st in enabled_map.items():
        if uf in units or "@." in uf or st in ("alias",):
            continue
        units[uf] = {
            "name": uf,
            "type": "timer" if uf.endswith(".timer") else "service",
            "load": "unloaded",
            "state": "inactive",
            "sub_state": "dead",
            "enabled": st,
            "description": "",
            "protected": is_protected_unit(uf),
            "is_self": is_self_unit(uf),
        }

    def _sort_key(u):
        rank = 0 if u["state"] == "failed" else (1 if u["state"] == "active" else 2)
        return (rank, u["name"].lower())

    items = sorted(units.values(), key=_sort_key)
    return web.json_response({"services": items})


async def sys_service_detail(request):
    unit = request.match_info["unit"]
    if not UNIT_RE.fullmatch(unit) or len(unit) > 200:
        return json_error(400, "Invalid unit name.")
    try:
        lines = max(10, min(int(request.query.get("lines") or 50), 500))
    except ValueError:
        lines = 50

    (rc_s, out_s, err_s), (rc_j, out_j, _) = await asyncio.gather(
        run_cmd(["systemctl", "show", unit, "--no-pager"], timeout=15),
        run_cmd(["journalctl", "-u", unit, "-n", str(lines), "--no-pager", "-o", "short-iso"], timeout=15),
    )
    if rc_s != 0 and not out_s.strip():
        return json_error(500, err_s.strip() or f"Cannot inspect {unit}")

    props = {}
    for line in out_s.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            props[k] = v
    if props.get("LoadState") == "not-found" and props.get("ActiveState") == "inactive":
        return json_error(404, f"Unit not found: {unit}")

    journal_lines = [redact_secrets(line) for line in out_j.splitlines()]
    wanted_keys = (
        "Id", "Description", "LoadState", "ActiveState", "SubState", "UnitFileState",
        "MainPID", "ExecMainStartTimestamp", "MemoryCurrent", "CPUUsageNSec",
        "TasksCurrent", "FragmentPath", "Result", "TriggerBy", "Triggers",
    )
    summary = {k: props.get(k, "") for k in wanted_keys if k in props}
    return web.json_response({
        "unit": unit,
        "protected": is_protected_unit(unit),
        "is_self": is_self_unit(unit),
        "properties": summary,
        "journal_lines": journal_lines,
    })


async def sys_service_action(request):
    unit = request.match_info["unit"]
    if not UNIT_RE.fullmatch(unit) or len(unit) > 200:
        return json_error(400, "Invalid unit name.")
    data = await read_json(request)
    action = str(data.get("action") or request.match_info.get("action") or "").strip().lower()
    if action not in ("start", "stop", "restart", "reload", "enable", "disable"):
        return json_error(400, "Unsupported service action.")
    real_unit = await canonical_unit(unit)
    if (is_self_unit(unit) or is_self_unit(real_unit)) and action in ("stop", "disable"):
        return json_error(403, "Refused: cannot stop or disable myservers-host from the app.")
    confirm = str(data.get("confirm") if data.get("confirm") is not None else (data.get("confirm_unit") or "")).strip()
    if (is_protected_unit(unit) or is_protected_unit(real_unit)) and confirm not in (unit, real_unit):
        return json_error(
            409,
            "confirm_required",
            unit=unit,
            action=action,
            message=f"Type exact unit name '{unit}' to confirm {action}.",
        )

    rc, out, err = await run_cmd(["systemctl", action, "--no-pager", "--", unit], timeout=30)
    if rc != 0:
        msg = err.strip() or out.strip() or f"systemctl {action} failed (exit {rc})"
        status = 404 if "not found" in msg.lower() or "not loaded" in msg.lower() else 500
        return json_error(status, msg)
    return web.json_response({"ok": True, "unit": unit, "action": action})


# --------------------------------------------------------------------------- Phase 2: host processes

def _docker_available():
    return bool(shutil.which("docker") and os.path.exists("/var/run/docker.sock"))


async def _container_id_map():
    if not _docker_available():
        return {}
    rc, out, _ = await run_cmd(["docker", "ps", "-a", "--no-trunc", "--format", "{{.ID}}\t{{.Names}}"], timeout=10)
    if rc != 0:
        return {}
    mapping = {}
    for line in out.splitlines():
        parts = line.split("\t", 1)
        if len(parts) == 2:
            mapping[parts[0].strip()] = parts[1].strip().lstrip("/")
    return mapping


def _protected_target_for_pid(pid, container_map=None):
    try:
        cg = Path(f"/proc/{pid}/cgroup").read_text()
    except OSError:
        return None
    for line in cg.splitlines():
        path = line.split(":", 2)[-1] if ":" in line else line
        for seg in path.split("/"):
            if not seg:
                continue
            if seg.startswith("docker-") and seg.endswith(".scope"):
                cid = seg[7:-6]
                cname = (container_map or {}).get(cid)
                if cname and cname in PROTECTED_CONTAINERS:
                    return cname
            if seg.endswith((".service", ".timer", ".socket")) and is_protected_unit(seg):
                return seg
        if "/docker/" in path:
            cid = path.split("/docker/", 1)[1].split("/", 1)[0]
            cname = (container_map or {}).get(cid)
            if cname and cname in PROTECTED_CONTAINERS:
                return cname
    return None


def _read_proc_ppid(pid):
    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    rparen = raw.rfind(")")
    if rparen == -1:
        return None
    fields = raw[rparen + 2:].split()
    if len(fields) < 2:
        return None
    try:
        return int(fields[1])
    except ValueError:
        return None


def _system_summary():
    load = ""
    try:
        load = " ".join(Path("/proc/loadavg").read_text().split()[:3])
    except OSError:
        pass
    mem_total = 0
    mem_avail = 0
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                mem_total = int(line.split()[1]) * 1024
            elif line.startswith("MemAvailable:"):
                mem_avail = int(line.split()[1]) * 1024
    except (OSError, ValueError):
        pass
    du = shutil.disk_usage("/")
    return {
        "loadavg": load,
        "mem_total_bytes": mem_total,
        "mem_used_bytes": max(0, mem_total - mem_avail),
        "disk_total_bytes": du.total,
        "disk_free_bytes": du.free,
    }


async def sys_processes_list(request):
    sort_by = request.query.get("sort", "cpu").lower()
    sort_flag = "--sort=-%mem" if sort_by == "mem" else "--sort=-%cpu"
    ps_task = run_cmd(
        ["ps", "-eo", "pid=,ppid=,user:32=,%cpu=,%mem=,rss=,stat=,etimes=,start_time=,args=", sort_flag],
        timeout=15,
    )
    cmap_task = _container_id_map()
    (rc, out, err), cmap = await asyncio.gather(ps_task, cmap_task)
    if rc != 0 and not out.strip():
        return json_error(500, f"ps failed: {err.strip()}")

    self_pid = os.getpid()
    parent_pid = os.getppid()
    procs = []
    for line in out.splitlines():
        parts = line.split(None, 9)
        if len(parts) < 10:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
            cpu = float(parts[3])
            mem = float(parts[4])
            rss_kb = int(parts[5])
            etimes = int(parts[7])
        except ValueError:
            continue
        raw_cmd = parts[9].strip()
        trunc = len(raw_cmd) > 180
        cmd_disp = (raw_cmd[:177] + "...") if trunc else raw_cmd
        is_kthread = (pid == 2 or ppid == 2)
        hard_refused = (pid <= 1 or is_kthread or pid == self_pid or (parent_pid > 1 and pid == parent_pid))
        prot_target = None if hard_refused else _protected_target_for_pid(pid, cmap)
        procs.append({
            "pid": pid,
            "ppid": ppid,
            "user": parts[2],
            "cpu": cpu,
            "mem": mem,
            "rss_kb": rss_kb,
            "stat": parts[6],
            "etimes": etimes,
            "start_time": parts[8],
            "command": cmd_disp,
            "truncated": trunc,
            "kernel_thread": is_kthread,
            "hard_protected": hard_refused,
            "protected_target": prot_target,
        })

    return web.json_response({
        "summary": _system_summary(),
        "processes": procs[:300],
        "total_count": len(procs),
        "self_pid": self_pid,
    })


SIGNAL_MAP = {
    "TERM": signal.SIGTERM,
    "SIGTERM": signal.SIGTERM,
    "KILL": signal.SIGKILL,
    "SIGKILL": signal.SIGKILL,
    "HUP": signal.SIGHUP,
    "SIGHUP": signal.SIGHUP,
    "INT": signal.SIGINT,
    "SIGINT": signal.SIGINT,
}


async def sys_process_signal(request):
    try:
        pid = int(request.match_info["pid"])
    except ValueError:
        return json_error(400, "Invalid PID.")
    if pid <= 0:
        return json_error(400, "Invalid PID.")

    data = await read_json(request)
    sig_raw = str(data.get("signal") or "").strip().upper()
    sig_num = SIGNAL_MAP.get(sig_raw)
    if sig_num is None:
        return json_error(400, "Signal must be TERM, KILL, or HUP.")

    if pid == 1:
        return json_error(403, "Refused: cannot signal PID 1.")
    if pid == os.getpid() or (os.getppid() > 1 and pid == os.getppid()):
        return json_error(403, "Refused: cannot signal the host agent or its parent process.")

    ppid = _read_proc_ppid(pid)
    if ppid is None:
        return json_error(404, f"Process {pid} not found.")
    if pid == 2 or ppid == 2:
        return json_error(403, "Refused: cannot signal kernel threads.")

    cmap = await _container_id_map()
    prot_target = _protected_target_for_pid(pid, cmap)
    confirm = str(data.get("confirm") or "").strip()
    if prot_target and confirm != prot_target:
        return json_error(
            409,
            "confirm_required",
            pid=pid,
            target=prot_target,
            message=f"PID {pid} belongs to protected '{prot_target}'. Type '{prot_target}' to confirm.",
        )

    try:
        os.kill(pid, sig_num)
    except ProcessLookupError:
        return json_error(404, f"Process {pid} no longer exists.")
    except PermissionError as err:
        return json_error(403, f"Permission denied: {err}")
    return web.json_response({"ok": True, "pid": pid, "signal": sig_num.name})


# --------------------------------------------------------------------------- Phase 2: Docker

async def sys_docker_list(request):
    if not _docker_available():
        return web.json_response({
            "available": False,
            "containers": [],
            "message": "Docker is not installed or /var/run/docker.sock is unavailable.",
        })

    (rc_ps, out_ps, err_ps), (rc_st, out_st, _) = await asyncio.gather(
        run_cmd(["docker", "ps", "-a", "--format", "{{json .}}"], timeout=15),
        run_cmd(["docker", "stats", "--no-stream", "--format", "{{json .}}"], timeout=15),
    )
    if rc_ps != 0:
        return json_error(500, err_ps.strip() or "docker ps failed.")

    stats_by_name = {}
    if rc_st == 0:
        for line in out_st.splitlines():
            try:
                st = json.loads(line)
            except ValueError:
                continue
            cname = (st.get("Name") or "").lstrip("/")
            if cname:
                stats_by_name[cname] = st

    containers = []
    for line in out_ps.splitlines():
        try:
            c = json.loads(line)
        except ValueError:
            continue
        name = (c.get("Names") or "").lstrip("/")
        st = stats_by_name.get(name, {})
        containers.append({
            "id": c.get("ID") or "",
            "name": name,
            "image": c.get("Image") or "",
            "status": c.get("Status") or "",
            "state": (c.get("State") or "").lower(),
            "ports": c.get("Ports") or "",
            "cpu": st.get("CPUPerc") or "-",
            "mem": st.get("MemUsage") or "-",
            "mem_perc": st.get("MemPerc") or "-",
            "pids": st.get("PIDs") or "-",
            "protected": name in PROTECTED_CONTAINERS,
        })
    return web.json_response({"available": True, "containers": containers})


async def sys_docker_logs(request):
    if not _docker_available():
        return json_error(503, "Docker is not installed.")
    name = request.match_info["name"]
    if not CONTAINER_RE.fullmatch(name) or len(name) > 128:
        return json_error(400, "Invalid container name.")
    try:
        lines = max(10, min(int(request.query.get("lines") or 100), 1000))
    except ValueError:
        lines = 100
    rc, out, err = await run_cmd(["docker", "logs", "--tail", str(lines), "--timestamps", name], timeout=15)
    combined = (out + ("\n" + err if err else "")).strip("\n")
    if rc != 0:
        status = 404 if "no such container" in combined.lower() else 500
        return json_error(status, combined or f"docker logs failed (exit {rc})")
    filtered = [redact_secrets(line) for line in combined.splitlines()]
    return web.json_response({"name": name, "lines": filtered})


async def sys_docker_action(request):
    if not _docker_available():
        return json_error(503, "Docker is not installed.")
    name = request.match_info["name"]
    if not CONTAINER_RE.fullmatch(name) or len(name) > 128:
        return json_error(400, "Invalid container name.")
    data = await read_json(request)
    action = str(data.get("action") or request.match_info.get("action") or "").strip().lower()
    if action == "rm":
        action = "remove"
    if action not in ("start", "stop", "restart", "remove"):
        return json_error(400, "Unsupported container action.")

    real_name = await canonical_container(name)
    is_prot = name in PROTECTED_CONTAINERS or real_name in PROTECTED_CONTAINERS
    if is_prot:
        name = real_name  # act on, and ask the user to type, the real name
    if is_prot and action == "remove":
        return json_error(403, f"Refused: protected container '{name}' cannot be removed from the app.")
    confirm = str(data.get("confirm") if data.get("confirm") is not None else (data.get("confirm_name") or "")).strip()
    if is_prot and action in ("stop", "restart") and confirm != name:
        return json_error(
            409,
            "confirm_required",
            name=name,
            action=action,
            message=f"Type exact container name '{name}' to confirm {action}.",
        )

    cmd = ["docker", "rm", "-f", name] if action == "remove" else ["docker", action, name]
    rc, out, err = await run_cmd(cmd, timeout=30)
    if rc != 0:
        msg = err.strip() or out.strip() or f"docker {action} failed (exit {rc})"
        status = 404 if "no such container" in msg.lower() else 500
        return json_error(status, msg)
    return web.json_response({"ok": True, "name": name, "action": action})


# --------------------------------------------------------------------------- Phase 2: live log tail WebSocket

async def sys_logs_ws(request):
    kind = request.query.get("kind", "").strip().lower()
    target = request.query.get("target", "").strip()
    try:
        lines = max(0, min(int(request.query.get("lines") or 100), 1000))
    except ValueError:
        lines = 100

    if kind == "unit":
        if not target or not UNIT_RE.fullmatch(target) or len(target) > 200:
            return json_error(400, "Invalid unit name.")
        cmd = ["journalctl", "-u", target, "-f", "-n", str(lines), "-o", "short-iso", "--no-pager"]
    elif kind == "docker":
        if not _docker_available():
            return json_error(503, "Docker is not installed.")
        if not target or not CONTAINER_RE.fullmatch(target) or len(target) > 128:
            return json_error(400, "Invalid container name.")
        cmd = ["docker", "logs", "-f", "--tail", str(lines), "--timestamps", target]
    elif kind == "file":
        if not target or not target.startswith("/"):
            return json_error(400, "File path must be absolute.")
        norm = os.path.normpath(os.path.abspath(target))
        if is_virtual_fs_path(norm):
            return json_error(403, f"Refused: cannot tail special path {norm}.")
        if not os.path.isfile(norm):
            return json_error(404, f"File not found or not a regular file: {norm}")
        cmd = ["tail", "-n", str(lines), "-F", norm]
    else:
        return json_error(400, "kind must be unit, docker, or file.")

    ws = web.WebSocketResponse(heartbeat=25, max_msg_size=MAX_MSG)
    await ws.prepare(request)

    proc = None
    line_buf = collections.deque(maxlen=LOG_BUFFER_MAX)
    has_data = asyncio.Event()
    dropped = 0
    eof = False

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            limit=1024 * 1024,
            preexec_fn=lambda: os.nice(15),
        )
        await ws.send_json({"op": "ready", "kind": kind, "target": target})

        async def read_proc():
            nonlocal dropped, eof
            while True:
                try:
                    raw = await proc.stdout.readline()
                except ValueError:
                    raw = await proc.stdout.read(65536)
                if not raw:
                    eof = True
                    has_data.set()
                    break
                text = redact_secrets(raw.decode("utf-8", "replace").rstrip("\r\n"))
                if len(line_buf) == LOG_BUFFER_MAX:
                    line_buf.popleft()
                    dropped += 1
                line_buf.append(text)
                has_data.set()

        async def send_batches():
            nonlocal dropped
            last_send = 0.0
            while True:
                await has_data.wait()
                wait_s = LOG_BATCH_INTERVAL - (time.monotonic() - last_send)
                if wait_s > 0:
                    await asyncio.sleep(wait_s)
                batch = []
                if dropped:
                    batch.append(f"[... {dropped} log lines dropped (rate capped) ...]")
                    dropped = 0
                while line_buf and len(batch) < LOG_BATCH_MAX:
                    batch.append(line_buf.popleft())
                if not line_buf:
                    has_data.clear()
                if batch:
                    last_send = time.monotonic()
                    await ws.send_json({"op": "lines", "lines": batch})
                if eof and not line_buf:
                    break
            code = await proc.wait()
            if not ws.closed:
                await ws.send_json({"op": "exit", "code": code})
                await ws.close()

        async def pump_ws_in():
            async for msg in ws:
                if msg.type == WSMsgType.TEXT:
                    try:
                        cmd_msg = json.loads(msg.data)
                    except ValueError:
                        continue
                    if cmd_msg.get("op") == "ping":
                        await ws.send_json({"op": "pong", "t": cmd_msg.get("t")})

        tasks = [
            asyncio.create_task(read_proc()),
            asyncio.create_task(send_batches()),
            asyncio.create_task(pump_ws_in()),
        ]
        _, pending_tasks = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        # If reader hit EOF before sender flushed remaining buffered lines, wait briefly for sender.
        if eof and not ws.closed and not tasks[2].done():
            await asyncio.wait([tasks[1], tasks[2]], return_when=asyncio.FIRST_COMPLETED)
        for t in tasks:
            if not t.done():
                t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        if proc is not None and proc.returncode is None:
            try:
                proc.terminate()
                await asyncio.wait_for(proc.wait(), 0.5)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
            except ProcessLookupError:
                pass
    return ws


# --------------------------------------------------------------------------- Phase 2b: Site Health

_nginx_apply_lock = asyncio.Lock()
_du_cache = {}          # real_path -> {"ts": monotonic, "data": dict}
_badge_cache = {}       # {"ts": monotonic, "data": dict}

_UNIT_IN_JOURNAL_RE = re.compile(r"systemd\[\d+\]:\s+([A-Za-z0-9@._:-]+\.service):\s+Scheduled restart job")
_OOM_PROC_RE = re.compile(r"Killed process\s+(\d+)\s+\(([^)]+)\)", re.IGNORECASE)
_OOM_MEMCG_RE = re.compile(r"task_memcg=([^\s,]+)")
_SSH_FROM_RE = re.compile(r"\bfrom\s+([0-9a-fA-F:.]+)\s+port\b")
_SSH_RHOST_RE = re.compile(r"\brhost=([0-9a-fA-F:.]+)\b")
_CERT_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_JOURNAL_SIZE_RE = re.compile(r"^[1-9][0-9]{0,5}[KMG]$")
_SIZE_TOKEN_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?B?)\b", re.IGNORECASE)


def _parse_size_str(text):
    m = _SIZE_TOKEN_RE.search(str(text or ""))
    if not m:
        return 0
    val = float(m.group(1))
    unit = (m.group(2) or "B").upper().rstrip("B")
    mult = {"": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4}.get(unit, 1)
    return int(val * mult)


def _tail_file_redacted(path, max_lines=30):
    p = Path(path)
    if not p.is_file():
        return []
    try:
        size = p.stat().st_size
        with p.open("rb") as fh:
            if size > 512 * 1024:
                fh.seek(-512 * 1024, os.SEEK_END)
            raw = fh.read().decode("utf-8", "replace")
        lines = raw.splitlines()[-max_lines:]
        return [redact_secrets(line) for line in lines]
    except OSError:
        return []


async def _mounted_disks():
    rc, out, _ = await run_cmd(
        ["df", "-P", "-B1", "-x", "tmpfs", "-x", "devtmpfs", "-x", "squashfs", "-x", "overlay", "-x", "efivarfs"],
        timeout=10,
    )
    disks = []
    if rc == 0:
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 6:
                continue
            mount = " ".join(parts[5:])
            if mount.startswith("/snap/"):
                continue
            try:
                total = int(parts[1])
                used = int(parts[2])
                avail = int(parts[3])
                pct = int(parts[4].rstrip("%"))
            except ValueError:
                continue
            status = "critical" if pct >= 90 else ("warn" if pct >= 80 else "ok")
            disks.append({
                "filesystem": parts[0],
                "total_bytes": total,
                "used_bytes": used,
                "avail_bytes": avail,
                "pct": pct,
                "mount": mount,
                "status": status,
            })
    return disks


def _memory_info():
    vals = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].endswith(":"):
                vals[parts[0][:-1]] = int(parts[1]) * 1024
    except (OSError, ValueError):
        pass
    total = vals.get("MemTotal", 0)
    avail = vals.get("MemAvailable", vals.get("MemFree", 0))
    used = max(0, total - avail)
    swap_total = vals.get("SwapTotal", 0)
    swap_free = vals.get("SwapFree", 0)
    swap_used = max(0, swap_total - swap_free)
    pct = round((used / total) * 100, 1) if total else 0.0
    return {
        "total_bytes": total,
        "used_bytes": used,
        "available_bytes": avail,
        "free_bytes": vals.get("MemFree", 0),
        "buffers_bytes": vals.get("Buffers", 0),
        "cached_bytes": vals.get("Cached", 0),
        "swap_total_bytes": swap_total,
        "swap_used_bytes": swap_used,
        "swap_free_bytes": swap_free,
        "pct": pct,
    }


async def _top_processes(sort_by="rss", limit=10):
    flag = "--sort=-%cpu" if sort_by == "cpu" else "--sort=-rss"
    rc, out, _ = await run_cmd(
        ["ps", "-eo", "pid=,user:32=,rss=,%mem=,%cpu=,comm=,args=", flag],
        timeout=10,
        nice_val=15,
    )
    items = []
    if rc != 0:
        return items
    for line in out.splitlines()[:limit]:
        parts = line.split(None, 6)
        if len(parts) < 6:
            continue
        try:
            items.append({
                "pid": int(parts[0]),
                "user": parts[1],
                "rss_kb": int(parts[2]),
                "mem_pct": float(parts[3]),
                "cpu_pct": float(parts[4]),
                "comm": parts[5],
                "command": redact_secrets((parts[6] if len(parts) > 6 else parts[5])[:160]),
            })
        except ValueError:
            continue
    return items


async def _oom_events_7d(limit=40):
    rc, out, _ = await run_heavy_cmd(
        ["journalctl", "-k", "--since", "-7d", "--no-pager", "-q",
         "--grep=killed process|out of memory", "--case-sensitive=false", "-o", "short-iso"],
        timeout=8,
    )
    if rc != 0 and not out.strip():
        # Fallback without --grep if journalctl lacks PCRE support.
        rc, raw, _ = await run_heavy_cmd(
            ["journalctl", "-k", "--since", "-7d", "--no-pager", "-q", "-o", "short-iso"],
            timeout=10,
        )
        out = "\n".join(
            ln for ln in raw.splitlines()
            if "killed process" in ln.lower() or "out of memory" in ln.lower()
        )
    events = []
    for line in out.splitlines():
        if not line.strip():
            continue
        parts = line.split(None, 2)
        ts = parts[0] if parts else ""
        m_proc = _OOM_PROC_RE.search(line)
        pid = int(m_proc.group(1)) if m_proc else None
        proc_name = m_proc.group(2) if m_proc else ""
        m_cg = _OOM_MEMCG_RE.search(line)
        unit = ""
        if m_cg:
            seg = m_cg.group(1).rstrip("/").rsplit("/", 1)[-1]
            if seg.endswith((".service", ".scope")):
                unit = seg
        events.append({
            "time": ts,
            "pid": pid,
            "process": proc_name or "-",
            "unit": unit or "kernel",
            "line": redact_secrets(line),
        })
    total = len(events)
    return {"total": total, "events": list(reversed(events[-limit:]))}


async def _pm2_apps():
    if not PM2_BIN or not os.path.exists(PM2_BIN):
        return {"available": False, "apps": []}
    rc, out, err = await run_cmd([PM2_BIN, "jlist"], timeout=10, nice_val=15)
    if rc != 0:
        return {"available": True, "apps": [], "error": err.strip() or "pm2 jlist failed"}
    try:
        raw = json.loads(out or "[]")
    except ValueError:
        return {"available": True, "apps": [], "error": "Invalid pm2 jlist output"}
    apps = []
    for item in raw:
        env = item.get("pm2_env") or {}
        monit = item.get("monit") or {}
        restarts = int(env.get("restart_time") or 0)
        unstable = int(env.get("unstable_restarts") or 0)
        status = str(env.get("status") or "unknown")
        apps.append({
            "name": item.get("name") or "",
            "pm_id": item.get("pm_id"),
            "pid": item.get("pid"),
            "status": status,
            "restarts": restarts,
            "unstable_restarts": unstable,
            "cpu": monit.get("cpu", 0),
            "memory": monit.get("memory", 0),
            "out_log": env.get("pm_out_log_path") or "",
            "err_log": env.get("pm_err_log_path") or "",
            "looping": unstable >= 3 or (restarts >= 10 and status != "online"),
            "protected": any(fnmatch.fnmatchcase(item.get("name") or "", p) for p in PROTECTED_PM2_PATTERNS),
        })
    return {"available": True, "apps": apps}


async def _restart_loops():
    rc_u, out_u, _ = await run_cmd(
        ["systemctl", "list-units", "--type=service", "--all", "--output=json", "--no-pager"],
        timeout=10,
        nice_val=15,
    )
    unit_names = []
    failed_units = []
    try:
        for item in json.loads(out_u or "[]"):
            u = item.get("unit") or ""
            if not u:
                continue
            if item.get("load") == "loaded":
                unit_names.append(u)
            if item.get("active") == "failed":
                failed_units.append({
                    "name": u,
                    "sub_state": item.get("sub") or "",
                    "description": item.get("description") or "",
                })
    except ValueError:
        pass

    nrestarts_map = {}
    for i in range(0, len(unit_names), 80):
        chunk = unit_names[i:i + 80]
        rc_s, out_s, _ = await run_cmd(
            ["systemctl", "show", "-p", "Id,NRestarts,ActiveState,SubState", "--", *chunk],
            timeout=10,
        )
        if rc_s == 0:
            cur = {}
            for line in out_s.splitlines() + [""]:
                if not line.strip():
                    if cur.get("Id"):
                        nrestarts_map[cur["Id"]] = {
                            "n_restarts": int(cur.get("NRestarts") or 0),
                            "active": cur.get("ActiveState") or "",
                            "sub": cur.get("SubState") or "",
                        }
                    cur = {}
                elif "=" in line:
                    k, v = line.split("=", 1)
                    cur[k] = v

    rc_j, out_j, _ = await run_heavy_cmd(
        ["journalctl", "--since", "-1h", "-t", "systemd", "--no-pager", "-q",
         "--grep=Scheduled restart job", "-o", "short-iso"],
        timeout=8,
    )
    if rc_j != 0 and not out_j.strip():
        rc_j, raw_j, _ = await run_heavy_cmd(
            ["journalctl", "--since", "-1h", "-t", "systemd", "--no-pager", "-q", "-o", "short-iso"],
            timeout=10,
        )
        out_j = "\n".join(ln for ln in raw_j.splitlines() if "Scheduled restart job" in ln)

    restarts_1h = collections.Counter()
    for line in out_j.splitlines():
        m = _UNIT_IN_JOURNAL_RE.search(line)
        if m:
            restarts_1h[m.group(1)] += 1

    systemd_items = []
    all_units = set(nrestarts_map.keys()) | set(restarts_1h.keys())
    for u in sorted(all_units):
        info = nrestarts_map.get(u, {})
        nr = info.get("n_restarts", 0)
        r1h = restarts_1h.get(u, 0)
        looping = r1h >= 3
        if nr > 0 or r1h > 0:
            systemd_items.append({
                "unit": u,
                "n_restarts": nr,
                "restarts_1h": r1h,
                "active": info.get("active", ""),
                "sub_state": info.get("sub", ""),
                "looping": looping,
            })
    systemd_items.sort(key=lambda x: (-int(x["looping"]), -x["restarts_1h"], -x["n_restarts"], x["unit"]))

    pm2_data = await _pm2_apps()
    flagged_systemd = [x for x in systemd_items if x["looping"]]
    flagged_pm2 = [x for x in pm2_data["apps"] if x["looping"]]
    return {
        "systemd": systemd_items,
        "pm2": pm2_data["apps"],
        "pm2_available": pm2_data["available"],
        "flagged_systemd": flagged_systemd,
        "flagged_pm2": flagged_pm2,
        "failed_units": failed_units,
    }


async def health_overview(request):
    disks_t = _mounted_disks()
    top_rss_t = _top_processes("rss", 10)
    oom_t = _oom_events_7d(30)
    loops_t = _restart_loops()
    disks, top_rss, oom, loops = await asyncio.gather(disks_t, top_rss_t, oom_t, loops_t)
    uptime_s = 0.0
    try:
        uptime_s = float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        pass
    load = [round(x, 2) for x in os.getloadavg()]
    return web.json_response({
        "hostname": socket.gethostname(),
        "os": get_os_pretty_name(),
        "uptime_seconds": int(uptime_s),
        "loadavg": load,
        "cpu_count": os.cpu_count() or 1,
        "disks": disks,
        "memory": _memory_info(),
        "top_rss": top_rss,
        "oom_events": oom,
        "restart_loops": loops,
        "failed_units": loops["failed_units"],
    })


async def health_du(request):
    raw_path = request.query.get("path", "/") or "/"
    refresh = request.query.get("refresh") == "1"
    target = os.path.normpath(os.path.abspath(raw_path))
    if is_virtual_fs_path(target) and target != "/":
        return json_error(403, f"Refused: cannot scan virtual path {target}.")
    if not os.path.isdir(target):
        return json_error(404, f"Directory not found: {target}")
    real = os.path.realpath(target)
    if real in ("/proc", "/sys", "/dev"):
        return json_error(403, f"Refused: cannot scan virtual path {real}.")

    now_mono = time.monotonic()
    cached = _du_cache.get(real)
    if not refresh and cached and (now_mono - cached["ts"]) < DU_CACHE_SECONDS:
        data = dict(cached["data"])
        data["cached"] = True
        return web.json_response(data)

    rc, out, err = await run_heavy_cmd(["du", "-x", "-B1", "--max-depth=1", real], timeout=60)
    if rc < 0:
        return json_error(504, err or "du timed out.")
    if rc != 0 and not out.strip():
        return json_error(500, err.strip() or "du failed.")

    total_bytes = 0
    children = []
    for line in out.splitlines():
        parts = line.split("\t", 1)
        if len(parts) != 2:
            continue
        try:
            sz = int(parts[0])
        except ValueError:
            continue
        p = parts[1].strip()
        if os.path.normpath(p) == real:
            total_bytes = sz
        else:
            children.append({"path": p, "name": os.path.basename(p) or p, "bytes": sz})
    if not total_bytes and children:
        total_bytes = sum(c["bytes"] for c in children)
    children.sort(key=lambda c: c["bytes"], reverse=True)
    for c in children:
        c["pct"] = round((c["bytes"] / total_bytes) * 100, 1) if total_bytes else 0.0

    payload = {
        "path": target,
        "realpath": real,
        "total_bytes": total_bytes,
        "entries": children[:50],
        "cached": False,
        "cached_at": time.time(),
    }
    _du_cache[real] = {"ts": now_mono, "data": payload}
    return web.json_response(payload)


# --------------------------------------------------------------------------- Phase 2b: Cleanup & Logrotate

def _scan_rotated_logs_sync():
    root = os.path.normpath(os.path.abspath(CLEANUP_LOG_ROOT))
    real_root = os.path.realpath(root)
    files = []
    total = 0
    if not os.path.isdir(real_root):
        return {"root": root, "count": 0, "total_bytes": 0, "files": []}
    for cur_dir, _, names in os.walk(real_root, followlinks=False):
        for fn in names:
            if not (fn.endswith(".gz") or fn.endswith(".1") or fn.endswith(".old")):
                continue
            fp = os.path.join(cur_dir, fn)
            try:
                if os.path.islink(fp):
                    continue
                fp_real = os.path.realpath(fp)
                if fp_real != real_root and not fp_real.startswith(real_root.rstrip("/") + "/"):
                    continue
                if is_protected_delete_path(fp_real):
                    continue
                st = os.lstat(fp)
                if not stat.S_ISREG(st.st_mode):
                    continue
                total += st.st_size
                files.append({"path": fp, "size": st.st_size})
            except OSError:
                continue
    files.sort(key=lambda x: x["size"], reverse=True)
    return {"root": root, "count": len(files), "total_bytes": total, "files": files[:200]}


def _scan_apt_cache_sync():
    root = os.path.normpath(os.path.abspath(CLEANUP_APT_ARCHIVE_DIR))
    total = 0
    count = 0
    if not os.path.isdir(root):
        return {"root": root, "count": 0, "total_bytes": 0}
    for sub in (root, os.path.join(root, "partial")):
        if not os.path.isdir(sub):
            continue
        try:
            with os.scandir(sub) as it:
                for entry in it:
                    if entry.name == "lock" or entry.is_symlink():
                        continue
                    if sub == root and not entry.name.endswith(".deb"):
                        continue
                    try:
                        if entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                            count += 1
                    except OSError:
                        pass
        except OSError:
            pass
    return {"root": root, "count": count, "total_bytes": total}


async def _journal_usage_info():
    rc, out, err = await run_heavy_cmd(["journalctl", "--disk-usage"], timeout=10)
    txt = (out or err).strip()
    cur_bytes = _parse_size_str(txt) if rc == 0 else 0
    return {"current_text": txt, "current_bytes": cur_bytes}


async def _scan_docker_cache():
    if not _docker_available():
        return {"available": False, "build_cache_bytes": 0, "dangling_images_count": 0,
                "dangling_images_bytes": 0, "total_bytes": 0}
    (rc_df, out_df, _), (rc_img, out_img, _), (rc_ps, out_ps, _) = await asyncio.gather(
        run_cmd(["docker", "system", "df", "--format", "{{json .}}"], timeout=12, nice_val=15),
        run_cmd(["docker", "images", "-f", "dangling=true", "--format", "{{json .}}"], timeout=10, nice_val=15),
        run_cmd(["docker", "ps", "-a", "--format", "{{.Image}}"], timeout=10),
    )
    in_use = {ln.strip() for ln in out_ps.splitlines() if ln.strip()} if rc_ps == 0 else set()
    build_bytes = 0
    if rc_df == 0:
        for line in out_df.splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if (row.get("Type") or "").lower() == "build cache":
                reclaim = str(row.get("Reclaimable") or "").split("(")[0].strip()
                build_bytes = _parse_size_str(reclaim)

    dangling = []
    dangling_bytes = 0
    if rc_img == 0:
        for line in out_img.splitlines():
            try:
                img = json.loads(line)
            except ValueError:
                continue
            repo = str(img.get("Repository") or "")
            img_id = str(img.get("ID") or "")
            if repo.startswith("workspace-") or img_id in in_use:
                continue
            sz = _parse_size_str(img.get("Size") or "0")
            dangling_bytes += sz
            dangling.append({"id": img_id, "size": sz})
    return {
        "available": True,
        "build_cache_bytes": build_bytes,
        "dangling_images_count": len(dangling),
        "dangling_images_bytes": dangling_bytes,
        "total_bytes": build_bytes + dangling_bytes,
        "note": "Build cache and dangling images only. Never removes volumes, in-use images, or workspace-* resources.",
    }


def _parse_logrotate_patterns_sync():
    patterns = []
    files = []
    if LOGROTATE_CONF and os.path.isfile(LOGROTATE_CONF):
        files.append(LOGROTATE_CONF)
    if LOGROTATE_D_DIR and os.path.isdir(LOGROTATE_D_DIR):
        try:
            for fn in sorted(os.listdir(LOGROTATE_D_DIR)):
                fp = os.path.join(LOGROTATE_D_DIR, fn)
                if os.path.isfile(fp) and not fn.startswith("."):
                    files.append(fp)
        except OSError:
            pass
    for fp in files:
        try:
            text = Path(fp).read_text(errors="replace")
        except OSError:
            continue
        depth = 0
        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            if depth == 0:
                if "{" in line:
                    head = line.split("{", 1)[0].strip()
                    depth += line.count("{") - line.count("}")
                    for tok in shlex.split(head, comments=False) if head else []:
                        if tok.startswith("/"):
                            patterns.append(tok)
                elif line.startswith("/"):
                    for tok in shlex.split(line, comments=False):
                        if tok.startswith("/"):
                            patterns.append(tok)
            else:
                depth = max(0, depth + line.count("{") - line.count("}"))
    return list(dict.fromkeys(patterns))


def _find_uncovered_app_logs_sync(extra_paths=None, threshold_bytes=100 * 1024 * 1024):
    patterns = _parse_logrotate_patterns_sync()
    seen = set()
    uncovered = []

    def _is_covered(path):
        for pat in patterns:
            if fnmatch.fnmatchcase(path, pat):
                return True
        return False

    def _maybe_add(fp):
        if fp in seen:
            return
        seen.add(fp)
        if fp.endswith((".gz", ".1", ".old", ".xz", ".bz2")):
            return
        try:
            st = os.lstat(fp)
        except OSError:
            return
        if not stat.S_ISREG(st.st_mode) or st.st_size < threshold_bytes:
            return
        if not _is_covered(fp):
            uncovered.append({"path": fp, "size": st.st_size})

    for root in APP_LOG_DIRS:
        if not root or not os.path.isdir(root):
            continue
        real_root = os.path.realpath(root)
        base_depth = real_root.rstrip("/").count("/")
        for cur_dir, dirs, files in os.walk(real_root, followlinks=False):
            if cur_dir.rstrip("/").count("/") - base_depth >= 4:
                dirs[:] = []
            dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("proc", "sys", "dev", "node_modules")]
            for fn in files:
                if not (fn.endswith(".log") or ".log." in fn or cur_dir.startswith("/var/log")):
                    continue
                _maybe_add(os.path.join(cur_dir, fn))

    for p in (extra_paths or []):
        if p:
            _maybe_add(p)

    uncovered.sort(key=lambda x: x["size"], reverse=True)
    return uncovered


async def health_cleanup_preview(request):
    j_size = request.query.get("journal_size", "500M").strip().upper() or "500M"
    if not _JOURNAL_SIZE_RE.fullmatch(j_size):
        return json_error(400, "Journal size must look like 500M or 1G.")
    loop = asyncio.get_running_loop()
    rot_t = loop.run_in_executor(None, _scan_rotated_logs_sync)
    apt_t = loop.run_in_executor(None, _scan_apt_cache_sync)
    j_t = _journal_usage_info()
    doc_t = _scan_docker_cache()
    pm2_t = _pm2_apps()
    rotated, apt_cache, journal, docker_cache, pm2_data = await asyncio.gather(rot_t, apt_t, j_t, doc_t, pm2_t)

    pm2_logs = []
    for app in pm2_data.get("apps", []):
        for k in ("out_log", "err_log"):
            if app.get(k):
                pm2_logs.append(app[k])
    uncovered = await loop.run_in_executor(None, _find_uncovered_app_logs_sync, pm2_logs)

    target_bytes = _parse_size_str(j_size)
    reclaimable_j = max(0, journal["current_bytes"] - target_bytes) if journal["current_bytes"] else 0
    journal["target_size"] = j_size
    journal["reclaimable_bytes"] = reclaimable_j

    return web.json_response({
        "dry_run": True,
        "rotated_logs": rotated,
        "journal": journal,
        "apt_cache": apt_cache,
        "docker_cache": docker_cache,
        "logrotate_uncovered": uncovered,
    })


async def health_cleanup_run(request):
    data = await read_json(request)
    if data.get("confirm") is not True:
        return json_error(400, "Confirmation required to delete cleanup items.")
    cats = data.get("categories")
    if not isinstance(cats, list) or not cats:
        return json_error(400, "Select at least one cleanup category.")
    valid = {"rotated_logs", "journal", "apt_cache", "docker_cache"}
    chosen = [str(c).strip() for c in cats if str(c).strip() in valid]
    if not chosen:
        return json_error(400, "No valid cleanup categories selected.")

    results = {}
    if "rotated_logs" in chosen:
        def _delete_rotated():
            scan = _scan_rotated_logs_sync()
            real_root = os.path.realpath(os.path.normpath(os.path.abspath(CLEANUP_LOG_ROOT)))
            deleted_count = 0
            freed = 0
            errors = []
            for cur_dir, _, names in os.walk(real_root, followlinks=False):
                for fn in names:
                    if not (fn.endswith(".gz") or fn.endswith(".1") or fn.endswith(".old")):
                        continue
                    fp = os.path.join(cur_dir, fn)
                    try:
                        if os.path.islink(fp):
                            continue
                        fp_real = os.path.realpath(fp)
                        if fp_real != real_root and not fp_real.startswith(real_root.rstrip("/") + "/"):
                            continue
                        if is_protected_delete_path(fp_real):
                            continue
                        st = os.lstat(fp)
                        if not stat.S_ISREG(st.st_mode):
                            continue
                        os.unlink(fp)
                        deleted_count += 1
                        freed += st.st_size
                    except OSError as err:
                        errors.append(f"{fp}: {err}")
            return {"ok": len(errors) == 0, "deleted_count": deleted_count, "freed_bytes": freed,
                    "scanned_sample": scan["count"], "errors": errors[:10]}
        results["rotated_logs"] = await asyncio.get_running_loop().run_in_executor(None, _delete_rotated)

    if "journal" in chosen:
        j_size = str(data.get("journal_size") or "500M").strip().upper()
        if not _JOURNAL_SIZE_RE.fullmatch(j_size):
            return json_error(400, "Journal size must look like 500M or 1G.")
        before = await _journal_usage_info()
        rc, out, err = await run_heavy_cmd(["journalctl", f"--vacuum-size={j_size}"], timeout=30)
        after = await _journal_usage_info()
        results["journal"] = {
            "ok": rc == 0,
            "target_size": j_size,
            "before_bytes": before["current_bytes"],
            "after_bytes": after["current_bytes"],
            "freed_bytes": max(0, before["current_bytes"] - after["current_bytes"]),
            "output": redact_secrets((out + "\n" + err).strip()),
        }

    if "apt_cache" in chosen:
        before = await asyncio.get_running_loop().run_in_executor(None, _scan_apt_cache_sync)
        rc, out, err = await run_heavy_cmd(["apt-get", "clean"], timeout=30)
        after = await asyncio.get_running_loop().run_in_executor(None, _scan_apt_cache_sync)
        results["apt_cache"] = {
            "ok": rc == 0,
            "freed_bytes": max(0, before["total_bytes"] - after["total_bytes"]),
            "output": redact_secrets((out + "\n" + err).strip()),
        }

    if "docker_cache" in chosen:
        if not _docker_available():
            results["docker_cache"] = {"ok": False, "error": "Docker is not installed."}
        else:
            # Strictly build cache and dangling images only; never volumes, never -a, never workspace-*.
            rc_b, out_b, err_b = await run_heavy_cmd(["docker", "builder", "prune", "-f"], timeout=45)
            rc_i, out_i, err_i = await run_heavy_cmd(["docker", "image", "prune", "-f"], timeout=45)
            results["docker_cache"] = {
                "ok": rc_b == 0 and rc_i == 0,
                "builder_output": redact_secrets((out_b + "\n" + err_b).strip()),
                "image_output": redact_secrets((out_i + "\n" + err_i).strip()),
            }

    _du_cache.clear()
    _badge_cache.clear()
    return web.json_response({"ok": True, "categories": chosen, "results": results})


# --------------------------------------------------------------------------- Phase 2b: Safe Config Apply & App Restart

def _nginx_test_cmd():
    if NGINX_TEST_CMD:
        return shlex.split(NGINX_TEST_CMD)
    if NGINX_PREFIX:
        cmd = [NGINX_BIN, "-p", NGINX_PREFIX]
        if NGINX_CONF:
            cmd.extend(["-c", NGINX_CONF])
        cmd.append("-t")
        return cmd
    return [NGINX_BIN, "-t"]


def _nginx_reload_cmd():
    if NGINX_RELOAD_CMD:
        return shlex.split(NGINX_RELOAD_CMD)
    if NGINX_PREFIX:
        cmd = [NGINX_BIN, "-p", NGINX_PREFIX]
        if NGINX_CONF:
            cmd.extend(["-c", NGINX_CONF])
        cmd.extend(["-s", "reload"])
        return cmd
    return ["systemctl", "reload", "--no-pager", "nginx"]


def _is_allowed_config_path(target_path):
    if not target_path or is_virtual_fs_path(target_path) or is_protected_delete_path(target_path):
        return False
    norm = os.path.normpath(os.path.abspath(target_path))
    real = os.path.realpath(norm)
    for root in CONFIG_APPLY_ROOTS:
        r_real = os.path.realpath(os.path.normpath(os.path.abspath(root)))
        if real == r_real or real.startswith(r_real.rstrip("/") + "/"):
            return True
        if norm == r_real or norm.startswith(r_real.rstrip("/") + "/"):
            return True
    return False


def _backup_group_dir(real_path):
    h = hashlib.sha256(real_path.encode("utf-8")).hexdigest()[:16]
    safe_base = re.sub(r"[^A-Za-z0-9._-]+", "_", os.path.basename(real_path)).strip("._") or "config"
    return CONFIG_BACKUP_DIR / f"{h}_{safe_base}"


def _load_backup_index(group_dir):
    idx = group_dir / "index.json"
    if not idx.is_file():
        return []
    try:
        data = json.loads(idx.read_text())
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def _save_backup_index(group_dir, items):
    idx = group_dir / "index.json"
    tmp = idx.with_suffix(".tmp")
    tmp.write_text(json.dumps(items, indent=2))
    os.chmod(tmp, 0o600)
    tmp.replace(idx)


def _create_config_backup(orig_path, real_path, raw_bytes):
    group_dir = _backup_group_dir(real_path)
    group_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(CONFIG_BACKUP_DIR, 0o700)
    os.chmod(group_dir, 0o700)
    ts_str = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    bid = f"{ts_str}_{secrets.token_hex(3)}"
    bak_file = group_dir / f"{bid}.bak"
    bak_file.write_bytes(raw_bytes)
    os.chmod(bak_file, 0o600)

    items = _load_backup_index(group_dir)
    entry = {
        "id": bid,
        "path": orig_path,
        "real_path": real_path,
        "file": bak_file.name,
        "created": time.time(),
        "size": len(raw_bytes),
        "sha256": hashlib.sha256(raw_bytes).hexdigest()[:16],
    }
    items.insert(0, entry)
    # Keep last 20 backups per file.
    for old in items[20:]:
        try:
            (group_dir / old["file"]).unlink(missing_ok=True)
        except OSError:
            pass
    _save_backup_index(group_dir, items[:20])
    return entry


def _write_bytes_preserving_meta(real_path, payload_bytes, orig_stat):
    parent = os.path.dirname(real_path)
    fd, tmp_path = tempfile.mkstemp(prefix=".ms-cfg-", dir=parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload_bytes)
        if orig_stat is not None:
            os.chmod(tmp_path, stat.S_IMODE(orig_stat.st_mode))
            if os.geteuid() == 0:
                os.chown(tmp_path, orig_stat.st_uid, orig_stat.st_gid)
        os.replace(tmp_path, real_path)
        tmp_path = None
    finally:
        if tmp_path:
            Path(tmp_path).unlink(missing_ok=True)


async def _health_check_url(url, host_header="", timeout_s=5):
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False, f"Invalid health URL: {url}"
    headers = {"User-Agent": "myservers-healthcheck/1.0"}
    if host_header:
        headers["Host"] = host_header
    timeout = aiohttp.ClientTimeout(total=timeout_s)
    try:
        async with aiohttp.ClientSession(timeout=timeout) as sess:
            async with sess.get(url, headers=headers, allow_redirects=False) as resp:
                if resp.status >= 500:
                    return False, f"HTTP {resp.status}"
                return True, f"HTTP {resp.status}"
    except asyncio.TimeoutError:
        return False, f"Timed out after {timeout_s}s"
    except (aiohttp.ClientError, OSError) as err:
        return False, f"{type(err).__name__}: {err}"


def _list_nginx_config_files():
    seen = set()
    files = []
    candidates = []
    if NGINX_CONF and os.path.isfile(NGINX_CONF):
        candidates.append(NGINX_CONF)
    elif not NGINX_PREFIX and os.path.isfile("/etc/nginx/nginx.conf"):
        candidates.append("/etc/nginx/nginx.conf")
    if NGINX_PREFIX:
        conf_dir = os.path.join(NGINX_PREFIX, "conf")
        if os.path.isdir(conf_dir):
            for fn in sorted(os.listdir(conf_dir)):
                fp = os.path.join(conf_dir, fn)
                if os.path.isfile(fp) and fn.endswith(".conf"):
                    candidates.append(fp)
    else:
        for d in NGINX_SITES_DIRS:
            if not os.path.isdir(d):
                continue
            for fn in sorted(os.listdir(d)):
                if fn.startswith(".") or ".bak" in fn or ".pre-" in fn:
                    continue
                fp = os.path.join(d, fn)
                if os.path.isfile(fp):
                    candidates.append(fp)

    for fp in candidates:
        norm = os.path.normpath(os.path.abspath(fp))
        if norm in seen or not _is_allowed_config_path(norm):
            continue
        seen.add(norm)
        real = os.path.realpath(norm)
        grp_dir = _backup_group_dir(real)
        bak_count = len(_load_backup_index(grp_dir))
        # Hint first non-wildcard server_name for Host header convenience.
        host_hint = ""
        try:
            txt = Path(real).read_text(errors="replace")
            for m in re.finditer(r"\bserver_name\s+([^;]+);", txt):
                for tok in m.group(1).split():
                    if tok not in ("_", "localhost") and not tok.startswith("~") and "*" not in tok:
                        host_hint = tok
                        break
                if host_hint:
                    break
        except OSError:
            pass
        files.append({
            "path": norm,
            "real_path": real,
            "backup_count": bak_count,
            "host_hint": host_hint,
        })
    return files


async def health_configs_list(request):
    files = _list_nginx_config_files()
    pm2_data = await _pm2_apps()
    rc_u, out_u, _ = await run_cmd(
        ["systemctl", "list-units", "--type=service", "--all", "--output=json", "--no-pager"],
        timeout=10,
    )
    units = []
    try:
        for item in json.loads(out_u or "[]"):
            u = item.get("unit") or ""
            if u and item.get("load") == "loaded" and not is_self_unit(u):
                units.append({"name": u, "state": item.get("active") or "", "protected": is_protected_unit(u)})
    except ValueError:
        pass
    units.sort(key=lambda x: x["name"].lower())
    return web.json_response({
        "configs": files,
        "systemd_units": units,
        "pm2_apps": pm2_data.get("apps", []),
        "pm2_available": pm2_data.get("available", False),
    })


async def health_config_backups(request):
    raw_path = request.query.get("path", "").strip()
    if raw_path:
        norm = os.path.normpath(os.path.abspath(raw_path))
        if not _is_allowed_config_path(norm):
            return json_error(403, f"Refused: {norm} is outside allowed nginx config directories.")
        real = os.path.realpath(norm)
        items = _load_backup_index(_backup_group_dir(real))
        return web.json_response({"path": norm, "real_path": real, "backups": items})

    all_items = []
    if CONFIG_BACKUP_DIR.is_dir():
        for sub in sorted(CONFIG_BACKUP_DIR.iterdir()):
            if sub.is_dir():
                all_items.extend(_load_backup_index(sub))
    all_items.sort(key=lambda x: x.get("created", 0), reverse=True)
    return web.json_response({"backups": all_items[:100]})


async def _run_safe_nginx_apply(norm_path, real_path, new_bytes, local_url, host_header, public_url, apply_current=False):
    steps = []
    orig_stat = os.stat(real_path)
    orig_bytes = Path(real_path).read_bytes()
    parent = os.path.dirname(real_path)
    if shutil.disk_usage(parent).free - len(new_bytes) < MIN_FREE_BYTES:
        return {"ok": False, "rolled_back": False, "failed_step": "disk_guard",
                "error": "Refused: free disk space would drop below 3 GB guard.", "steps": steps}

    backup_entry = _create_config_backup(norm_path, real_path, orig_bytes)
    steps.append({"step": "backup", "ok": True, "detail": f"Saved backup {backup_entry['id']}"})

    if not apply_current:
        try:
            _write_bytes_preserving_meta(real_path, new_bytes, orig_stat)
            steps.append({"step": "write", "ok": True, "detail": f"Wrote {len(new_bytes)} bytes preserving mode {stat.S_IMODE(orig_stat.st_mode):04o}"})
        except OSError as err:
            steps.append({"step": "write", "ok": False, "detail": str(err)})
            return {"ok": False, "rolled_back": False, "failed_step": "write",
                    "error": f"Failed to write file: {err}", "steps": steps, "backup_id": backup_entry["id"]}
    else:
        steps.append({"step": "write", "ok": True, "detail": "Applied current file on disk"})

    async def _restore_original():
        try:
            _write_bytes_preserving_meta(real_path, orig_bytes, orig_stat)
            rc_t, out_t, err_t = await run_cmd(_nginx_test_cmd(), timeout=15)
            test_msg = (err_t or out_t).strip()
            if rc_t != 0:
                return False, f"Restore nginx -t failed: {test_msg}"
            rc_r, out_r, err_r = await run_cmd(_nginx_reload_cmd(), timeout=15)
            if rc_r != 0:
                return False, f"Restore reload failed: {(err_r or out_r).strip()}"
            return True, "Restored backup, syntax valid, nginx reloaded."
        except OSError as err:
            return False, f"Restore write failed: {err}"

    # 1. Syntax check (nginx -t)
    rc_t, out_t, err_t = await run_cmd(_nginx_test_cmd(), timeout=15)
    test_out = (err_t or out_t).strip()
    if rc_t != 0:
        steps.append({"step": "syntax_check", "ok": False, "detail": test_out or f"nginx -t exited {rc_t}"})
        if not apply_current:
            _write_bytes_preserving_meta(real_path, orig_bytes, orig_stat)
            steps.append({"step": "rollback", "ok": True, "detail": "Restored previous config after syntax error"})
        return {
            "ok": False,
            "rolled_back": not apply_current,
            "failed_step": "syntax_check",
            "error": "nginx syntax check failed; previous config restored." if not apply_current else "nginx syntax check failed.",
            "nginx_output": redact_secrets(test_out),
            "backup_id": backup_entry["id"],
            "path": norm_path,
            "steps": steps,
        }
    steps.append({"step": "syntax_check", "ok": True, "detail": test_out or "nginx -t ok"})

    # 2. Reload nginx (never restart)
    rc_r, out_r, err_r = await run_cmd(_nginx_reload_cmd(), timeout=15)
    reload_out = (err_r or out_r).strip()
    if rc_r != 0:
        steps.append({"step": "reload", "ok": False, "detail": reload_out or f"reload exited {rc_r}"})
        rb_ok, rb_msg = await _restore_original()
        steps.append({"step": "rollback", "ok": rb_ok, "detail": rb_msg})
        return {
            "ok": False,
            "rolled_back": rb_ok,
            "failed_step": "reload",
            "error": f"nginx reload failed: {reload_out}",
            "backup_id": backup_entry["id"],
            "path": norm_path,
            "steps": steps,
        }
    steps.append({"step": "reload", "ok": True, "detail": "nginx reloaded"})

    await asyncio.sleep(0.2)

    # 3. Health check local_url and optional public_url (5 s timeout; any 5xx / timeout / conn error rolls back)
    checks = [("local_health", local_url, host_header)]
    if public_url:
        checks.append(("public_health", public_url, ""))
    for step_name, url, h_hdr in checks:
        h_ok, h_detail = await _health_check_url(url, host_header=h_hdr, timeout_s=5)
        steps.append({"step": step_name, "ok": h_ok, "url": url, "detail": h_detail})
        if not h_ok:
            rb_ok, rb_msg = await _restore_original()
            steps.append({"step": "rollback", "ok": rb_ok, "detail": rb_msg})
            return {
                "ok": False,
                "rolled_back": rb_ok,
                "failed_step": step_name,
                "error": f"Health check failed for {url} ({h_detail}); rolled back.",
                "backup_id": backup_entry["id"],
                "path": norm_path,
                "steps": steps,
            }

    _badge_cache.clear()
    return {
        "ok": True,
        "rolled_back": False,
        "path": norm_path,
        "real_path": real_path,
        "backup_id": backup_entry["id"],
        "nginx_output": redact_secrets(test_out),
        "steps": steps,
    }


async def health_config_apply(request):
    data = await read_json(request)
    raw_path = str(data.get("path") or "").strip()
    if not raw_path:
        return json_error(400, "Missing config file path.")
    norm = os.path.normpath(os.path.abspath(raw_path))
    if not _is_allowed_config_path(norm):
        return json_error(403, f"Refused: {norm} is outside allowed nginx config directories.")
    if not os.path.exists(norm) or not os.path.isfile(norm):
        return json_error(404, f"Config file not found: {norm}")
    real = os.path.realpath(norm)

    apply_current = bool(data.get("apply_current"))
    content = data.get("content")
    if not apply_current and not isinstance(content, str):
        return json_error(400, "Provide config content (or apply_current=true).")
    local_url = str(data.get("local_url") or "http://127.0.0.1/").strip()
    host_header = str(data.get("host_header") or "").strip()
    public_url = str(data.get("public_url") or "").strip()
    new_bytes = Path(real).read_bytes() if apply_current else content.encode("utf-8")

    async with _nginx_apply_lock:
        res = await _run_safe_nginx_apply(
            norm, real, new_bytes, local_url, host_header, public_url, apply_current=apply_current,
        )
    return web.json_response(res)


async def health_config_restore(request):
    data = await read_json(request)
    raw_path = str(data.get("path") or "").strip()
    backup_id = str(data.get("backup_id") or "").strip()
    if not raw_path or not backup_id:
        return json_error(400, "Provide path and backup_id.")
    norm = os.path.normpath(os.path.abspath(raw_path))
    if not _is_allowed_config_path(norm):
        return json_error(403, f"Refused: {norm} is outside allowed nginx config directories.")
    if not os.path.exists(norm) or not os.path.isfile(norm):
        return json_error(404, f"Config file not found: {norm}")
    real = os.path.realpath(norm)
    group_dir = _backup_group_dir(real)
    items = _load_backup_index(group_dir)
    entry = next((x for x in items if x.get("id") == backup_id), None)
    if not entry:
        return json_error(404, f"Backup not found: {backup_id}")
    bak_file = group_dir / entry["file"]
    if not bak_file.is_file():
        return json_error(404, "Backup file missing on disk.")

    local_url = str(data.get("local_url") or "http://127.0.0.1/").strip()
    host_header = str(data.get("host_header") or "").strip()
    public_url = str(data.get("public_url") or "").strip()
    bak_bytes = bak_file.read_bytes()

    async with _nginx_apply_lock:
        res = await _run_safe_nginx_apply(
            norm, real, bak_bytes, local_url, host_header, public_url, apply_current=False,
        )
    res["restored_from"] = backup_id
    return web.json_response(res)


async def health_app_restart(request):
    data = await read_json(request)
    kind = str(data.get("kind") or "systemd").strip().lower()
    target = str(data.get("target") or "").strip()
    confirm = str(data.get("confirm") or "").strip()
    health_url = str(data.get("health_url") or "").strip()
    host_header = str(data.get("host_header") or "").strip()
    try:
        wait_s = max(1, min(int(data.get("wait_seconds") or 15), 60))
    except ValueError:
        wait_s = 15

    if not target:
        return json_error(400, "Missing target name.")

    if kind == "systemd":
        if not UNIT_RE.fullmatch(target) or len(target) > 200:
            return json_error(400, "Invalid unit name.")
        real_unit = await canonical_unit(target)
        if is_self_unit(target) or is_self_unit(real_unit):
            return json_error(403, "Refused: use System -> Services to restart myservers-host.")
        if (is_protected_unit(target) or is_protected_unit(real_unit)) and confirm not in (target, real_unit):
            return json_error(
                409, "confirm_required", target=target, kind=kind,
                message=f"Type exact unit name '{target}' to confirm restart.",
            )
        t0 = time.monotonic()
        rc, out, err = await run_cmd(["systemctl", "restart", "--no-pager", "--", target], timeout=30)
        if rc != 0:
            _, j_out, _ = await run_cmd(
                ["journalctl", "-u", target, "-n", "50", "--no-pager", "-o", "short-iso"], timeout=10
            )
            return web.json_response({
                "ok": False, "kind": kind, "target": target,
                "elapsed_s": round(time.monotonic() - t0, 2),
                "active": False,
                "error": redact_secrets((err or out).strip() or f"systemctl restart failed ({rc})"),
                "log_lines": [redact_secrets(ln) for ln in j_out.splitlines()[-50:]],
            })

        deadline = t0 + wait_s
        is_active = False
        last_health = ""
        while True:
            rc_a, out_a, _ = await run_cmd(["systemctl", "is-active", "--", target], timeout=5)
            is_active = rc_a == 0 and out_a.strip() == "active"
            if is_active:
                if not health_url:
                    return web.json_response({
                        "ok": True, "kind": kind, "target": target,
                        "elapsed_s": round(time.monotonic() - t0, 2),
                        "active": True, "health": "active (no URL check)",
                    })
                h_ok, h_detail = await _health_check_url(health_url, host_header=host_header, timeout_s=3)
                last_health = h_detail
                if h_ok:
                    return web.json_response({
                        "ok": True, "kind": kind, "target": target,
                        "elapsed_s": round(time.monotonic() - t0, 2),
                        "active": True, "health": h_detail,
                    })
            if time.monotonic() >= deadline:
                break
            await asyncio.sleep(0.5)

        _, j_out, _ = await run_cmd(
            ["journalctl", "-u", target, "-n", "50", "--no-pager", "-o", "short-iso"], timeout=10
        )
        return web.json_response({
            "ok": False, "kind": kind, "target": target,
            "elapsed_s": round(time.monotonic() - t0, 2),
            "active": is_active,
            "error": (f"Health check failed: {last_health}" if is_active else f"Unit {target} did not become active within {wait_s}s"),
            "log_lines": [redact_secrets(ln) for ln in j_out.splitlines()[-50:]],
        })

    if kind == "pm2":
        if not PM2_BIN or not os.path.exists(PM2_BIN):
            return json_error(503, "PM2 is not installed.")
        if not CONTAINER_RE.fullmatch(target) or len(target) > 128:
            return json_error(400, "Invalid PM2 app name.")
        if any(fnmatch.fnmatchcase(target, p) for p in PROTECTED_PM2_PATTERNS) and confirm != target:
            return json_error(
                409, "confirm_required", target=target, kind=kind,
                message=f"Type exact PM2 app name '{target}' to confirm restart.",
            )
        t0 = time.monotonic()
        rc, out, err = await run_cmd([PM2_BIN, "restart", target], timeout=30)
        if rc != 0:
            return json_error(500, redact_secrets((err or out).strip() or "pm2 restart failed"))

        deadline = t0 + wait_s
        is_online = False
        last_health = ""
        app_info = None
        while True:
            pm2_data = await _pm2_apps()
            app_info = next((a for a in pm2_data["apps"] if a["name"] == target), None)
            is_online = bool(app_info and app_info["status"] == "online")
            if is_online:
                if not health_url:
                    return web.json_response({
                        "ok": True, "kind": kind, "target": target,
                        "elapsed_s": round(time.monotonic() - t0, 2),
                        "active": True, "health": "online (no URL check)",
                    })
                h_ok, h_detail = await _health_check_url(health_url, host_header=host_header, timeout_s=3)
                last_health = h_detail
                if h_ok:
                    return web.json_response({
                        "ok": True, "kind": kind, "target": target,
                        "elapsed_s": round(time.monotonic() - t0, 2),
                        "active": True, "health": h_detail,
                    })
            if time.monotonic() >= deadline:
                break
            await asyncio.sleep(0.5)

        log_lines = []
        if app_info:
            for k in ("err_log", "out_log"):
                if app_info.get(k):
                    log_lines.extend(_tail_file_redacted(app_info[k], 25))
        return web.json_response({
            "ok": False, "kind": kind, "target": target,
            "elapsed_s": round(time.monotonic() - t0, 2),
            "active": is_online,
            "error": (f"Health check failed: {last_health}" if is_online else f"PM2 app {target} not online within {wait_s}s"),
            "log_lines": log_lines[-50:],
        })

    return json_error(400, "kind must be systemd or pm2.")


# --------------------------------------------------------------------------- Phase 2b: SSL, DNS & Firewall

def _parse_nginx_sites():
    domains = {}  # domain -> {"domain": ..., "cert_path": ..., "source_files": set()}
    for d in NGINX_SITES_DIRS:
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            if fn.startswith("."):
                continue
            if d.endswith("conf.d") and not fn.endswith(".conf"):
                continue
            fp = os.path.join(d, fn)
            if not os.path.isfile(fp):
                continue
            try:
                text = Path(fp).read_text(errors="replace")
            except OSError:
                continue
            # Parse server { ... } blocks with brace tracking.
            depth = 0
            in_server = False
            server_depth = 0
            block_names = []
            block_cert = ""
            for raw_line in text.splitlines():
                line = raw_line.split("#", 1)[0].strip()
                if not line:
                    continue
                if not in_server and re.match(r"^server\s*\{", line):
                    in_server = True
                    server_depth = depth
                    block_names = []
                    block_cert = ""
                if in_server:
                    m_sn = re.search(r"\bserver_name\s+([^;]+);", line)
                    if m_sn:
                        for tok in m_sn.group(1).split():
                            tok = tok.strip()
                            if not tok or tok in ("_", "localhost") or tok.startswith("~") or "*" in tok:
                                continue
                            try:
                                ipaddress.ip_address(tok)
                                continue
                            except ValueError:
                                pass
                            block_names.append(tok.lower())
                    # Public cert path only; never read ssl_certificate_key.
                    m_cert = re.search(r"\bssl_certificate\s+([^;]+);", line)
                    if m_cert:
                        block_cert = m_cert.group(1).strip().strip('"\'')
                depth += line.count("{") - line.count("}")
                if in_server and depth <= server_depth:
                    for dom in block_names:
                        rec = domains.setdefault(dom, {"domain": dom, "cert_path": "", "source_files": []})
                        if block_cert and not rec["cert_path"]:
                            rec["cert_path"] = block_cert
                        if fp not in rec["source_files"]:
                            rec["source_files"].append(fp)
                    in_server = False
    return sorted(domains.values(), key=lambda x: x["domain"])


async def _read_cert_info(cert_path):
    if not cert_path:
        return {"present": False, "error": "No ssl_certificate configured"}
    if not os.path.isfile(cert_path):
        return {"present": False, "cert_path": cert_path, "error": f"Certificate file not found: {cert_path}"}
    rc, out, err = await run_cmd(
        ["openssl", "x509", "-in", cert_path, "-noout", "-enddate", "-issuer", "-subject"],
        timeout=8,
    )
    if rc != 0:
        return {"present": False, "cert_path": cert_path, "error": (err or out).strip() or "openssl x509 failed"}
    not_after = ""
    issuer = ""
    subject = ""
    for line in out.splitlines():
        if line.startswith("notAfter="):
            not_after = line.split("=", 1)[1].strip()
        elif line.startswith("issuer="):
            issuer = line.split("=", 1)[1].strip()
        elif line.startswith("subject="):
            subject = line.split("=", 1)[1].strip()

    days_left = None
    expires_iso = not_after
    if not_after:
        try:
            dt = email.utils.parsedate_to_datetime(not_after)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            days_left = round((dt - datetime.now(timezone.utc)).total_seconds() / 86400, 1)
            expires_iso = dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        except (ValueError, TypeError):
            pass

    cert_name = ""
    parts = Path(cert_path).parts
    if "live" in parts:
        idx = parts.index("live")
        if idx + 1 < len(parts):
            cert_name = parts[idx + 1]

    return {
        "present": True,
        "cert_path": cert_path,
        "cert_name": cert_name,
        "issuer": issuer,
        "subject": subject,
        "expires_at": expires_iso,
        "days_left": days_left,
        "warn": days_left is not None and days_left < 14,
        "expired": days_left is not None and days_left <= 0,
    }


async def _server_public_ips():
    rc, out, _ = await run_cmd(["ip", "-j", "addr"], timeout=8)
    ips = []
    if rc == 0:
        try:
            for iface in json.loads(out or "[]"):
                for addr in iface.get("addr_info", []):
                    raw = (addr.get("local") or "").split("%")[0]
                    if not raw:
                        continue
                    try:
                        ip_obj = ipaddress.ip_address(raw)
                    except ValueError:
                        continue
                    if ip_obj.is_global:
                        ips.append(str(ip_obj))
        except ValueError:
            pass
    return list(dict.fromkeys(ips))


async def _resolve_domain_dns(domain, public_ips):
    loop = asyncio.get_running_loop()
    a_recs = []
    aaaa_recs = []

    async def _lookup(family):
        try:
            infos = await asyncio.wait_for(loop.getaddrinfo(domain, None, family=family, type=socket.SOCK_STREAM), timeout=4)
            out = []
            for info in infos:
                ip_s = info[4][0].split("%")[0]
                try:
                    out.append(str(ipaddress.ip_address(ip_s)))
                except ValueError:
                    pass
            return list(dict.fromkeys(out))
        except (OSError, asyncio.TimeoutError):
            return []

    a_recs, aaaa_recs = await asyncio.gather(_lookup(socket.AF_INET), _lookup(socket.AF_INET6))
    all_ips = a_recs + aaaa_recs
    pub_set = set(public_ips)
    if not all_ips:
        status = "not_found"
    elif all(ip in pub_set for ip in all_ips):
        status = "ok"
    else:
        status = "points_elsewhere"
    return {
        "a": a_recs,
        "aaaa": aaaa_recs,
        "status": status,
        "matches_any": any(ip in pub_set for ip in all_ips),
    }


def _port_allowed_from_ufw_lines(rules, port_str):
    port_aliases = {
        "22": ("22", "22/tcp", "openssh", "ssh"),
        "80": ("80", "80/tcp", "http", "nginx http", "nginx full", "www", "www full"),
        "443": ("443", "443/tcp", "https", "nginx https", "nginx full", "www secure", "www full"),
    }
    aliases = port_aliases.get(port_str, (port_str,))
    for r in rules:
        low = r.lower()
        if "allow" not in low:
            continue
        to_part = low.split("allow", 1)[0].strip()
        # Strip (v6) suffix for matching.
        to_clean = to_part.replace("(v6)", "").strip()
        if any(to_clean == a or to_clean.startswith(a + " ") for a in aliases):
            return True
    return False


async def _firewall_summary():
    if os.path.exists(UFW_BIN):
        rc, out, err = await run_cmd([UFW_BIN, "status", "verbose"], timeout=8)
        txt = (out or err).strip()
        if rc == 0:
            lines = txt.splitlines()
            active = any("status: active" in ln.lower() for ln in lines)
            default_line = next((ln.strip() for ln in lines if ln.lower().startswith("default:")), "")
            rules = []
            past_sep = False
            for ln in lines:
                if ln.strip().startswith("--"):
                    past_sep = True
                    continue
                if past_sep and ln.strip():
                    rules.append(ln.strip())
            ports = {p: _port_allowed_from_ufw_lines(rules, p) for p in ("22", "80", "443")} if active else {
                "22": True, "80": True, "443": True,
            }
            return {
                "backend": "ufw",
                "active": active,
                "default": default_line,
                "ports": ports,
                "rules": rules[:40],
                "raw": txt[:3000],
            }

    nft_bin = shutil.which("nft")
    if nft_bin:
        rc, out, _ = await run_cmd([nft_bin, "list", "ruleset"], timeout=8)
        if rc == 0 and out.strip():
            lines = out.splitlines()
            return {"backend": "nftables", "active": True, "ports": {}, "rules": lines[:40], "raw": out[:3000]}
    ipt_bin = shutil.which("iptables")
    if ipt_bin:
        rc, out, _ = await run_cmd([ipt_bin, "-S"], timeout=8)
        if rc == 0:
            lines = out.splitlines()
            return {"backend": "iptables", "active": True, "ports": {}, "rules": lines[:40], "raw": out[:3000]}
    return {"backend": "none", "active": False, "ports": {}, "rules": [], "raw": "No ufw/nft/iptables available."}


async def health_ssl_dns(request):
    sites = _parse_nginx_sites()
    pub_ips, fw = await asyncio.gather(_server_public_ips(), _firewall_summary())
    cert_cache = {}
    unique_certs = {s["cert_path"] for s in sites if s["cert_path"]}
    cert_results = await asyncio.gather(*[_read_cert_info(cp) for cp in sorted(unique_certs)])
    for cp, info in zip(sorted(unique_certs), cert_results):
        cert_cache[cp] = info

    dns_results = await asyncio.gather(*[_resolve_domain_dns(s["domain"], pub_ips) for s in sites])
    domains = []
    for s, dns in zip(sites, dns_results):
        cert = cert_cache.get(s["cert_path"], {"present": False, "error": "No ssl_certificate configured"})
        domains.append({
            "domain": s["domain"],
            "source_files": s["source_files"],
            "cert": cert,
            "dns": dns,
        })
    return web.json_response({
        "public_ips": pub_ips,
        "domains": domains,
        "firewall": fw,
    })


async def health_cert_renew(request):
    data = await read_json(request)
    cert_name = str(data.get("cert_name") or "").strip()
    dry_run = bool(data.get("dry_run", True))
    confirm = str(data.get("confirm") or "").strip()
    if not cert_name or not _CERT_NAME_RE.fullmatch(cert_name) or cert_name.startswith("-"):
        return json_error(400, "Invalid certificate name.")
    if not os.path.exists(CERTBOT_BIN):
        return json_error(503, "certbot is not installed.")
    if not dry_run and confirm != cert_name:
        return json_error(
            409, "confirm_required", cert_name=cert_name,
            message=f"Type certificate name '{cert_name}' to confirm live renewal (may reload nginx).",
        )

    cmd = [CERTBOT_BIN, "renew"]
    if dry_run:
        cmd.append("--dry-run")
    cmd.extend(["--cert-name", cert_name])
    rc, out, err = await run_cmd(cmd, timeout=90)
    if not dry_run and rc == 0:
        _badge_cache.clear()
    return web.json_response({
        "ok": rc == 0,
        "dry_run": dry_run,
        "cert_name": cert_name,
        "output": redact_secrets((out + ("\n" + err if err else "")).strip()),
    })


# --------------------------------------------------------------------------- Phase 2b: Security & Updates

def _blocked_ips_path():
    return DATA_DIR / "blocked-ips.json"


def _load_blocked_ips():
    p = _blocked_ips_path()
    if not p.is_file():
        return []
    try:
        data = json.loads(p.read_text())
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def _save_blocked_ips(items):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    p = _blocked_ips_path()
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(items, indent=2))
    os.chmod(tmp, 0o600)
    tmp.replace(p)


def _normalize_ip(raw):
    s = str(raw or "").strip()
    if not s:
        return None
    try:
        addr = ipaddress.ip_address(s.split("%")[0])
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            return addr.ipv4_mapped
        return addr
    except ValueError:
        return None


async def _ssh_failed_logins_24h():
    rc, out, _ = await run_heavy_cmd(
        ["journalctl", "-u", "ssh", "-u", "sshd", "--since", "-24h", "--no-pager", "-q"],
        timeout=15,
    )
    total = 0
    counts = collections.Counter()
    if rc == 0:
        for line in out.splitlines():
            if not ("Failed password" in line or "Invalid user" in line or "authentication failure" in line):
                continue
            total += 1
            m = _SSH_FROM_RE.search(line) or _SSH_RHOST_RE.search(line)
            if m:
                addr = _normalize_ip(m.group(1))
                if addr is not None:
                    counts[str(addr)] += 1
    top_ips = [{"ip": ip, "count": cnt} for ip, cnt in counts.most_common(10)]
    return {"total_count": total, "top_ips": top_ips}


async def _pending_updates():
    rc, out, err = await run_heavy_cmd(["apt", "list", "--upgradable"], timeout=15)
    if rc != 0:
        return {"total_count": 0, "security_count": 0, "updates": [], "error": err.strip()}
    updates = []
    sec_count = 0
    for line in out.splitlines():
        if not line or line.startswith("Listing"):
            continue
        # Format: pkg/suite1,suite2 version arch [upgradable from: old_version]
        parts = line.split()
        if len(parts) < 2 or "/" not in parts[0]:
            continue
        pkg, suites = parts[0].split("/", 1)
        is_sec = any("-security" in s for s in suites.split(","))
        if is_sec:
            sec_count += 1
        old_ver = ""
        m_old = re.search(r"\[upgradable from:\s*([^\]]+)\]", line)
        if m_old:
            old_ver = m_old.group(1).strip()
        updates.append({
            "package": pkg,
            "suites": suites,
            "new_version": parts[1],
            "old_version": old_ver,
            "security": is_sec,
        })
    updates.sort(key=lambda u: (0 if u["security"] else 1, u["package"]))
    return {"total_count": len(updates), "security_count": sec_count, "updates": updates}


async def health_security(request):
    ssh_t = _ssh_failed_logins_24h()
    fw_t = _firewall_summary()
    upd_t = _pending_updates()
    ssh, fw, updates = await asyncio.gather(ssh_t, fw_t, upd_t)
    return web.json_response({
        "ssh_failed": ssh,
        "blocked_ips": _load_blocked_ips(),
        "firewall": fw,
        "updates": updates,
        "client_ip": request.headers.get("X-Real-IP", ""),
    })


async def _protected_block_ips(request):
    protected = {}
    for hdr in ("X-Real-IP", "X-Forwarded-For"):
        raw = request.headers.get(hdr, "")
        for part in raw.split(","):
            addr = _normalize_ip(part)
            if addr is not None:
                protected[str(addr)] = "your current client IP"

    pub_ips = await _server_public_ips()
    for ip_s in pub_ips:
        protected[ip_s] = "this server's own IP"

    loop = asyncio.get_running_loop()
    for dom in PROTECTED_PUBLIC_DOMAINS:
        for fam in (socket.AF_INET, socket.AF_INET6):
            try:
                infos = await asyncio.wait_for(loop.getaddrinfo(dom, None, family=fam), timeout=3)
                for info in infos:
                    addr = _normalize_ip(info[4][0])
                    if addr is not None:
                        protected[str(addr)] = f"protected host {dom}"
            except (OSError, asyncio.TimeoutError):
                pass
    return protected


async def health_firewall_block(request):
    data = await read_json(request)
    addr = _normalize_ip(data.get("ip"))
    if addr is None:
        return json_error(400, "Enter a valid IPv4 or IPv6 address.")
    ip_str = str(addr)
    if addr.is_loopback or addr.is_private or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified or not addr.is_global:
        return json_error(403, f"Refused: cannot block non-public/internal IP {ip_str}.")

    protected = await _protected_block_ips(request)
    if ip_str in protected:
        return json_error(403, f"Refused: {ip_str} is {protected[ip_str]}.")

    if not os.path.exists(UFW_BIN):
        return json_error(503, "ufw is not available on this host.")
    rc_st, out_st, _ = await run_cmd([UFW_BIN, "status"], timeout=8)
    if rc_st != 0 or "status: active" not in out_st.lower():
        return json_error(409, "ufw is not active.")

    confirm = str(data.get("confirm") or "").strip()
    confirm_norm = _normalize_ip(confirm)
    if confirm != ip_str and (confirm_norm is None or str(confirm_norm) != ip_str):
        return json_error(
            409, "confirm_required", ip=ip_str,
            message=f"Type exact IP '{ip_str}' to confirm blocking.",
        )

    rc, out, err = await run_cmd([UFW_BIN, "insert", "1", "deny", "from", ip_str, "comment", "myservers-block"], timeout=10)
    if rc != 0:
        rc2, out2, err2 = await run_cmd([UFW_BIN, "deny", "from", ip_str], timeout=10)
        if rc2 != 0:
            return json_error(500, redact_secrets((err2 or out2 or err or out).strip() or "ufw block failed"))

    items = _load_blocked_ips()
    if not any(x.get("ip") == ip_str for x in items):
        items.insert(0, {"ip": ip_str, "created": time.time(), "reason": str(data.get("reason") or "Blocked from Health UI")[:120]})
        _save_blocked_ips(items)
    return web.json_response({"ok": True, "ip": ip_str, "blocked_ips": items})


async def health_firewall_unblock(request):
    data = await read_json(request)
    addr = _normalize_ip(data.get("ip"))
    if addr is None:
        return json_error(400, "Enter a valid IPv4 or IPv6 address.")
    ip_str = str(addr)
    if not os.path.exists(UFW_BIN):
        return json_error(503, "ufw is not available on this host.")

    rc, out, err = await run_cmd([UFW_BIN, "delete", "deny", "from", ip_str], timeout=10)
    if rc != 0:
        return json_error(500, redact_secrets((err or out).strip() or "ufw delete failed"))

    items = [x for x in _load_blocked_ips() if x.get("ip") != ip_str]
    _save_blocked_ips(items)
    return web.json_response({"ok": True, "ip": ip_str, "blocked_ips": items})


# --------------------------------------------------------------------------- Phase 2b: Snapshot & Hub Card Summary

def _format_snapshot_text(rep):
    lines = [
        f"=== Diagnostic Snapshot: {rep.get('hostname')} ===",
        f"Time (UTC): {rep.get('generated_at')}",
        f"OS: {rep.get('os')} | Uptime: {rep.get('uptime_hours')} h | CPUs: {rep.get('cpu_count')} | Load: {rep.get('loadavg')}",
    ]
    mem = rep.get("memory") or {}
    lines.append(
        f"Memory: {mem.get('used_mb')} / {mem.get('total_mb')} MB ({mem.get('pct')}%) | "
        f"Avail: {mem.get('available_mb')} MB | Swap: {mem.get('swap_used_mb')} / {mem.get('swap_total_mb')} MB"
    )
    lines.append("\n-- Disks --")
    for d in rep.get("disks", []):
        lines.append(f"  {d['mount']}: {d['pct']}% used ({round(d['avail_bytes']/1e9, 1)} GB free / {round(d['total_bytes']/1e9, 1)} GB total) [{d['status']}]")
    lines.append("\n-- Top 5 CPU --")
    for p in rep.get("top_cpu", []):
        lines.append(f"  PID {p['pid']} ({p['user']}) CPU {p['cpu_pct']}% MEM {p['mem_pct']}%: {p['command']}")
    lines.append("\n-- Top 5 RAM --")
    for p in rep.get("top_ram", []):
        lines.append(f"  PID {p['pid']} ({p['user']}) RSS {round(p['rss_kb']/1024, 1)} MB ({p['mem_pct']}%): {p['command']}")
    lines.append("\n-- Failed Systemd Units --")
    failed = rep.get("failed_units", [])
    lines.extend([f"  {u['name']} ({u['sub_state']}): {u['description']}" for u in failed] or ["  (none)"])
    lines.append("\n-- Restart-Loop Flags --")
    rl = rep.get("restart_loops") or {}
    flags = [f"  systemd: {u['unit']} ({u['restarts_1h']} in 1h, total {u['n_restarts']})" for u in rl.get("flagged_systemd", [])]
    flags += [f"  pm2: {a['name']} (unstable {a['unstable_restarts']}, total {a['restarts']})" for a in rl.get("flagged_pm2", [])]
    lines.extend(flags or ["  (none)"])
    lines.append(f"\n-- OOM Events (7d): {(rep.get('oom_events') or {}).get('total', 0)} --")
    for ev in (rep.get("oom_events") or {}).get("events", [])[:10]:
        lines.append(f"  {ev['time']} [{ev['unit']}] {ev['process']} (pid {ev['pid']})")
    if rep.get("pm2_available"):
        lines.append("\n-- PM2 Apps --")
        for a in rep.get("pm2_apps", []):
            lines.append(f"  {a['name']}: {a['status']} (restarts={a['restarts']}, unstable={a['unstable_restarts']})")
    lines.append("\n-- Stopped/Non-Running Docker Containers --")
    stopped_doc = rep.get("docker_not_running", [])
    lines.extend([f"  {c['name']} ({c['state']}): {c['status']}" for c in stopped_doc] or ["  (none)"])
    nt = rep.get("nginx_test") or {}
    lines.append(f"\n-- nginx -t: {'OK' if nt.get('ok') else 'FAILED'} --")
    if nt.get("output"):
        lines.append("  " + nt["output"].replace("\n", "\n  "))
    lines.append("\n-- nginx error.log (last 30, redacted) --")
    lines.extend(rep.get("nginx_error_log", []) or ["  (empty/not found)"])
    if rep.get("unit_journal") is not None:
        lines.append(f"\n-- Unit journal: {rep.get('unit_requested')} (last 50, redacted) --")
        lines.extend(rep.get("unit_journal") or ["  (empty)"])
    for extra in rep.get("extra_logs", []):
        lines.append(f"\n-- Extra log: {extra['path']} (redacted) --")
        lines.extend(extra.get("lines") or ["  (empty)"])
    return "\n".join(lines)


async def _build_snapshot(unit=None):
    t0 = time.monotonic()
    if unit and (not UNIT_RE.fullmatch(unit) or len(unit) > 200):
        raise ValueError("Invalid unit name.")

    async def _docker_not_running():
        if not _docker_available():
            return []
        rc, out, _ = await run_cmd(["docker", "ps", "-a", "--format", "{{json .}}"], timeout=6, nice_val=15)
        if rc != 0:
            return []
        bad = []
        for line in out.splitlines():
            try:
                c = json.loads(line)
            except ValueError:
                continue
            st = (c.get("State") or "").lower()
            if st != "running":
                bad.append({"name": (c.get("Names") or "").lstrip("/"), "state": st, "status": c.get("Status") or ""})
        return bad

    async def _nginx_test():
        if not os.path.exists(NGINX_BIN):
            return {"ok": False, "output": "nginx not installed"}
        rc, out, err = await run_cmd(_nginx_test_cmd(), timeout=6, nice_val=15)
        return {"ok": rc == 0, "output": redact_secrets((err or out).strip())}

    async def _unit_journal():
        if not unit:
            return None
        rc, out, _ = await run_heavy_cmd(
            ["journalctl", "-u", unit, "-n", "50", "--no-pager", "-o", "short-iso"], timeout=6
        )
        return [redact_secrets(ln) for ln in out.splitlines()[-50:]] if rc == 0 else []

    disks_t = _mounted_disks()
    top_cpu_t = _top_processes("cpu", 5)
    top_ram_t = _top_processes("rss", 5)
    loops_t = _restart_loops()
    oom_t = _oom_events_7d(15)
    pm2_t = _pm2_apps()
    doc_t = _docker_not_running()
    ngx_t = _nginx_test()
    uj_t = _unit_journal()

    disks, top_cpu, top_ram, loops, oom, pm2_data, doc_bad, ngx_res, u_lines = await asyncio.gather(
        disks_t, top_cpu_t, top_ram_t, loops_t, oom_t, pm2_t, doc_t, ngx_t, uj_t
    )

    uptime_s = 0.0
    try:
        uptime_s = float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        pass
    mem = _memory_info()
    mem_snap = {
        "total_mb": round(mem["total_bytes"] / 1048576, 1),
        "used_mb": round(mem["used_bytes"] / 1048576, 1),
        "available_mb": round(mem["available_bytes"] / 1048576, 1),
        "swap_total_mb": round(mem["swap_total_bytes"] / 1048576, 1),
        "swap_used_mb": round(mem["swap_used_bytes"] / 1048576, 1),
        "pct": mem["pct"],
    }
    ngx_err_lines = _tail_file_redacted(NGINX_ERROR_LOG, 30) if NGINX_ERROR_LOG else []
    extra_logs = [{"path": p, "lines": _tail_file_redacted(p, 30)} for p in EXTRA_SNAPSHOT_LOGS]

    report = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "duration_s": round(time.monotonic() - t0, 3),
        "hostname": socket.gethostname(),
        "os": get_os_pretty_name(),
        "uptime_seconds": int(uptime_s),
        "uptime_hours": round(uptime_s / 3600, 1),
        "loadavg": [round(x, 2) for x in os.getloadavg()],
        "cpu_count": os.cpu_count() or 1,
        "disks": disks,
        "memory": mem_snap,
        "top_cpu": top_cpu,
        "top_ram": top_ram,
        "failed_units": loops["failed_units"],
        "restart_loops": {
            "flagged_systemd": loops["flagged_systemd"],
            "flagged_pm2": loops["flagged_pm2"],
        },
        "oom_events": oom,
        "pm2_available": pm2_data["available"],
        "pm2_apps": pm2_data["apps"],
        "docker_not_running": doc_bad,
        "nginx_test": ngx_res,
        "nginx_error_log": ngx_err_lines,
        "unit_requested": unit or None,
        "unit_journal": u_lines,
        "extra_logs": extra_logs,
    }
    report["report_text"] = _format_snapshot_text(report)
    return report


async def health_snapshot(request):
    unit = request.query.get("unit", "").strip() or None
    try:
        report = await _build_snapshot(unit=unit)
    except ValueError as err:
        return json_error(400, str(err))
    return web.json_response(report)


async def _health_badge_summary(force=False):
    now_mono = time.monotonic()
    cached = _badge_cache.get("summary")
    if not force and cached and (now_mono - cached["ts"]) < HEALTH_BADGE_CACHE_SECONDS:
        out = dict(cached["data"])
        out["cached"] = True
        return out

    disks = await _mounted_disks()
    disk_max_pct = max((d["pct"] for d in disks), default=0)
    sites = _parse_nginx_sites()
    unique_certs = sorted({s["cert_path"] for s in sites if s["cert_path"]})
    certs = await asyncio.gather(*[_read_cert_info(cp) for cp in unique_certs])
    days_list = [c["days_left"] for c in certs if c.get("present") and c.get("days_left") is not None]
    cert_min_days = min(days_list) if days_list else None
    expiring_certs = [
        {"cert_name": c.get("cert_name") or os.path.basename(c["cert_path"]), "days_left": c["days_left"]}
        for c in certs if c.get("present") and c.get("warn")
    ]
    payload = {
        "disk_max_pct": disk_max_pct,
        "disk_warn": disk_max_pct >= 80,
        "disk_crit": disk_max_pct >= 90,
        "cert_min_days": cert_min_days,
        "cert_warn": cert_min_days is not None and cert_min_days < 14,
        "expiring_certs": expiring_certs,
        "cached": False,
        "cached_at": time.time(),
    }
    _badge_cache["summary"] = {"ts": now_mono, "data": payload}
    return payload


async def health_summary(request):
    force = request.query.get("refresh") == "1"
    return web.json_response(await _health_badge_summary(force=force))


async def ai_health_summary(request):
    return web.json_response(await _health_badge_summary(force=False))


async def ai_snapshot(request):
    unit = request.query.get("unit", "").strip() or None
    try:
        report = await _build_snapshot(unit=unit)
    except ValueError as err:
        return json_error(400, str(err))
    return web.json_response(report)


async def ai_host_health(request):
    disks, top_cpu = await asyncio.gather(_mounted_disks(), _top_processes("cpu", 10))
    mem = _memory_info()
    uptime_s = 0.0
    try:
        uptime_s = float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        pass
    root_disk = next((d for d in disks if d["mount"] == "/"), disks[0] if disks else None)
    return web.json_response({
        "hostname": socket.gethostname(),
        "load_1_5_15_min": [round(x, 2) for x in os.getloadavg()],
        "cpu_count": os.cpu_count() or 1,
        "memory_used_mb": round(mem["used_bytes"] / 1048576, 1),
        "memory_total_mb": round(mem["total_bytes"] / 1048576, 1),
        "disk_used_gb": round(root_disk["used_bytes"] / 1e9, 1) if root_disk else 0,
        "disk_total_gb": round(root_disk["total_bytes"] / 1e9, 1) if root_disk else 0,
        "disk_free_gb": round(root_disk["avail_bytes"] / 1e9, 1) if root_disk else 0,
        "uptime_hours": round(uptime_s / 3600, 1),
        "top_processes": top_cpu,
    })


# --------------------------------------------------------------------------- Phase 6: change ledger (hash-chained)
# Every state-changing request that reaches this agent (from a person in the app or an AI
# key through the hub) is appended to an append-only JSONL file. Each line carries the
# SHA-256 of the previous line, so editing or deleting a past line breaks the chain and
# /api/mon/ledger/verify reports where. The Investigator reads it to answer "what changed?".

LEDGER_FILE = Path(os.environ.get("LEDGER_FILE", str(DATA_DIR / "ledger.jsonl")))
LEDGER_MAX_BYTES = max(65536, int(os.environ.get("LEDGER_MAX_BYTES", str(5 * 1024 * 1024))))
LEDGER_KEEP = 3
_ledger_state = {"prev": None, "seq": None}
_LEDGER_SKIP_BODY_KEYS = {"content", "data", "data_b64", "content_b64", "input", "password", "secret", "token"}
_LEDGER_READONLY_POSTS = {
    "/api/ai/read", "/api/ai/list", "/api/ai/classify", "/api/mon/check-now", "/api/mon/test-alert",
    "/api/investigate", "/api/ai/investigate", "/api/guard/preview", "/api/cron/preview",
}


def _ledger_hash(entry):
    raw = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _ledger_files():
    files = [LEDGER_FILE.with_name(f"{LEDGER_FILE.stem}.{i}{LEDGER_FILE.suffix}") for i in range(LEDGER_KEEP - 1, 0, -1)]
    files.append(LEDGER_FILE)
    return [f for f in files if f.is_file()]


def _ledger_tail_state():
    if _ledger_state["seq"] is not None:
        return
    prev, seq = "0" * 64, 0
    for path in reversed(_ledger_files()):
        try:
            with open(path, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                fh.seek(max(0, size - 8192))
                lines = fh.read().splitlines()
            for raw in reversed(lines):
                try:
                    last = json.loads(raw)
                    prev, seq = last["hash"], int(last["seq"])
                    break
                except (ValueError, KeyError, TypeError):
                    continue
            else:
                continue
            break
        except OSError:
            continue
    _ledger_state["prev"], _ledger_state["seq"] = prev, seq


def _ledger_add(action, target="", detail="", actor="system", status="ok"):
    try:
        _ledger_tail_state()
        entry = {
            "seq": _ledger_state["seq"] + 1,
            "ts": round(time.time(), 3),
            "actor": str(actor)[:80],
            "action": str(action)[:80],
            "target": redact_secrets(str(target))[:300],
            "detail": redact_secrets(str(detail))[:600],
            "status": str(status)[:40],
            "prev": _ledger_state["prev"],
        }
        entry["hash"] = _ledger_hash(entry)
        LEDGER_FILE.parent.mkdir(parents=True, exist_ok=True)
        if LEDGER_FILE.is_file() and LEDGER_FILE.stat().st_size > LEDGER_MAX_BYTES:
            for i in range(LEDGER_KEEP - 1, 0, -1):
                src = LEDGER_FILE if i == 1 else LEDGER_FILE.with_name(f"{LEDGER_FILE.stem}.{i - 1}{LEDGER_FILE.suffix}")
                dst = LEDGER_FILE.with_name(f"{LEDGER_FILE.stem}.{i}{LEDGER_FILE.suffix}")
                if src.is_file():
                    src.replace(dst)
        fd = os.open(LEDGER_FILE, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, (json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        _ledger_state["prev"], _ledger_state["seq"] = entry["hash"], entry["seq"]
        return entry
    except OSError as err:
        log(f"ledger: write failed ({type(err).__name__})")
        return None


def _ledger_read(limit=200, since=None):
    out = []
    for path in reversed(_ledger_files()):
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for raw in reversed(lines):
            try:
                entry = json.loads(raw)
            except ValueError:
                continue
            if since is not None and entry.get("ts", 0) < since:
                return out
            out.append(entry)
            if len(out) >= limit:
                return out
    return out


def _ledger_verify():
    prev = None
    count = 0
    first_seq = None
    for path in _ledger_files():
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as err:
            return {"ok": False, "checked": count, "error": f"cannot read {path.name}: {type(err).__name__}"}
        for n, raw in enumerate(lines, 1):
            try:
                entry = json.loads(raw)
                claimed = entry.pop("hash")
            except (ValueError, KeyError):
                return {"ok": False, "checked": count, "error": f"{path.name} line {n} is not a ledger entry"}
            if _ledger_hash(entry) != claimed:
                return {"ok": False, "checked": count, "seq": entry.get("seq"),
                        "error": f"entry #{entry.get('seq')} was modified after it was written"}
            if prev is not None and entry.get("prev") != prev:
                return {"ok": False, "checked": count, "seq": entry.get("seq"),
                        "error": f"entry before #{entry.get('seq')} is missing or was changed"}
            if first_seq is None:
                first_seq = entry.get("seq")
            prev = claimed
            count += 1
    return {"ok": True, "checked": count, "first_seq": first_seq}


def _ledger_actor(request):
    actor = request.headers.get("X-Hub-Actor", "").strip()
    if actor:
        return re.sub(r"[^\w:@.+ -]", "", actor)[:80]
    if request.headers.get("X-Hub-Internal-RPC") == "1":
        return "hub"
    return "owner"


def _summarize_body_for_ledger(data):
    if not isinstance(data, dict):
        return ""
    parts = []
    for key, val in data.items():
        if key in _LEDGER_SKIP_BODY_KEYS:
            parts.append(f"{key}=<{len(str(val))} chars>")
            continue
        if isinstance(val, (dict, list)):
            val = json.dumps(val, ensure_ascii=False)
        parts.append(f"{key}={str(val)[:160]}")
    return ", ".join(parts)[:600]


@web.middleware
async def ledger_middleware(request, handler):
    method = request.method.upper()
    path = request.path
    tracked = (
        method in ("POST", "PUT", "DELETE", "PATCH")
        and path.startswith(("/api/fs", "/api/sys", "/api/ai", "/api/term", "/api/mon",
                             "/api/backup", "/api/apps", "/api/cron"))
        and path not in _LEDGER_READONLY_POSTS
        and not path.startswith("/api/fs/upload/")  # chunk traffic; init/finish are logged below
    ) or path in ("/api/fs/upload/init",)
    if path.startswith("/api/fs/upload/") and path.endswith("/finish"):
        tracked = True
    detail = ""
    if tracked and request.content_type == "application/json" and (request.content_length or 0) <= 65536:
        try:
            detail = _summarize_body_for_ledger(await request.json())
        except (ValueError, UnicodeDecodeError):
            detail = ""
    resp = await handler(request)
    if tracked:
        status = getattr(resp, "status", 200)
        action = method.lower() + " " + re.sub(r"/[0-9a-f]{8,}(?=/|$)", "/{id}", path)
        _ledger_add(action, request.query_string or "", detail, actor=_ledger_actor(request),
                    status="ok" if status < 400 else f"http {status}")
    return resp


async def ledger_list(request):
    try:
        limit = min(1000, max(1, int(request.query.get("limit", "200"))))
    except ValueError:
        limit = 200
    try:
        since = float(request.query["since"]) if request.query.get("since") else None
    except ValueError:
        since = None
    return web.json_response({"entries": _ledger_read(limit, since)})


async def ledger_verify(request):
    return web.json_response(await asyncio.get_running_loop().run_in_executor(None, _ledger_verify))


# --------------------------------------------------------------------------- Phase 6: monitoring history, alerts & uptime checks
# Built to cost ~nothing on a busy 2 vCPU box: one sample per MONITOR_INTERVAL reads
# /proc/stat, /proc/meminfo, /proc/net/dev, /proc/loadavg, /proc/vmstat, /proc/pressure
# and statvfs("/") (no subprocesses). Failed units are checked with one systemctl call
# every MONITOR_UNIT_CHECK_SECONDS; certificates come from the cached badge data.
# Alerts travel to the hub over the existing control WebSocket ({"op": "alert"}).

MONITOR_INTERVAL = max(2, int(os.environ.get("MONITOR_INTERVAL", "60")))
MONITOR_UNIT_CHECK_SECONDS = max(MONITOR_INTERVAL, int(os.environ.get("MONITOR_UNIT_CHECK_SECONDS", "120")))
MONITOR_CERT_CHECK_SECONDS = max(30, int(os.environ.get("MONITOR_CERT_CHECK_SECONDS", str(6 * 3600))))
MONITOR_SAVE_SECONDS = max(10, int(os.environ.get("MONITOR_SAVE_SECONDS", "900")))
MONITOR_MIN_CHECK_INTERVAL = max(2, int(os.environ.get("MONITOR_MIN_CHECK_INTERVAL", "30")))
MONITOR_FINE_POINTS = 1440                 # 24 h at the default 60 s
MONITOR_COARSE_STEP = max(60, int(os.environ.get("MONITOR_COARSE_STEP", "600")))
MONITOR_COARSE_POINTS = 1008               # 7 days of 10-minute averages
MONITOR_HISTORY_FILE = Path(os.environ.get("MONITOR_HISTORY_FILE", str(DATA_DIR / "monitor-history.json")))
MONITOR_CONFIG_FILE = Path(os.environ.get("MONITOR_CONFIG_FILE", str(DATA_DIR / "monitor.json")))
MONITOR_MAX_CHECKS = 20
MONITOR_CHECK_RING = 1440
MONITOR_FIELDS = ("ts", "cpu", "iowait", "steal", "load1", "mem", "swap", "disk", "rx", "tx", "psi_mem", "psi_io")
_NET_SKIP_PREFIXES = ("lo", "docker", "veth", "br-", "virbr", "cali", "flannel", "cni", "tun", "wg")
_CHECK_ID_RE = re.compile(r"^[a-z0-9]{6,16}$")
MONITOR_DEFAULTS = {
    "enabled": True,
    "cpu_pct": 90, "cpu_minutes": 10,
    "mem_pct": 95, "mem_minutes": 5,
    "disk_pct": 90,
    "failed_units": True,
    "oom": True,
    "cert_days": 14,
    "checks": [],
}

_mon = {
    "fine": collections.deque(maxlen=MONITOR_FINE_POINTS),
    "coarse": collections.deque(maxlen=MONITOR_COARSE_POINTS),
    "acc": None,                 # {"bucket": int, "n": int, "sums": [...]}
    "prev_cpu": None, "prev_net": None, "prev_ts": None, "oom_seen": None,
    "active": {},                # key -> firing event
    "history": collections.deque(maxlen=200),
    "pending": collections.deque(maxlen=100),
    "checks": {},                # id -> runtime state
    "config": None,
    "control": None,
    "flush_lock": None,
    "checks_changed": None,
    "last_unit_check": 0.0, "last_cert_check": 0.0, "last_save": 0.0,
    "started": time.time(),
}


def _mon_num(src, key, lo, hi):
    raw = src.get(key, MONITOR_DEFAULTS[key])
    try:
        val = int(float(raw))
    except (TypeError, ValueError):
        raise ValueError(f"{key} must be a number.") from None
    if not lo <= val <= hi:
        raise ValueError(f"{key} must be between {lo} and {hi}.")
    return val


def _mon_clean_check(raw, used_ids):
    if not isinstance(raw, dict):
        raise ValueError("Each website check must be an object.")
    url = str(raw.get("url") or "").strip()
    if len(url) > 500:
        raise ValueError("The website address is too long.")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Website address must start with http:// or https:// (for example https://example.com).")
    name = re.sub(r"\s+", " ", str(raw.get("name") or parsed.hostname)).strip()[:60] or parsed.hostname
    try:
        interval = int(raw.get("interval") or 60)
        timeout = int(raw.get("timeout") or 10)
    except (TypeError, ValueError):
        raise ValueError("Check interval and timeout must be numbers.") from None
    interval = min(3600, max(MONITOR_MIN_CHECK_INTERVAL, interval))
    timeout = min(30, max(2, timeout))
    keyword = str(raw.get("keyword") or "").strip()[:100]
    cid = str(raw.get("id") or "")
    if not _CHECK_ID_RE.match(cid) or cid in used_ids:
        cid = secrets.token_hex(4)
    return {"id": cid, "name": name, "url": url, "interval": interval, "timeout": timeout,
            "keyword": keyword, "paused": bool(raw.get("paused", False))}


def _mon_validate_config(data):
    src = data if isinstance(data, dict) else {}
    cfg = {
        "enabled": bool(src.get("enabled", True)),
        "cpu_pct": _mon_num(src, "cpu_pct", 10, 100),
        "cpu_minutes": _mon_num(src, "cpu_minutes", 1, 240),
        "mem_pct": _mon_num(src, "mem_pct", 10, 100),
        "mem_minutes": _mon_num(src, "mem_minutes", 1, 240),
        "disk_pct": _mon_num(src, "disk_pct", 10, 100),
        "failed_units": bool(src.get("failed_units", True)),
        "oom": bool(src.get("oom", True)),
        "cert_days": _mon_num(src, "cert_days", 0, 90),
    }
    checks_raw = src.get("checks", [])
    if not isinstance(checks_raw, list):
        raise ValueError("checks must be a list.")
    if len(checks_raw) > MONITOR_MAX_CHECKS:
        raise ValueError(f"At most {MONITOR_MAX_CHECKS} website checks.")
    used, checks = set(), []
    for item in checks_raw:
        check = _mon_clean_check(item, used)
        used.add(check["id"])
        checks.append(check)
    cfg["checks"] = checks
    return cfg


def _mon_config():
    if _mon["config"] is None:
        raw = _read_json_safe(MONITOR_CONFIG_FILE) or {}
        try:
            _mon["config"] = _mon_validate_config(raw)
        except ValueError:
            _mon["config"] = _mon_validate_config({})
    return _mon["config"]


def _read_cpu_times():
    with open("/proc/stat", encoding="ascii", errors="replace") as fh:
        parts = fh.readline().split()
    vals = [int(x) for x in parts[1:9]]
    while len(vals) < 8:
        vals.append(0)
    return vals  # user nice system idle iowait irq softirq steal


def _read_net_bytes():
    rx = tx = 0
    with open("/proc/net/dev", encoding="ascii", errors="replace") as fh:
        lines = fh.readlines()[2:]
    for line in lines:
        name, _, rest = line.partition(":")
        name = name.strip()
        if not name or name.startswith(_NET_SKIP_PREFIXES):
            continue
        fields = rest.split()
        if len(fields) >= 9:
            try:
                rx += int(fields[0])
                tx += int(fields[8])
            except ValueError:
                continue
    return rx, tx


def _read_oom_kills():
    try:
        with open("/proc/vmstat", encoding="ascii", errors="replace") as fh:
            for line in fh:
                if line.startswith("oom_kill "):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return None


def _read_psi(kind):
    """'some avg60' pressure (percent of time tasks waited) or None without PSI."""
    try:
        with open(f"/proc/pressure/{kind}", encoding="ascii", errors="replace") as fh:
            for line in fh:
                if line.startswith("some "):
                    for tok in line.split():
                        if tok.startswith("avg60="):
                            return round(float(tok[6:]), 1)
    except (OSError, ValueError):
        pass
    return None


def _disk_pct_root():
    try:
        st = os.statvfs("/")
    except OSError:
        return 0.0
    used = (st.f_blocks - st.f_bfree) * st.f_frsize
    avail = st.f_bavail * st.f_frsize
    total = used + avail
    return round(used * 100.0 / total, 1) if total else 0.0


def _mon_take_sample():
    """One reading from /proc. Returns a point list or None for the very first call."""
    ts = time.time()
    cpu = _read_cpu_times()
    net = _read_net_bytes()
    prev_cpu, prev_net, prev_ts = _mon["prev_cpu"], _mon["prev_net"], _mon["prev_ts"]
    _mon["prev_cpu"], _mon["prev_net"], _mon["prev_ts"] = cpu, net, ts
    if prev_cpu is None:
        return None
    delta = [max(0, a - b) for a, b in zip(cpu, prev_cpu)]
    total = sum(delta) or 1
    busy = delta[0] + delta[1] + delta[2] + delta[5] + delta[6]
    dt = max(0.001, ts - prev_ts)
    rx = max(0, net[0] - prev_net[0]) / dt
    tx = max(0, net[1] - prev_net[1]) / dt
    mem = _memory_info()
    swap_pct = round(mem["swap_used_bytes"] * 100.0 / mem["swap_total_bytes"], 1) if mem["swap_total_bytes"] else 0.0
    try:
        load1 = round(os.getloadavg()[0], 2)
    except OSError:
        load1 = 0.0
    return [
        int(ts),
        round(busy * 100.0 / total, 1),
        round(delta[4] * 100.0 / total, 1),
        round(delta[7] * 100.0 / total, 1),
        load1,
        mem["pct"],
        swap_pct,
        _disk_pct_root(),
        int(rx),
        int(tx),
        _read_psi("memory"),
        _read_psi("io"),
    ]


def _mon_add_point(point):
    _mon["fine"].append(point)
    bucket = point[0] // MONITOR_COARSE_STEP
    acc = _mon["acc"]
    if acc is not None and acc["bucket"] != bucket:
        _mon_close_bucket()
        acc = None
    if acc is None:
        acc = {"bucket": bucket, "n": 0, "sums": [0.0] * (len(MONITOR_FIELDS) - 1), "seen": [0] * (len(MONITOR_FIELDS) - 1)}
        _mon["acc"] = acc
    acc["n"] += 1
    for i, val in enumerate(point[1:]):
        if val is not None:
            acc["sums"][i] += val
            acc["seen"][i] += 1


def _mon_close_bucket():
    acc = _mon["acc"]
    if not acc or not acc["n"]:
        return
    row = [int(acc["bucket"] * MONITOR_COARSE_STEP)]
    for i, total in enumerate(acc["sums"]):
        seen = acc["seen"][i]
        row.append(round(total / seen, 2) if seen else None)
    _mon["coarse"].append(row)
    _mon["acc"] = None


def _downsample(points, max_points):
    if len(points) <= max_points:
        return [list(p) for p in points]
    group = -(-len(points) // max_points)
    out = []
    for start in range(0, len(points), group):
        chunk = points[start:start + group]
        row = [chunk[-1][0]]
        for i in range(1, len(MONITOR_FIELDS)):
            vals = [p[i] for p in chunk if i < len(p) and p[i] is not None]
            if not vals:
                row.append(None)
            elif i == 1:  # keep CPU spikes visible: average of mean and max
                row.append(round((sum(vals) / len(vals) + max(vals)) / 2, 1))
            else:
                row.append(round(sum(vals) / len(vals), 2))
        out.append(row)
    return out


RANGE_SECONDS = {"1h": 3600, "6h": 6 * 3600, "24h": 86400, "7d": 7 * 86400}


def _mon_points(range_key, max_points=360):
    span = RANGE_SECONDS.get(range_key, 3600)
    cutoff = time.time() - span
    if span <= 86400:
        pts = [p for p in _mon["fine"] if p[0] >= cutoff]
    else:
        pts = [p for p in _mon["coarse"] if p[0] >= cutoff]
        fine_after = (pts[-1][0] + MONITOR_COARSE_STEP) if pts else cutoff
        pts.extend(p for p in _mon["fine"] if p[0] >= fine_after)
    return _downsample(pts, max_points)


def _mon_stats(points, idx):
    vals = [p[idx] for p in points if idx < len(p) and p[idx] is not None]
    if not vals:
        return None
    return {"avg": round(sum(vals) / len(vals), 1), "max": round(max(vals), 1), "last": round(vals[-1], 1)}


def _mon_save():
    _mon["last_save"] = time.time()
    try:
        _write_json_atomic(MONITOR_HISTORY_FILE, {
            "v": 1,
            "saved": int(time.time()),
            "interval": MONITOR_INTERVAL,
            "fine": list(_mon["fine"]),
            "coarse": list(_mon["coarse"]),
            "checks": {cid: list(st["ring"]) for cid, st in _mon["checks"].items()},
            "history": list(_mon["history"])[:100],
        })
    except OSError as err:
        log(f"monitor: could not save history ({type(err).__name__})")


def _mon_load():
    data = _read_json_safe(MONITOR_HISTORY_FILE)
    if not data or data.get("v") != 1:
        return
    now_ts = time.time()
    width = len(MONITOR_FIELDS)

    def _ok(row, horizon):
        return isinstance(row, list) and len(row) >= 10 and isinstance(row[0], (int, float)) and row[0] >= now_ts - horizon

    for row in data.get("fine") or []:
        if _ok(row, 86400):
            _mon["fine"].append((list(row) + [None] * width)[:width])
    for row in data.get("coarse") or []:
        if _ok(row, 7 * 86400):
            _mon["coarse"].append((list(row) + [None] * width)[:width])
    rings = data.get("checks") if isinstance(data.get("checks"), dict) else {}
    for cid, ring in rings.items():
        if _CHECK_ID_RE.match(str(cid)) and isinstance(ring, list):
            st = _mon_check_state(cid)
            for item in ring[-MONITOR_CHECK_RING:]:
                if isinstance(item, list) and len(item) == 2 and item[0] >= now_ts - 86400:
                    st["ring"].append(item)
    for ev in reversed((data.get("history") or [])[:100]):
        if isinstance(ev, dict) and ev.get("key"):
            _mon["history"].appendleft(ev)


def _mon_check_state(cid):
    st = _mon["checks"].get(cid)
    if st is None:
        st = {"ring": collections.deque(maxlen=MONITOR_CHECK_RING), "state": "unknown", "fails": 0,
              "last": None, "since": time.time(), "next_due": 0.0}
        _mon["checks"][cid] = st
    return st


# ----- alerts

def _mon_emit(event):
    event = dict(event)
    event.setdefault("op", "alert")
    event.setdefault("ts", time.time())
    _mon["history"].appendleft({k: v for k, v in event.items() if k != "op"})
    _mon["pending"].append(event)
    if _mon["control"] is not None:
        asyncio.ensure_future(_mon_flush())


async def _mon_flush():
    if _mon["flush_lock"] is None:
        _mon["flush_lock"] = asyncio.Lock()
    async with _mon["flush_lock"]:
        while _mon["pending"]:
            control = _mon["control"]
            if control is None or control.closed:
                return
            try:
                await control.send_json(_mon["pending"][0])
            except (ConnectionResetError, RuntimeError, aiohttp.ClientError, OSError):
                return
            _mon["pending"].popleft()


async def _mon_on_connect(control):
    """Called after hello: flush queued events, then tell the hub what is still firing."""
    _mon["control"] = control
    await _mon_flush()
    try:
        await control.send_json({"op": "alerts_sync", "active": [
            {k: v for k, v in ev.items() if k != "op"} for ev in _mon["active"].values()
        ]})
    except (ConnectionResetError, RuntimeError, aiohttp.ClientError, OSError):
        pass


def _mon_set(key, firing, severity="warning", title="", body="", detail=""):
    """Fire or resolve one alert. Repeated firing only refreshes the stored text."""
    cfg = _mon_config()
    active = _mon["active"].get(key)
    if firing and cfg["enabled"]:
        if active:
            active["body"] = body[:500]
            return
        event = {"key": key, "state": "firing", "severity": severity, "title": title[:120],
                 "body": body[:500], "detail": redact_secrets(detail)[:2000], "ts": time.time()}
        _mon["active"][key] = event
        _mon_emit(event)
    elif active and (not firing or not cfg["enabled"]):
        del _mon["active"][key]
        mins = max(1, int((time.time() - active["ts"]) // 60))
        _mon_emit({"key": key, "state": "resolved", "severity": "ok",
                   "title": f"Resolved: {active['title']}"[:120],
                   "body": (body or "Back to normal")[:400] + f" (lasted about {mins} min).",
                   "ts": time.time()})


def _mon_event(key, severity, title, body, detail=""):
    if not _mon_config()["enabled"]:
        return
    _mon_emit({"key": key, "state": "event", "severity": severity, "title": title[:120],
               "body": body[:500], "detail": redact_secrets(detail)[:2000], "ts": time.time()})


def _fmt_top(procs, field):
    parts = []
    for p in procs[:3]:
        name = p.get("comm") or p.get("command") or "?"
        if field == "cpu":
            parts.append(f"{name} ({p.get('cpu_pct', 0):.0f}%)")
        else:
            parts.append(f"{name} ({p.get('rss_kb', 0) // 1024} MB)")
    return ", ".join(parts)


async def _mon_eval_thresholds():
    cfg = _mon_config()
    pts = list(_mon["fine"])
    if not pts:
        return
    last = pts[-1]

    n_cpu = max(1, -(-cfg["cpu_minutes"] * 60 // MONITOR_INTERVAL))
    window = pts[-n_cpu:]
    cpu_hot = len(window) >= n_cpu and all((p[1] or 0) >= cfg["cpu_pct"] for p in window)
    if cpu_hot and "cpu" not in _mon["active"]:
        top = _fmt_top(await _top_processes("cpu", 3), "cpu")
        _mon_set("cpu", True, "warning", f"CPU above {cfg['cpu_pct']}% for {cfg['cpu_minutes']} min",
                 f"CPU is at {last[1]:.0f}%. Busiest: {top or 'unknown'}.")
    elif "cpu" in _mon["active"] and (last[1] or 0) < cfg["cpu_pct"] - 5:
        _mon_set("cpu", False, body=f"CPU is down to {last[1]:.0f}%")

    n_mem = max(1, -(-cfg["mem_minutes"] * 60 // MONITOR_INTERVAL))
    window = pts[-n_mem:]
    mem_hot = len(window) >= n_mem and all((p[5] or 0) >= cfg["mem_pct"] for p in window)
    if mem_hot and "mem" not in _mon["active"]:
        top = _fmt_top(await _top_processes("rss", 3), "rss")
        free_mb = _memory_info()["available_bytes"] // 1048576
        _mon_set("mem", True, "critical", f"Memory above {cfg['mem_pct']}% for {cfg['mem_minutes']} min",
                 f"Only {free_mb} MB left. Biggest: {top or 'unknown'}. Apps may be killed soon.")
    elif "mem" in _mon["active"] and (last[5] or 0) < cfg["mem_pct"] - 5:
        _mon_set("mem", False, body=f"Memory use is down to {last[5]:.0f}%")

    disk = last[7] or 0
    if disk >= cfg["disk_pct"] and "disk" not in _mon["active"]:
        try:
            st = os.statvfs("/")
            free_gb = st.f_bavail * st.f_frsize / 1e9
        except OSError:
            free_gb = 0
        _mon_set("disk", True, "critical" if disk >= 95 else "warning", f"Disk {disk:.0f}% full",
                 f"Only {free_gb:.1f} GB free on /. Open Health → Cleanup to free space safely.")
    elif "disk" in _mon["active"] and disk < cfg["disk_pct"] - 2:
        _mon_set("disk", False, body=f"Disk is now {disk:.0f}% full")

    if cfg["oom"]:
        count = _read_oom_kills()
        seen = _mon["oom_seen"]
        _mon["oom_seen"] = count
        if count is not None and seen is not None and count > seen:
            victims = ""
            rc, out, _ = await run_cmd(["journalctl", "-k", "--since", f"-{MONITOR_INTERVAL + 90}s",
                                        "--no-pager", "-o", "short-iso"], timeout=10, nice_val=10)
            if rc == 0:
                names = [m.group(2) for m in _OOM_PROC_RE.finditer(out)]
                victims = ", ".join(dict.fromkeys(names))[:200]
            _mon_event("oom", "critical", "Out of memory: a program was killed",
                       f"The kernel stopped {victims or 'a process'} to free memory "
                       f"({count - seen} kill{'s' if count - seen > 1 else ''}). Open Health → Investigate.",
                       detail=out[-1500:] if rc == 0 else "")


async def _mon_eval_units():
    cfg = _mon_config()
    _mon["last_unit_check"] = time.monotonic()
    if not cfg["failed_units"]:
        for key in [k for k in _mon["active"] if k.startswith("unit:")]:
            _mon_set(key, False, body="Service alerts turned off")
        return
    rc, out, _ = await run_cmd(["systemctl", "list-units", "--state=failed", "--no-legend", "--plain",
                                "--no-pager"], timeout=15, nice_val=10)
    if rc != 0:
        return
    failed = set()
    for line in out.splitlines():
        unit = line.split()[0] if line.split() else ""
        if not unit or unit.startswith((JOB_UNIT_PREFIX, TERM_UNIT_PREFIX, "myservers-test")):
            continue
        failed.add(unit)
    for unit in sorted(failed):
        key = f"unit:{unit}"
        if key in _mon["active"]:
            continue
        _, logs, _ = await run_cmd(["journalctl", "-u", unit, "-n", "8", "--no-pager", "-o", "cat"],
                                   timeout=10, nice_val=10)
        protected = is_protected_unit(unit)
        _mon_set(key, True, "critical" if protected else "warning", f"Service failed: {unit}",
                 f"{unit} stopped with an error. Open Health → Investigate for the cause.",
                 detail=logs[-1500:])
    for key in [k for k in _mon["active"] if k.startswith("unit:")]:
        if key[5:] not in failed:
            _mon_set(key, False, body=f"{key[5:]} is no longer failed")


async def _mon_eval_certs():
    cfg = _mon_config()
    _mon["last_cert_check"] = time.monotonic()
    if cfg["cert_days"] <= 0:
        return
    try:
        summary = await _health_badge_summary(force=False)
    except Exception:  # noqa: BLE001 - never let the monitor die on a probe
        return
    sites = _parse_nginx_sites()
    certs = await asyncio.gather(*[_read_cert_info(cp) for cp in sorted({s["cert_path"] for s in sites if s["cert_path"]})])
    expiring = {}
    for c in certs:
        if c.get("present") and c.get("days_left") is not None and c["days_left"] < cfg["cert_days"]:
            expiring[c.get("cert_name") or os.path.basename(c["cert_path"])] = c["days_left"]
    del summary
    for name, days in expiring.items():
        _mon_set(f"cert:{name}", True, "critical" if days < 3 else "warning",
                 f"SSL certificate expires in {max(0, days)} days",
                 f"The certificate {name} must be renewed or visitors will see a security warning. "
                 f"Open Health → SSL & DNS → Renew.")
    for key in [k for k in _mon["active"] if k.startswith("cert:")]:
        if key[5:] not in expiring:
            _mon_set(key, False, body="Certificate renewed")


# ----- uptime checks

async def _mon_probe(session, check):
    t0 = time.monotonic()
    try:
        async with session.get(check["url"], allow_redirects=True, max_redirects=5,
                               timeout=aiohttp.ClientTimeout(total=check["timeout"]),
                               headers={"User-Agent": "MyServers-Uptime/1.0", "Cache-Control": "no-cache"}) as resp:
            status = resp.status
            ok = status < 400
            err = "" if ok else f"HTTP {status}"
            if ok and check.get("keyword"):
                body = await resp.content.read(512 * 1024)
                if check["keyword"].encode("utf-8", "ignore") not in body:
                    ok, err = False, f"Page loaded but the text \"{check['keyword'][:40]}\" was missing"
            ms = int((time.monotonic() - t0) * 1000)
            return ok, status, ms, err
    except asyncio.TimeoutError:
        return False, 0, None, f"No answer within {check['timeout']} s"
    except aiohttp.ClientConnectorCertificateError:
        return False, 0, None, "SSL certificate problem (expired or wrong name)"
    except aiohttp.ClientConnectorError as err:
        text = str(getattr(err, "os_error", "") or err)
        errno_val = getattr(getattr(err, "os_error", None), "errno", None)
        if "Name or service not known" in text or "nodename nor servname" in text or "Temporary failure in name resolution" in text:
            return False, 0, None, "Domain name does not resolve (DNS)"
        if errno_val == 111 or "Connection refused" in text or "Errno 111" in text:
            return False, 0, None, "Connection refused (nothing listening)"
        return False, 0, None, f"Cannot connect: {text[:120]}"
    except (aiohttp.ClientError, OSError, ValueError) as err:
        return False, 0, None, f"{type(err).__name__}: {str(err)[:120]}"


async def _mon_run_check(session, check):
    st = _mon_check_state(check["id"])
    ok, status, ms, err = await _mon_probe(session, check)
    now_ts = time.time()
    st["ring"].append([int(now_ts), ms if ok else -1])
    st["last"] = {"ok": ok, "status": status, "ms": ms, "error": err, "ts": now_ts}
    key = f"check:{check['id']}"
    if ok:
        st["fails"] = 0
        if st["state"] != "up":
            st["state"], st["since"] = "up", now_ts
        _mon_set(key, False, body=f"{check['name']} is back up ({ms} ms)")
    else:
        st["fails"] += 1
        if st["fails"] >= 2 and st["state"] != "down":
            st["state"], st["since"] = "down", now_ts
        if st["fails"] >= 2:
            _mon_set(key, True, "critical", f"Website down: {check['name']}",
                     f"{check['url']} — {err}. Checked from this server twice in a row.")
    return st["last"]


async def _mon_checks_loop():
    changed = _mon["checks_changed"]
    connector = aiohttp.TCPConnector(limit=4, force_close=True, ttl_dns_cache=60)
    async with aiohttp.ClientSession(connector=connector, cookie_jar=aiohttp.DummyCookieJar()) as session:
        while True:
            cfg = _mon_config()
            now_m = time.monotonic()
            live = [c for c in cfg["checks"] if not c.get("paused")]
            due = [c for c in live if _mon_check_state(c["id"])["next_due"] <= now_m]
            for check in due:
                _mon_check_state(check["id"])["next_due"] = now_m + check["interval"]
            if due:
                await asyncio.gather(*[_mon_run_check(session, c) for c in due], return_exceptions=True)
            ids = {c["id"] for c in cfg["checks"]}
            for cid in [c for c in _mon["checks"] if c not in ids]:
                _mon["checks"].pop(cid, None)
                _mon_set(f"check:{cid}", False, body="Check removed")
            for c in cfg["checks"]:
                if c.get("paused"):
                    _mon_set(f"check:{c['id']}", False, body="Check paused")
            waits = [_mon_check_state(c["id"])["next_due"] - time.monotonic() for c in live]
            sleep_s = min([w for w in waits if w > 0] + [300])
            changed.clear()
            try:
                await asyncio.wait_for(changed.wait(), timeout=max(1.0, sleep_s))
            except asyncio.TimeoutError:
                pass


async def _mon_loop():
    _mon_load()
    _mon_config()
    _mon["oom_seen"] = _read_oom_kills()
    try:
        _mon_take_sample()  # primes the counters
    except OSError:
        pass
    _mon["last_save"] = time.time()
    # first unit check soon after start, then on its own cadence
    _mon["last_unit_check"] = time.monotonic() - MONITOR_UNIT_CHECK_SECONDS + min(30, MONITOR_INTERVAL * 2)
    _mon["last_cert_check"] = time.monotonic() - MONITOR_CERT_CHECK_SECONDS + 60
    try:
        while True:
            await asyncio.sleep(MONITOR_INTERVAL - (time.time() % MONITOR_INTERVAL) if MONITOR_INTERVAL >= 30 else MONITOR_INTERVAL)
            try:
                point = _mon_take_sample()
                if point:
                    _mon_add_point(point)
                    await _mon_eval_thresholds()
                if time.monotonic() - _mon["last_unit_check"] >= MONITOR_UNIT_CHECK_SECONDS:
                    await _mon_eval_units()
                if time.monotonic() - _mon["last_cert_check"] >= MONITOR_CERT_CHECK_SECONDS:
                    await _mon_eval_certs()
                if time.time() - _mon["last_save"] >= MONITOR_SAVE_SECONDS:
                    _mon_save()
            except asyncio.CancelledError:
                raise
            except Exception as err:  # noqa: BLE001 - the monitor must never take the agent down
                log(f"monitor: sample failed ({type(err).__name__}: {err})")
    finally:
        _mon_save()


def _mon_check_view(check):
    st = _mon["checks"].get(check["id"]) or {"ring": [], "state": "unknown", "last": None, "since": None}
    ring = list(st["ring"])
    cutoff = time.time() - 86400
    day = [r for r in ring if r[0] >= cutoff]
    up = sum(1 for r in day if r[1] >= 0)
    oks = [r[1] for r in day if r[1] >= 0]
    return {
        **check,
        "state": st["state"] if not check.get("paused") else "paused",
        "since": st.get("since"),
        "last": st.get("last"),
        "uptime_24h": round(up * 100.0 / len(day), 2) if day else None,
        "avg_ms_24h": int(sum(oks) / len(oks)) if oks else None,
        "recent": [r[1] for r in ring[-48:]],
    }


def _mon_current():
    pts = list(_mon["fine"])
    mem = _memory_info()
    try:
        st = os.statvfs("/")
        disk_total = st.f_blocks * st.f_frsize
        disk_free = st.f_bavail * st.f_frsize
    except OSError:
        disk_total = disk_free = 0
    last = pts[-1] if pts else None
    return {
        "point": last,
        "cpu_count": os.cpu_count() or 1,
        "mem_total": mem["total_bytes"],
        "mem_available": mem["available_bytes"],
        "swap_total": mem["swap_total_bytes"],
        "disk_total": disk_total,
        "disk_free": disk_free,
        "uptime_s": _uptime_seconds(),
    }


def _uptime_seconds():
    try:
        return float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        return 0.0


async def mon_metrics(request):
    rng = request.query.get("range", "1h")
    if rng not in RANGE_SECONDS:
        return json_error(400, "range must be one of 1h, 6h, 24h, 7d.")
    try:
        max_points = min(720, max(30, int(request.query.get("points", "360"))))
    except ValueError:
        max_points = 360
    return web.json_response({
        "range": rng,
        "interval": MONITOR_INTERVAL,
        "fields": list(MONITOR_FIELDS),
        "points": _mon_points(rng, max_points),
        "current": _mon_current(),
        "collecting_since": _mon["fine"][0][0] if _mon["fine"] else None,
    })


async def mon_status(request):
    cfg = _mon_config()
    return web.json_response({
        "config": cfg,
        "active": sorted(_mon["active"].values(), key=lambda e: -e["ts"]),
        "history": list(_mon["history"])[:60],
        "checks": [_mon_check_view(c) for c in cfg["checks"]],
        "hub_connected": _mon["control"] is not None and not _mon["control"].closed,
        "pending": len(_mon["pending"]),
        "interval": MONITOR_INTERVAL,
    })


async def mon_config_put(request):
    data = await read_json(request)
    try:
        cfg = _mon_validate_config(data)
    except ValueError as err:
        return json_error(400, str(err))
    _write_json_atomic(MONITOR_CONFIG_FILE, cfg)
    _mon["config"] = cfg
    if not cfg["enabled"]:
        for key in list(_mon["active"]):
            _mon_set(key, False, body="Alerts turned off")
    for check in cfg["checks"]:
        _mon_check_state(check["id"])["next_due"] = min(_mon_check_state(check["id"])["next_due"], time.monotonic() + 1)
    if _mon["checks_changed"] is not None:
        _mon["checks_changed"].set()
    _ledger_add("monitor.config", "alerts & website checks", f"{len(cfg['checks'])} checks, enabled={cfg['enabled']}")
    return web.json_response({"ok": True, "config": cfg})


async def mon_check_now(request):
    data = await read_json(request)
    try:
        check = _mon_clean_check(data, set())
    except ValueError as err:
        return json_error(400, str(err))
    connector = aiohttp.TCPConnector(limit=1, force_close=True)
    async with aiohttp.ClientSession(connector=connector, cookie_jar=aiohttp.DummyCookieJar()) as session:
        ok, status, ms, err = await _mon_probe(session, check)
    return web.json_response({"ok": ok, "status": status, "ms": ms, "error": err})


async def mon_test_alert(request):
    _mon_event("test", "info", "Test alert",
               "Alerts from this server reach you. You can change them in Health → Monitor.")
    await asyncio.sleep(0)
    return web.json_response({"ok": True, "hub_connected": _mon["control"] is not None})


async def ai_metrics(request):
    try:
        hours = min(168, max(1, int(request.query.get("hours", "24"))))
    except ValueError:
        hours = 24
    rng = "1h" if hours <= 1 else "6h" if hours <= 6 else "24h" if hours <= 24 else "7d"
    pts = _mon_points(rng, 2000)
    cutoff = time.time() - hours * 3600
    pts = [p for p in pts if p[0] >= cutoff]
    names = {1: "cpu_pct", 2: "iowait_pct", 3: "steal_pct", 4: "load1", 5: "mem_pct", 6: "swap_pct",
             7: "disk_pct", 8: "net_rx_bytes_s", 9: "net_tx_bytes_s", 10: "mem_pressure_pct", 11: "io_pressure_pct"}
    cfg = _mon_config()
    return web.json_response({
        "hours": hours,
        "samples": len(pts),
        "stats": {name: _mon_stats(pts, idx) for idx, name in names.items()},
        "current": _mon_current(),
        "active_alerts": [{k: ev[k] for k in ("key", "severity", "title", "body", "ts")} for ev in _mon["active"].values()],
        "recent_alerts": [{k: ev.get(k) for k in ("key", "state", "title", "ts")} for ev in list(_mon["history"])[:20]],
        "website_checks": [{k: v for k, v in _mon_check_view(c).items() if k != "recent"} for c in cfg["checks"]],
    })


async def ai_ops(request):
    """One read-only picture of the server's operations for AI keys: alerts, backups, scheduled
    tasks, apps and pending safe changes. Commands and output are passed through redact_secrets()."""
    now_ts = time.time()
    out = {"server_time_utc": time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime(now_ts)),
           "active_alerts": [{k: ev.get(k) for k in ("key", "severity", "title", "body", "ts")}
                             for ev in _mon["active"].values()]}
    backups = []
    for job in _backup_config()["jobs"]:
        snaps = _snapshots(job["id"])
        last = snaps[0] if snaps else None
        backups.append({
            "name": job.get("name"), "schedule": job.get("schedule"), "at": job.get("at"),
            "paused": bool(job.get("paused")), "snapshots": len(snaps),
            "last_snapshot": last and {k: last.get(k) for k in ("created", "bytes", "files", "verify_ok", "verified_at")},
            "damaged": sum(1 for s in snaps if s.get("verify_ok") is False),
            "last_status": job.get("last_status"),
            "hours_since_last": round((now_ts - last["created"]) / 3600, 1) if last and last.get("created") else None,
        })
    out["backups"] = backups
    tasks = []
    for job in _cron_cfg()["jobs"]:
        runs = _cron_runs(job["id"], limit=10)
        streak = 0
        for r in runs:
            if r.get("status") in ("failed", "timeout"):
                streak += 1
            else:
                break
        nxt = _cron_next(job["schedule"], count=1) if job.get("enabled", True) else []
        item = {"name": job["name"], "schedule": job["schedule"], "describe": _cron_describe(job["schedule"]),
                "enabled": job.get("enabled", True), "user": job.get("user", "root"),
                "command": redact_secrets(job["command"])[:500], "next_run": nxt[0] if nxt else None,
                "failing_streak": streak}
        if runs:
            last = runs[0]
            item["last_run"] = {k: last.get(k) for k in ("start", "status", "exit", "duration", "trigger")}
            if last.get("status") in ("failed", "timeout"):
                item["last_run"]["output_tail"] = redact_secrets(last.get("output", ""))[-1500:]
        tasks.append(item)
    out["scheduled_tasks"] = tasks
    apps = []
    meta = _apps_load()["apps"]
    if meta and _docker_available():
        rc, lines, _ = await _docker(["ps", "-a", "--filter", f"label=myservers.ns={APPS_PREFIX}", "--format",
                                      "{{.Label \"myservers.app\"}}\t{{.State}}\t{{.Status}}"], timeout=15)
        live = {}
        for line in lines.splitlines() if rc == 0 else []:
            parts = line.split("\t")
            if len(parts) == 3:
                live[parts[0]] = {"state": parts[1], "status": parts[2]}
        for name, m in sorted(meta.items()):
            v = _app_view(name, m, live)
            apps.append({k: v.get(k) for k in ("name", "template", "image", "host_port", "domain", "mem", "state", "status")})
    out["apps"] = apps
    out["pending_safe_changes"] = [
        {k: s.get(k) for k in ("kind", "description", "status", "seconds_left")}
        for s in (_guard_public(x) for x in _guard_pending.values()) if s.get("status") == "pending"]
    problems = [f"alert: {a['title']}" for a in out["active_alerts"]]
    problems += [f"backup '{b['name']}' has {b['damaged']} damaged snapshot(s)" for b in backups if b["damaged"]]
    problems += [f"backup '{b['name']}' last ran {b['hours_since_last']} h ago" for b in backups
                 if not b["paused"] and b["schedule"] in ("hourly", "daily", "weekly") and b["hours_since_last"] is not None
                 and b["hours_since_last"] > {"hourly": 3, "daily": 30, "weekly": 8 * 24}[b["schedule"]]]
    problems += [f"scheduled task '{t['name']}' failed {t['failing_streak']} time(s) in a row" for t in tasks if t["failing_streak"]]
    problems += [f"app '{a['name']}' is {a['state']}" for a in apps if a.get("state") != "running"]
    out["needs_attention"] = problems
    return web.json_response(out)


# --------------------------------------------------------------------------- Phase 6: Failure Investigator (read-only)
# "Why did my app break?" Collects evidence with read-only commands only (journalctl,
# systemctl show, docker inspect/logs, ss, openssl, nginx -t, local HTTP probes, /proc,
# the change ledger and apt history), builds one UTC timeline, then a deterministic rule
# engine ranks hypotheses. Facts and guesses are kept apart; gaps are stated, and every
# text snippet is passed through redact_secrets() before it leaves this function.
# Nothing here writes, restarts or signals anything.

INVESTIGATE_BUDGET_S = float(os.environ.get("INVESTIGATE_BUDGET_S", "9"))
_INV_ERR_RE = re.compile(
    r"(?i)(error|\bfail(?:ed|ure|ing)?\b|fatal|panic|exception|traceback|refused|denied|killed|segfault|"
    r"timed? ?out|unavailable|cannot|can't|could not|no space left|too many open files|out of memory|"
    r"\boom\b|address already in use|eaddrinuse|econnrefused|econnreset|enoent|eacces|emfile|"
    r"exited, code=|exit code|status=\d+/|main process exited|crash|unhealthy|\b50[234]\b)")
_INV_OK_ACCESS_RE = re.compile(r'HTTP/[\d.]+"\s+[1-4]\d\d\b')


def _inv_is_error(msg, prio=6):
    if prio <= 3:
        return True
    if _INV_OK_ACCESS_RE.search(msg):
        return False
    return bool(_INV_ERR_RE.search(msg))
_INV_NORM_RE = re.compile(r"(?i)\b0x[0-9a-f]+\b|\b[0-9a-f]{8,}\b|\d+(?:[.:]\d+)*")
_INV_NGINX_TS_RE = re.compile(r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[(\w+)\]")
_INV_APT_START_RE = re.compile(r"^Start-Date:\s+(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})")
_INV_UPSTREAM_RE = re.compile(r"\bproxy_pass\s+(https?)://([^;/\s]+)")
_INV_UPSTREAM_BLOCK_RE = re.compile(r"\bupstream\s+([A-Za-z0-9_.-]+)\s*\{([^}]*)\}", re.S)
_INV_UPSTREAM_SERVER_RE = re.compile(r"\bserver\s+([^;\s]+)")
EXIT_CODE_MEANING = {
    0: "exited normally",
    1: "the app reported an error and quit",
    2: "wrong command-line options or a bad config",
    126: "the program could not be run (permissions)",
    127: "the program or one of its files was not found",
    130: "stopped with Ctrl-C (SIGINT)",
    134: "aborted itself (SIGABRT) — usually a crash",
    137: "was force-killed (SIGKILL) — often the out-of-memory killer or a hard stop",
    139: "crashed (segmentation fault)",
    143: "was asked to stop (SIGTERM) — a normal shutdown or restart",
}
DB_PORTS = {5432: "PostgreSQL", 3306: "MySQL/MariaDB", 6379: "Redis", 27017: "MongoDB",
            11211: "Memcached", 5672: "RabbitMQ", 9200: "Elasticsearch"}



def _inv_iso(ts):
    try:
        return datetime.fromtimestamp(float(ts), timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


def _inv_clip(text, limit=300):
    text = redact_secrets(str(text or "")).replace("\r", "")
    text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


class _Evidence:
    """Collects facts (each with an id) and timeline events for one investigation."""

    def __init__(self):
        self.facts = []
        self.events = []
        self.gaps = []
        self.sources = []

    def fact(self, source, text, ts=None, level="info", tag=""):
        fid = f"E{len(self.facts) + 1}"
        self.facts.append({"id": fid, "ts": ts, "time": _inv_iso(ts) if ts else "", "source": source,
                           "text": _inv_clip(text), "level": level, "tag": tag})
        return fid

    def event(self, ts, source, text, kind="log", level="info"):
        if ts:
            self.events.append({"ts": float(ts), "source": source, "text": _inv_clip(text, 240),
                                "kind": kind, "level": level})

    def gap(self, text):
        if text not in self.gaps:
            self.gaps.append(text)


async def _inv_journal(args, since_ts, limit=300, timeout=6):
    """journalctl -o json rows: [{"ts", "msg", "unit", "prio", "ident", "pid"}]."""
    cmd = ["journalctl", *args, "--since", f"@{int(since_ts)}", "--no-pager", "-o", "json",
           "-n", str(limit), "--output-fields=MESSAGE,PRIORITY,_SYSTEMD_UNIT,UNIT,SYSLOG_IDENTIFIER,_PID,_COMM"]
    rc, out, _ = await run_cmd(cmd, timeout=timeout, nice_val=15)
    rows = []
    if rc != 0:
        return None
    for line in out.splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        msg = rec.get("MESSAGE")
        if isinstance(msg, list):
            try:
                msg = bytes(msg).decode("utf-8", "replace")
            except (TypeError, ValueError):
                msg = ""
        try:
            ts = int(rec.get("__REALTIME_TIMESTAMP", "0")) / 1e6
        except (TypeError, ValueError):
            ts = 0
        try:
            prio = int(rec.get("PRIORITY", 6))
        except (TypeError, ValueError):
            prio = 6
        rows.append({"ts": ts, "msg": str(msg or ""), "unit": rec.get("_SYSTEMD_UNIT") or rec.get("UNIT") or "",
                     "prio": prio, "ident": rec.get("SYSLOG_IDENTIFIER") or rec.get("_COMM") or "",
                     "pid": rec.get("_PID") or ""})
    return rows


def _inv_nginx_upstreams(domain):
    """proxy_pass targets for server blocks that serve `domain` → [(scheme, host, port)]."""
    files = []
    for site in _parse_nginx_sites():
        if site["domain"] == domain:
            files = site["source_files"]
            break
    upstream_blocks = {}
    out = []
    texts = {}
    for fp in files:
        try:
            texts[fp] = Path(fp).read_text(errors="replace")
        except OSError:
            continue
        for m in _INV_UPSTREAM_BLOCK_RE.finditer(texts[fp]):
            upstream_blocks[m.group(1)] = [s.group(1) for s in _INV_UPSTREAM_SERVER_RE.finditer(m.group(2))]
    for fp, text in texts.items():
        clean = "\n".join(ln.split("#", 1)[0] for ln in text.splitlines())
        for block in re.split(r"(?m)^\s*server\s*\{", clean)[1:]:
            names = re.findall(r"\bserver_name\s+([^;]+);", block)
            if not any(domain in n.lower().split() for n in names):
                continue
            location = "/"
            for line in block.splitlines():
                ml = re.search(r"\blocation\s+(?:[=~^*]+\s*)?(\S+)\s*\{", line)
                if ml:
                    location = ml.group(1)
                m = _INV_UPSTREAM_RE.search(line)
                if not m:
                    continue
                scheme, hostport = m.group(1), m.group(2)
                if "$" in hostport:
                    continue
                targets = upstream_blocks.get(hostport, [hostport])
                for t in targets:
                    host, _, port = t.rpartition(":")
                    if not host:
                        host, port = t, ("443" if scheme == "https" else "80")
                    if port.isdigit():
                        out.append((scheme, host.strip("[]"), int(port), location))
    return list(dict.fromkeys(out)), files


async def _inv_listeners():
    """port -> [{"pid", "comm", "addr"}] from ss."""
    rc, out, _ = await run_cmd(["ss", "-tlnpH"], timeout=5)
    result = {}
    if rc != 0:
        return result
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        addr, _, port = parts[3].rpartition(":")
        if not port.isdigit():
            continue
        procs = re.findall(r'\("([^"]+)",pid=(\d+)', line)
        entry = result.setdefault(int(port), [])
        for comm, pid in procs or [("?", "0")]:
            entry.append({"pid": int(pid), "comm": comm, "addr": addr.strip("[]")})
    return result


def _inv_owner_of_pid(pid, id_map):
    """('unit', name) / ('container', name) / (None, None) from /proc/<pid>/cgroup."""
    try:
        cg = Path(f"/proc/{pid}/cgroup").read_text()
    except OSError:
        return None, None
    m = re.search(r"docker[-/]([0-9a-f]{12,64})", cg)
    if m:
        cid = m.group(1)
        for full, name in id_map.items():
            if full.startswith(cid) or cid.startswith(full[:12]):
                return "container", name
        return "container", cid[:12]
    m = re.search(r"/([A-Za-z0-9@._\\-]+\.service)", cg)
    if m:
        return "unit", m.group(1)
    return None, None


async def _inv_docker_port_owner(port):
    if not _docker_available():
        return None
    rc, out, _ = await run_cmd(["docker", "ps", "--format", "{{.Names}}\t{{.Ports}}"], timeout=6, nice_val=10)
    if rc != 0:
        return None
    for line in out.splitlines():
        name, _, ports = line.partition("\t")
        if re.search(rf"(?:^|[\s,])(?:[\d.]+|\[::\]|::):{port}->", ports):
            return name.strip()
    return None


async def _inv_probe_http(url, host_header="", timeout_s=6, verify_ssl=True):
    t0 = time.monotonic()
    headers = {"User-Agent": "MyServers-Investigator/1.0"}
    if host_header:
        headers["Host"] = host_header
    try:
        conn = aiohttp.TCPConnector(ssl=True if verify_ssl else False, force_close=True, limit=1)
        async with aiohttp.ClientSession(connector=conn, cookie_jar=aiohttp.DummyCookieJar(),
                                         timeout=aiohttp.ClientTimeout(total=timeout_s)) as sess:
            async with sess.get(url, headers=headers, allow_redirects=False) as resp:
                return {"ok": resp.status < 500, "status": resp.status, "ms": int((time.monotonic() - t0) * 1000), "error": ""}
    except asyncio.TimeoutError:
        return {"ok": False, "status": 0, "ms": None, "error": f"no answer within {timeout_s} s"}
    except aiohttp.ClientConnectorCertificateError:
        return {"ok": False, "status": 0, "ms": None, "error": "TLS certificate rejected (expired or wrong name)"}
    except aiohttp.ClientConnectorError as err:
        text = str(getattr(err, "os_error", "") or err)
        if "refused" in text.lower() or getattr(getattr(err, "os_error", None), "errno", None) == 111 or "Errno 111" in text:
            return {"ok": False, "status": 0, "ms": None, "error": "connection refused (nothing listening)"}
        return {"ok": False, "status": 0, "ms": None, "error": _inv_clip(text, 140)}
    except (aiohttp.ClientError, OSError, ValueError) as err:
        return {"ok": False, "status": 0, "ms": None, "error": _inv_clip(f"{type(err).__name__}: {err}", 140)}


async def _inv_tcp_open(host, port, timeout_s=3):
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout_s)
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, ConnectionError):
            pass
        return True, ""
    except asyncio.TimeoutError:
        return False, "timed out"
    except ConnectionRefusedError:
        return False, "refused"
    except OSError as err:
        return False, type(err).__name__


def _inv_read_tail(path, max_bytes=262144):
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - max_bytes))
            data = fh.read()
        lines = data.decode("utf-8", "replace").splitlines()
        return lines[1:] if size > max_bytes else lines
    except OSError:
        return None


def _inv_nginx_errors(since_ts, needles):
    lines = _inv_read_tail(NGINX_ERROR_LOG) if NGINX_ERROR_LOG else None
    if lines is None:
        return None
    rows = []
    for line in lines:
        m = _INV_NGINX_TS_RE.match(line)
        if not m:
            continue
        try:
            ts = time.mktime(time.strptime(m.group(1), "%Y/%m/%d %H:%M:%S"))
        except ValueError:
            continue
        if ts < since_ts:
            continue
        if needles and not any(n in line for n in needles):
            continue
        rows.append({"ts": ts, "level": m.group(2), "msg": line[len(m.group(0)):].strip()})
    return rows


def _inv_apt_changes(since_ts):
    lines = _inv_read_tail("/var/log/apt/history.log", 131072)
    out = []
    if not lines:
        return out
    current = None
    for line in lines:
        m = _INV_APT_START_RE.match(line)
        if m:
            try:
                ts = time.mktime(time.strptime(f"{m.group(1)} {m.group(2)}", "%Y-%m-%d %H:%M:%S"))
            except ValueError:
                ts = 0
            current = {"ts": ts, "what": []}
            out.append(current)
        elif current is not None and line.split(":", 1)[0] in ("Install", "Upgrade", "Remove", "Purge"):
            kind, pkgs = line.split(":", 1)
            names = [p.split(":")[0].split(" ")[0] for p in re.split(r"\),\s*", pkgs.strip()) if p.strip()]
            current["what"].append(f"{kind.lower()} {', '.join(names[:6])}{' …' if len(names) > 6 else ''}")
    return [c for c in out if c["ts"] >= since_ts and c["what"]]


def _inv_group(rows, source, key_fn=None):
    """Collapse repeated lines: [(first_ts, last_ts, count, sample)] in first-seen order."""
    groups = {}
    for row in rows:
        norm = _INV_NORM_RE.sub("#", row["msg"])[:160] if key_fn is None else key_fn(row)
        g = groups.get(norm)
        if g is None:
            groups[norm] = {"first": row["ts"], "last": row["ts"], "count": 1, "sample": row["msg"], "source": source}
        else:
            g["count"] += 1
            g["last"] = max(g["last"], row["ts"])
    return sorted(groups.values(), key=lambda g: g["first"])


async def _inv_resolve_scope(target, sites, pm2):
    t = (target or "").strip()
    scope = {"input": t, "kind": "server", "domain": None, "url": None, "units": [], "containers": [],
             "pm2": [], "ports": [], "upstreams": [], "nginx_files": []}
    if not t:
        return scope
    if len(t) > 300 or any(ch in t for ch in "\n\r\t`$;|&<>"):
        raise ValueError("That does not look like a website, service, container or port.")
    domains = {s["domain"] for s in sites}
    host = None
    if t.startswith(("http://", "https://")):
        parsed = urlparse(t)
        host = (parsed.hostname or "").lower()
        scope["url"] = t
    elif "." in t and "/" not in t and not t.endswith((".service", ".timer", ".socket")) and (t.lower() in domains or re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", t)):
        host = t.lower()
        scope["url"] = f"https://{host}/"
    if host:
        scope["kind"], scope["domain"] = "website", host
        ups, files = _inv_nginx_upstreams(host)
        scope["upstreams"] = [{"scheme": s, "host": h, "port": p, "path": loc} for s, h, p, loc in ups]
        scope["nginx_files"] = files
        scope["ports"] = list(dict.fromkeys(p for _, h, p, _ in ups if h in ("127.0.0.1", "localhost", "::1", "0.0.0.0")))
        return scope
    if t.isdigit() and 0 < int(t) < 65536:
        scope["kind"] = "port"
        scope["ports"] = [int(t)]
        return scope
    if any(a["name"] == t for a in pm2):
        scope["kind"] = "pm2"
        scope["pm2"] = [t]
        return scope
    if _docker_available():
        rc, out, _ = await run_cmd(["docker", "ps", "-a", "--format", "{{.Names}}"], timeout=6, nice_val=10)
        if rc == 0 and t in {ln.strip() for ln in out.splitlines()}:
            scope["kind"] = "container"
            scope["containers"] = [t]
            return scope
    unit = t if "." in t else t + ".service"
    if UNIT_RE.fullmatch(unit):
        rc, out, _ = await run_cmd(["systemctl", "show", unit, "-p", "LoadState"], timeout=5)
        if rc == 0 and "LoadState=loaded" in out:
            scope["kind"] = "service"
            scope["units"] = [unit]
            return scope
    raise ValueError(f"Could not find a website, service, container, PM2 app or port called \"{t[:60]}\".")


async def _inv_unit_facts(unit, ev, since_ts, facts):
    props = ["ActiveState", "SubState", "Result", "ExecMainStatus", "ExecMainCode", "NRestarts",
             "ActiveEnterTimestamp", "InactiveEnterTimestamp", "MemoryCurrent", "MemoryMax", "MemoryHigh",
             "FragmentPath", "MainPID", "Description", "LoadState"]
    rc, out, _ = await run_cmd(["systemctl", "show", unit, "--timestamp=unix", *[f"-p{p}" for p in props]], timeout=6)
    info = {}
    if rc == 0:
        for line in out.splitlines():
            k, _, v = line.partition("=")
            info[k] = v
    if not info or info.get("LoadState") == "not-found":
        ev.gap(f"systemd has no unit called {unit}.")
        return info

    def _ts(key):
        v = info.get(key, "")
        return float(v[1:]) if v.startswith("@") and v[1:].replace(".", "").isdigit() else None

    state = f"{info.get('ActiveState')}/{info.get('SubState')}"
    code = info.get("ExecMainStatus", "")
    level = "bad" if info.get("ActiveState") in ("failed", "inactive") or info.get("Result") not in ("success", "", None) else "ok"
    text = f"{unit} is {state}"
    if info.get("Result") and info["Result"] != "success":
        text += f", last result: {info['Result']}"
    if code and code != "0":
        meaning = EXIT_CODE_MEANING.get(int(code) if code.isdigit() else -1)
        text += f", main process exit status {code}" + (f" ({meaning})" if meaning else "")
    facts.setdefault("units", {})[unit] = info
    info["_fact"] = ev.fact(f"systemctl show {unit}", text, _ts("InactiveEnterTimestamp") if level == "bad" else None, level, "unit_state")
    n_restarts = int(info.get("NRestarts") or 0)
    if n_restarts >= 3:
        info["_restarts_fact"] = ev.fact(f"systemctl show {unit}", f"{unit} has restarted {n_restarts} times since it was last started by hand.", None, "warn", "restarts")
    cur, mx = info.get("MemoryCurrent", ""), info.get("MemoryMax", "")
    if cur.isdigit() and mx.isdigit() and int(mx) > 0 and int(cur) >= 0.9 * int(mx):
        info["_mem_fact"] = ev.fact(f"systemctl show {unit}", f"{unit} uses {int(cur) // 1048576} MB of its {int(mx) // 1048576} MB memory limit.", None, "warn", "unit_mem")
    frag = info.get("FragmentPath", "")
    if frag and os.path.isfile(frag):
        mtime = os.path.getmtime(frag)
        if mtime >= since_ts - 86400:
            ev.event(mtime, "change", f"Unit file {frag} was edited", "change", "warn")
            facts.setdefault("changes", []).append({"ts": mtime, "text": f"unit file {frag} edited"})
    for key, label in (("ActiveEnterTimestamp", "started"), ("InactiveEnterTimestamp", "stopped")):
        ts = _ts(key)
        if ts and ts >= since_ts:
            ev.event(ts, unit, f"{unit} {label}", "state", "warn" if label == "stopped" else "info")
    rows = await _inv_journal(["-u", unit], since_ts, 400)
    if rows is None:
        ev.gap(f"Could not read the journal for {unit}.")
        return info
    errs = [r for r in rows if _inv_is_error(r["msg"], r["prio"])]
    facts.setdefault("log_lines", []).extend(r["msg"] for r in errs)
    for g in _inv_group(errs, unit)[:12]:
        label = f"{g['count']}× " if g["count"] > 1 else ""
        fid = ev.fact(f"journal: {unit}", f"{label}{g['sample']}", g["first"], "bad" if g["count"] >= 1 else "info", "unit_log")
        facts.setdefault("log_fact_ids", []).append((fid, g["sample"]))
        ev.event(g["first"], unit, f"{label}{g['sample']}", "error", "bad")
    if not rows:
        ev.gap(f"{unit} wrote nothing to the journal in this time window (it may log to its own files).")
    return info


async def _inv_container_facts(name, ev, since_ts, facts):
    rc, out, _ = await run_cmd(["docker", "inspect", "--type", "container", name], timeout=6, nice_val=10)
    if rc != 0:
        ev.gap(f"docker inspect {name} failed.")
        return
    try:
        info = json.loads(out)[0]
    except (ValueError, IndexError):
        return
    state = info.get("State") or {}
    facts.setdefault("containers", {})[name] = state
    status = state.get("Status", "?")
    text = f"Container {name} is {status}"
    code = state.get("ExitCode")
    if status != "running" and code is not None:
        meaning = EXIT_CODE_MEANING.get(int(code))
        text += f", exit code {code}" + (f" ({meaning})" if meaning else "")
    if state.get("OOMKilled"):
        text += ", OOMKilled=true (Docker reports it ran out of memory)"
    if state.get("Restarting"):
        text += ", restarting"
    rcount = info.get("RestartCount", 0)
    if rcount:
        text += f", restarted {rcount} times"
    if state.get("Error"):
        text += f", error: {state['Error']}"
    state["_fact"] = ev.fact(f"docker inspect {name}", text, None,
                             "ok" if status == "running" and not state.get("OOMKilled") else "bad", "container_state")
    for key, label in (("StartedAt", "started"), ("FinishedAt", "stopped")):
        raw = str(state.get(key) or "")
        if raw and not raw.startswith("0001"):
            try:
                ts = datetime.fromisoformat(raw[:26].rstrip("Z") + "+00:00").timestamp()
                if ts >= since_ts:
                    ev.event(ts, name, f"Container {name} {label}", "state", "warn" if label == "stopped" else "info")
                    if label == "started" and ts >= since_ts:
                        facts.setdefault("changes", []).append({"ts": ts, "text": f"container {name} (re)started"})
            except ValueError:
                pass
    mem_limit = ((info.get("HostConfig") or {}).get("Memory") or 0)
    if mem_limit:
        facts.setdefault("container_limits", {})[name] = mem_limit
    rc, logs, logs_err = await run_cmd(["docker", "logs", "--since", str(int(since_ts)), "--tail", "300", "--timestamps", name],
                                       timeout=6, nice_val=10)
    lines = (logs + "\n" + logs_err).splitlines()
    rows = []
    for ln in lines:
        ts_raw, _, msg = ln.partition(" ")
        try:
            ts = datetime.fromisoformat(ts_raw[:26].rstrip("Z") + "+00:00").timestamp()
        except ValueError:
            continue
        if _inv_is_error(msg):
            rows.append({"ts": ts, "msg": msg})
    facts.setdefault("log_lines", []).extend(r["msg"] for r in rows)
    for g in _inv_group(rows, name)[:10]:
        label = f"{g['count']}× " if g["count"] > 1 else ""
        fid = ev.fact(f"docker logs {name}", f"{label}{g['sample']}", g["first"], "bad", "container_log")
        facts.setdefault("log_fact_ids", []).append((fid, g["sample"]))
        ev.event(g["first"], name, f"{label}{g['sample']}", "error", "bad")


def _inv_pm2_facts(app, ev, since_ts, facts, targeted=True):
    state = app["status"]
    text = f"PM2 app {app['name']} is {state}, {app['restarts']} restarts ({app['unstable_restarts']} unstable)"
    if state == "stopped":
        text += " — stopped on purpose (pm2 stop), not crashed"
    if state == "online" and not app["looping"]:
        level = "ok"
    elif state == "stopped":
        level = "warn" if targeted else "info"
    else:
        level = "bad"
    app["_fact"] = ev.fact("pm2 jlist", text, None, level, "pm2_state")
    facts.setdefault("pm2", {})[app["name"]] = app
    if app.get("err_log") and (targeted or level == "bad"):
        lines = _inv_read_tail(app["err_log"], 65536) or []
        tail = [ln for ln in lines[-200:] if _inv_is_error(ln)]
        facts.setdefault("log_lines", []).extend(tail)
        rows = [{"ts": 0, "msg": ln} for ln in tail]
        for g in _inv_group(rows, app["name"])[:8]:
            label = f"{g['count']}× " if g["count"] > 1 else ""
            fid = ev.fact(f"pm2 error log ({app['name']})", f"{label}{g['sample']}", None, "bad", "pm2_log")
            facts.setdefault("log_fact_ids", []).append((fid, g["sample"]))
        if tail:
            ev.gap("PM2 error-log lines have no timestamps, so they are listed as evidence but not placed on the timeline.")


def _inv_rules(facts, ev, scope):
    """Deterministic rules → ranked hypotheses. Each cites evidence ids and states gaps."""
    hyps = []
    logs = "\n".join(facts.get("log_lines", []))
    log_ids = facts.get("log_fact_ids", [])

    def ids_for(pattern):
        rx = re.compile(pattern, re.I)
        return [fid for fid, text in log_ids if rx.search(text)][:4]

    def add(hid, title, confidence, explain, cites, gaps=(), actions=()):
        hyps.append({"id": hid, "title": title, "confidence": confidence, "explain": explain,
                     "evidence": [c for c in cites if c], "gaps": list(gaps), "actions": list(actions)})

    oom = facts.get("oom_kills", [])
    oomd = facts.get("oomd_kills", [])
    target_names = {n.lower() for n in facts.get("target_procs", [])}
    target_oom = [o for o in oom if not target_names or o["proc"].lower() in target_names or any(t in o["proc"].lower() for t in target_names)]
    cont_oom = [n for n, st in facts.get("containers", {}).items() if st.get("OOMKilled")]
    if target_oom or cont_oom or oomd:
        which = ", ".join(dict.fromkeys([o["proc"] for o in target_oom] + cont_oom + [o["proc"] for o in oomd]))
        add("oom", f"Ran out of memory — {which or 'a process'} was killed", 92 if (target_oom or cont_oom) else 75,
            f"The system ran out of memory and killed {which or 'a process'} to protect itself. "
            "Apps killed this way stop instantly, which shows up as errors, 502 pages or restarts.",
            [o["fid"] for o in (target_oom or oom)][:3] + [facts["containers"][n].get("_fact") for n in cont_oom] + [o["fid"] for o in oomd][:2],
            ["The app's own memory usage before the kill is not recorded; check whether usage grows over time (Monitor → Memory)."],
            [{"label": "Open Monitor to see memory over time", "kind": "read-only", "tab": "health", "sub": "monitor"},
             {"label": "Restart the app (needs your approval)", "kind": "approval", "tab": "sys"},
             {"label": "Give the app a memory limit or add swap", "kind": "preview", "tab": "health", "sub": "config"}])
    elif oom:
        add("oom_other", f"Another program ran out of memory ({oom[0]['proc']})", 40,
            "The kernel killed a different program for memory. It may have been something your app depends on.",
            [o["fid"] for o in oom][:3], [], [])

    disk = facts.get("disk_pct", 0)
    if disk >= 97 or re.search(r"no space left on device|ENOSPC", logs, re.I):
        add("disk_full", "The disk is full", 95 if disk >= 97 else 80,
            f"The main disk is {disk:.0f}% full. When a disk fills up, apps cannot save files, logs or database rows and start failing.",
            [facts.get("disk_fid")] + ids_for(r"no space left|ENOSPC"), [],
            [{"label": "Preview safe cleanup", "kind": "preview", "tab": "health", "sub": "cleanup"}])
    inodes = facts.get("inode_pct", 0)
    if inodes >= 95:
        add("inodes", "The disk ran out of file slots (inodes)", 85,
            f"{inodes:.0f}% of the file slots are used, usually by millions of tiny cache or session files. New files cannot be created even though space is free.",
            [facts.get("inode_fid")], [], [{"label": "Find big folders", "kind": "read-only", "tab": "health", "sub": "cleanup"}])

    cert = facts.get("cert")
    if cert and cert.get("present") and cert.get("days_left") is not None and cert["days_left"] <= 0:
        add("cert_expired", "The SSL certificate has expired", 95,
            f"The certificate expired on {cert.get('expires_at')}. Browsers block the site with a security warning.",
            [cert.get("_fact")], [], [{"label": "Renew the certificate", "kind": "approval", "tab": "health", "sub": "ssl"}])
    elif facts.get("tls_error"):
        add("cert_bad", "Visitors' browsers reject the site's certificate", 80,
            "The secure (https) connection fails the certificate check — expired, or issued for a different name.",
            [facts.get("tls_fid")], [], [{"label": "Check SSL & DNS", "kind": "read-only", "tab": "health", "sub": "ssl"}])

    dns = facts.get("dns")
    if dns and dns["status"] == "not_found":
        add("dns_missing", "The domain name does not point anywhere", 90,
            "The domain has no address records, so nobody can reach the site. Fix it at your domain registrar or DNS provider.",
            [dns.get("_fact")], [], [{"label": "Check SSL & DNS", "kind": "read-only", "tab": "health", "sub": "ssl"}])
    elif dns and dns["status"] == "points_elsewhere" and not dns.get("matches_any"):
        add("dns_elsewhere", "The domain points to a different server", 70,
            "The domain's address is not this server, so visitors are sent somewhere else (or through a proxy like Cloudflare, which is fine if intended).",
            [dns.get("_fact")], ["If you use Cloudflare or another proxy this is expected."], [])

    ngx = facts.get("nginx_test")
    if ngx and not ngx["ok"]:
        add("proxy_config", "The web server (nginx) configuration has an error", 88,
            "nginx refuses its current configuration. It keeps serving the last good one until it restarts — then sites go down.",
            [ngx.get("_fact")], [], [{"label": "Open Config (safe apply with automatic undo)", "kind": "preview", "tab": "health", "sub": "config"}])

    backend_down = facts.get("backend_down", [])
    pub = facts.get("public_probe")
    n_upstreams = len({(u["host"], u["port"]) for u in scope.get("upstreams", [])})
    if backend_down and pub and pub.get("ok") and n_upstreams > len(backend_down):
        ports = ", ".join(str(b["port"]) for b in backend_down)
        paths = "; ".join(b.get("paths") or "" for b in backend_down if b.get("paths"))
        add("partial_backend", f"Some parts of the site point to apps that are not running (port {ports})", 50,
            f"The home page works, but nginx also forwards {paths or 'some paths'} to port {ports}, where nothing is running. "
            "Those pages will show an error. If you turned that app off on purpose, you can ignore this or remove the route.",
            [pub.get("fid")] + [b["fid"] for b in backend_down], ["Whether those paths are still used is up to you."],
            [{"label": "See which ports are in use", "kind": "read-only", "tab": "ports"}])
        backend_down = []
    if backend_down:
        units_bad = [u for u, i in facts.get("units", {}).items() if i.get("ActiveState") in ("failed", "inactive")]
        conts_bad = [n for n, st in facts.get("containers", {}).items() if st.get("Status") != "running"]
        pm2_bad = [n for n, a in facts.get("pm2", {}).items() if a.get("status") != "online"]
        who = ", ".join(units_bad + conts_bad + pm2_bad)
        cites = [b["fid"] for b in backend_down] + [facts["units"][u].get("_fact") for u in units_bad] + \
                [facts["containers"][n].get("_fact") for n in conts_bad] + [facts["pm2"][n].get("_fact") for n in pm2_bad]
        add("backend_down", f"The app behind the site is not running{(' (' + who + ')') if who else ''}",
            90 if who else 78,
            "nginx is up but the app it forwards visitors to does not answer, so visitors get a 502/503 error page. "
            + ("The app process is stopped." if who else "Nothing is listening on the app's port."),
            cites, [] if who else ["Could not tell which program should be listening on that port."],
            [{"label": "Look at the app's logs", "kind": "read-only", "tab": "sys"},
             {"label": "Start / restart the app (needs your approval)", "kind": "approval", "tab": "sys"}])

    for unit, info in facts.get("units", {}).items():
        if info.get("ActiveState") == "failed":
            code = info.get("ExecMainStatus", "")
            meaning = EXIT_CODE_MEANING.get(int(code)) if code.isdigit() else None
            add(f"failed:{unit}", f"{unit} has stopped with an error", 82 if scope["kind"] == "server" else 88,
                f"The service {unit} is in the failed state" + (f": its program {meaning} (exit status {code})." if meaning else ".")
                + " The log lines below usually name the cause.",
                [info.get("_fact")] + [f for f, t in log_ids if unit.rsplit('.', 1)[0] in t][:2], [],
                [{"label": f"Open logs for {unit}", "kind": "read-only", "tab": "sys"},
                 {"label": f"Restart {unit} (needs your approval)", "kind": "approval", "tab": "sys"}])
        elif scope["kind"] == "service" and info.get("ActiveState") == "inactive" and unit in scope.get("units", []):
            add(f"stopped:{unit}", f"{unit} is not running", 80,
                f"{unit} is stopped. If it should be running, start it from System → Services.",
                [info.get("_fact")], ["It may have been stopped on purpose."],
                [{"label": f"Start {unit} (needs your approval)", "kind": "approval", "tab": "sys"}])
        n = int(info.get("NRestarts") or 0)
        if n >= 5:
            add(f"loop:{unit}", f"{unit} keeps crashing and restarting", 85,
                f"systemd has restarted {unit} {n} times. Something makes it exit right after starting — the log lines below usually say what.",
                [info.get("_restarts_fact")] + [f for f, _ in log_ids[:2]], [],
                [{"label": "Open live logs", "kind": "read-only", "tab": "sys"}])
        status = info.get("ExecMainStatus", "")
        if status in ("137",) and not (target_oom or cont_oom):
            add(f"sigkill:{unit}", f"{unit} was force-killed (exit 137)", 55,
                "Exit status 137 means SIGKILL. Most often that is the out-of-memory killer, but it can also be a stop that took too long.",
                [info.get("_fact")], ["No out-of-memory message was found in the kernel log for this window, so the cause is not proven."], [])
        if info.get("_mem_fact"):
            add(f"memlimit:{unit}", f"{unit} is at its memory limit", 70,
                "The service is close to the memory limit set for it; it will be killed or slowed when it crosses it.",
                [info.get("_mem_fact")], [], [])
    for name, cst in facts.get("containers", {}).items():
        if cst.get("Status") not in ("running", None) and not cst.get("OOMKilled") and name in scope.get("containers", []):
            code = cst.get("ExitCode")
            meaning = EXIT_CODE_MEANING.get(int(code)) if isinstance(code, int) else None
            add(f"container:{name}", f"Container {name} is not running", 85,
                f"The container {name} is {cst.get('Status')}" + (f"; its program {meaning} (exit code {code})." if meaning else "."),
                [cst.get("_fact")] + [f for f, _ in log_ids[:2]], [],
                [{"label": f"Start {name} (needs your approval)", "kind": "approval", "tab": "sys"}])
    for name, app in facts.get("pm2", {}).items():
        if app.get("status") == "errored":
            add(f"pm2err:{name}", f"PM2 app {name} crashed", 85,
                f"PM2 marks {name} as errored: it crashed and PM2 gave up restarting it. The error log lines show why.",
                [app.get("_fact")] + [f for f, _ in log_ids[:2]], [], [{"label": "Open the app's logs", "kind": "read-only", "tab": "sys"}])
        elif app.get("status") == "stopped" and name in scope.get("pm2", []):
            add(f"pm2stop:{name}", f"PM2 app {name} is stopped", 70,
                f"{name} was stopped with pm2 stop (not a crash). Start it again if it should be running.",
                [app.get("_fact")], ["It may have been stopped on purpose."], [])
        if app.get("looping"):
            add(f"pm2loop:{name}", f"PM2 app {name} keeps restarting", 82,
                f"PM2 restarted {name} {app['restarts']} times ({app['unstable_restarts']} right after starting). The error log lines say why.",
                [app.get("_fact")] + [f for f, _ in log_ids[:2]], [], [])

    if re.search(r"address already in use|EADDRINUSE", logs, re.I):
        add("port_conflict", "Two programs want the same port", 85,
            "The app cannot start because another program already uses its port. Stop the old copy or change one of the ports.",
            ids_for(r"address already in use|EADDRINUSE"), [], [{"label": "See who uses which port", "kind": "read-only", "tab": "ports"}])
    db_hits = re.findall(r"(?:ECONNREFUSED|connect(?:ion)? refused|could not connect)[^\n]{0,80}?:(\d{4,5})", logs, re.I)
    db_ports = sorted({int(p) for p in db_hits if int(p) in DB_PORTS})
    if db_ports or re.search(r"could not connect to (?:the )?server|connection to server at .* failed|SQLSTATE\[HY000\] \[2002\]|redis.*connection refused", logs, re.I):
        names = ", ".join(DB_PORTS[p] for p in db_ports) or "a database"
        add("dependency", f"The app cannot reach {names}", 75,
            f"The app's logs show it cannot connect to {names}. If that database is stopped or overloaded, the app fails too.",
            ids_for(r"ECONNREFUSED|refused|could not connect|SQLSTATE"), ["Check that the database service is running (System → Services)."],
            [{"label": "Check the database service", "kind": "read-only", "tab": "sys"}])
    if re.search(r"\b(?:KeyError|is not defined|missing (?:required )?(?:env|environment)|environment variable .* (?:not set|missing|undefined)|undefined (?:env|variable))", logs, re.I):
        add("config_env", "A setting (environment variable) is missing", 65,
            "The app's logs mention a missing setting. This often happens after a deploy that added a new required variable.",
            ids_for(r"KeyError|not defined|missing|undefined"), ["Compare the app's .env/config with the last working version."], [])
    if re.search(r"permission denied|EACCES|operation not permitted", logs, re.I):
        add("permissions", "The app is not allowed to open a file or folder", 60,
            "A file the app needs has the wrong owner or permissions — common after copying files as root.",
            ids_for(r"permission denied|EACCES|not permitted"), [], [{"label": "Check owners in Files", "kind": "read-only", "tab": "files"}])
    if re.search(r"too many open files|EMFILE", logs, re.I):
        add("fd_limit", "The app ran out of open-file slots", 70,
            "The app opened too many files/connections at once. Usually a leak, or a limit that is too low for the traffic.",
            ids_for(r"too many open files|EMFILE"), [], [])
    upstream_to = facts.get("nginx_timeouts", 0)
    if upstream_to:
        add("slow_backend", "The app is too slow to answer", 70 if upstream_to >= 5 else 55,
            f"nginx gave up waiting for the app {upstream_to} times. The app is overloaded, stuck, or waiting on a slow database.",
            facts.get("nginx_timeout_fids", []), [], [{"label": "Open Monitor (CPU & pressure)", "kind": "read-only", "tab": "health", "sub": "monitor"}])
    if facts.get("cpu_hot"):
        add("cpu", "The server's CPU was overloaded", 50,
            f"CPU averaged {facts['cpu_hot']:.0f}% at its busiest point in this window. Everything on the server slows down when the CPU is saturated.",
            [facts.get("cpu_fid")], [], [{"label": "See busiest processes", "kind": "read-only", "tab": "sys"}])
    if facts.get("mem_pressure"):
        add("mem_pressure", "Memory was very tight", 55,
            f"Tasks spent {facts['mem_pressure']:.0f}% of their time waiting for memory. The server was swapping or reclaiming hard.",
            [facts.get("psi_fid")], [], [])
    if facts.get("steal_hot"):
        add("steal", "Your hosting provider slowed this server down", 45,
            f"{facts['steal_hot']:.0f}% of CPU time was taken by other machines on the same physical host (CPU steal). Only your provider can fix this.",
            [facts.get("steal_fid")], [], [])

    changes = sorted(facts.get("changes", []), key=lambda c: c["ts"])
    first_bad = facts.get("first_anomaly_ts")
    if changes and hyps and first_bad:
        before = [c for c in changes if not first_bad or c["ts"] <= first_bad + 60]
        if before:
            last = before[-1]
            mins = int(((first_bad or time.time()) - last["ts"]) // 60)
            add("recent_change", "A recent change may have triggered this", 35 + (25 if mins <= 30 else 0),
                f"The last change before the trouble started was “{last['text']}” ({max(0, mins)} min earlier). Most outages follow a change.",
                [c.get("fid") for c in before[-3:]], ["A change close in time is a clue, not proof."],
                [{"label": "See all recent changes", "kind": "read-only", "tab": "health", "sub": "changes"}])

    hyps.sort(key=lambda h: -h["confidence"])
    for h in hyps:
        c = h["confidence"]
        h["level"] = "high" if c >= 80 else "medium" if c >= 55 else "low"
    return hyps


async def investigate(target="", symptom="", window_minutes=60):
    t_start = time.monotonic()
    window_minutes = min(1440, max(5, int(window_minutes or 60)))
    now_ts = time.time()
    since_ts = now_ts - window_minutes * 60
    ev = _Evidence()
    facts = {}

    sites = _parse_nginx_sites()
    pm2_data = await _pm2_apps()
    pm2 = pm2_data.get("apps", [])
    scope = await _inv_resolve_scope(target, sites, pm2)

    # --- 1. resolve website → upstream → owning process / unit / container
    listeners = await _inv_listeners()
    id_map = await _container_id_map()
    owners = []
    for port in scope["ports"]:
        procs = listeners.get(port, [])
        if not procs:
            continue
        for p in procs:
            facts.setdefault("target_procs", []).append(p["comm"])
            if p["comm"] == "docker-proxy":
                name = await _inv_docker_port_owner(port)
                if name:
                    owners.append(("container", name))
                continue
            kind, name = _inv_owner_of_pid(p["pid"], id_map)
            if kind:
                owners.append((kind, name))
    for kind, name in dict.fromkeys(owners):
        if kind == "unit" and name not in scope["units"]:
            if name == "pm2-root.service":
                continue
            scope["units"].append(name)
        elif kind == "container" and name not in scope["containers"]:
            scope["containers"].append(name)
    for port in scope["ports"]:
        for p in listeners.get(port, []):
            for app in pm2:
                if app.get("pid") == p["pid"] and app["name"] not in scope["pm2"]:
                    scope["pm2"].append(app["name"])
    for u in scope["units"]:
        facts.setdefault("target_procs", []).append(u.rsplit(".", 1)[0])
    facts.setdefault("target_procs", []).extend(scope["containers"] + scope["pm2"])

    # --- 2. collect evidence in parallel (bounded)
    async def probes():
        if scope["domain"]:
            url = scope["url"] or f"https://{scope['domain']}/"
            res = await _inv_probe_http(url)
            lvl = "ok" if res["ok"] else "bad"
            txt = f"Opening {url} from this server: " + (f"HTTP {res['status']} in {res['ms']} ms" if res["status"] else res["error"])
            fid = ev.fact("live probe", txt, now_ts, lvl, "probe_public")
            facts["public_probe"] = {**res, "fid": fid}
            if "certificate" in (res["error"] or ""):
                facts["tls_error"], facts["tls_fid"] = True, fid
            if res["status"] in (502, 503, 504):
                facts.setdefault("backend_down_hint", []).append(fid)
        probed = set()
        for up in scope["upstreams"]:
            host, port = up["host"], up["port"]
            if (host, port) in probed:
                continue
            probed.add((host, port))
            paths = ", ".join(sorted({u["path"] for u in scope["upstreams"] if u["port"] == port and u["host"] == host}))[:80]
            if host not in ("127.0.0.1", "localhost", "::1", "0.0.0.0"):
                ev.gap(f"The site forwards to {host}:{port}, which is another machine; only the local side was checked.")
                continue
            ok, why = await _inv_tcp_open("127.0.0.1" if host != "::1" else "::1", port)
            if ok:
                res = await _inv_probe_http(f"{up['scheme']}://127.0.0.1:{port}/", host_header=scope["domain"] or "", verify_ssl=False)
                txt = f"App port {port} answers: " + (f"HTTP {res['status']} in {res['ms']} ms" if res["status"] else res["error"])
                fid = ev.fact("local probe", txt, now_ts, "ok" if res["ok"] else "bad", "probe_upstream")
                if not res["ok"] and res["status"] >= 500:
                    facts.setdefault("app_errors", []).append(fid)
            else:
                fid = ev.fact("local probe", f"Nothing answers on port {port} ({why}). nginx sends {paths or 'visitors'} there.", now_ts, "bad", "probe_upstream")
                facts.setdefault("backend_down", []).append({"port": port, "fid": fid, "paths": paths})
        if scope["kind"] == "port":
            port = scope["ports"][0]
            ok, why = await _inv_tcp_open("127.0.0.1", port)
            fid = ev.fact("local probe", f"Port {port} on this server: " + ("open" if ok else f"not answering ({why})"), now_ts, "ok" if ok else "bad", "probe_port")
            if not ok:
                facts.setdefault("backend_down", []).append({"port": port, "fid": fid})

    async def tls_dns():
        if not scope["domain"]:
            return
        site = next((s for s in sites if s["domain"] == scope["domain"]), None)
        if site and site.get("cert_path"):
            cert = await _read_cert_info(site["cert_path"])
            if cert.get("present"):
                lvl = "bad" if cert.get("expired") else "warn" if cert.get("warn") else "ok"
                cert["_fact"] = ev.fact("openssl x509", f"Certificate for {scope['domain']} expires {cert['expires_at']} ({cert['days_left']} days left)", None, lvl, "cert")
            facts["cert"] = cert
        elif scope["domain"] not in {s["domain"] for s in sites}:
            ev.gap(f"No nginx site on this server is configured for {scope['domain']}.")
        dns = await _resolve_domain_dns(scope["domain"], await _server_public_ips())
        lvl = "ok" if dns["status"] == "ok" else "bad" if dns["status"] == "not_found" else "warn"
        dns["_fact"] = ev.fact("DNS lookup", f"{scope['domain']} resolves to {', '.join(dns['a'] + dns['aaaa']) or 'nothing'} ({dns['status'].replace('_', ' ')})", None, lvl, "dns")
        facts["dns"] = dns

    async def nginx_check():
        if not os.path.exists(NGINX_BIN):
            return
        if scope["kind"] not in ("website", "server"):
            return
        rc, out, err = await run_cmd(_nginx_test_cmd(), timeout=6, nice_val=15)
        text = (err or out).strip().splitlines()
        msg = text[-1] if rc == 0 and text else (" ".join(text[-2:]) if text else "nginx -t failed")
        facts["nginx_test"] = {"ok": rc == 0, "_fact": ev.fact("nginx -t", msg, None, "ok" if rc == 0 else "bad", "nginx_test")}
        needles = []
        if scope["domain"]:
            needles.append(scope["domain"])
        needles += [f":{p}" for p in scope["ports"]]
        rows = _inv_nginx_errors(since_ts, needles if scope["kind"] == "website" else [])
        if rows is None:
            ev.gap("The nginx error log could not be read.")
            return
        timeouts, to_fids = 0, []
        for g in _inv_group(rows, "nginx")[:10]:
            label = f"{g['count']}× " if g["count"] > 1 else ""
            fid = ev.fact("nginx error.log", f"{label}{g['sample']}", g["first"], "bad", "nginx_log")
            ev.event(g["first"], "nginx", f"{label}{g['sample']}", "error", "bad")
            facts.setdefault("log_fact_ids", []).append((fid, g["sample"]))
            facts.setdefault("log_lines", []).append(g["sample"])
            if "timed out" in g["sample"]:
                timeouts += g["count"]
                to_fids.append(fid)
            if re.search(r"connect\(\) failed \(111|Connection refused", g["sample"]):
                facts.setdefault("backend_down_hint", []).append(fid)
        facts["nginx_timeouts"], facts["nginx_timeout_fids"] = timeouts, to_fids

    async def kernel():
        rows = await _inv_journal(["-k"], since_ts, 500)
        if rows is None:
            ev.gap("The kernel log could not be read (journald may not keep it).")
            return
        for r in rows:
            m = _OOM_PROC_RE.search(r["msg"])
            if m:
                fid = ev.fact("kernel log", r["msg"], r["ts"], "bad", "oom")
                facts.setdefault("oom_kills", []).append({"proc": m.group(2), "pid": m.group(1), "ts": r["ts"], "fid": fid})
                ev.event(r["ts"], "kernel", f"Out of memory: killed {m.group(2)} (pid {m.group(1)})", "error", "bad")
            elif re.search(r"segfault|I/O error|EXT4-fs error|blocked for more than|Out of memory", r["msg"]):
                ev.fact("kernel log", r["msg"], r["ts"], "bad", "kernel")
                ev.event(r["ts"], "kernel", r["msg"], "error", "bad")
        oomd = await _inv_journal(["-u", "systemd-oomd"], since_ts, 50)
        for r in oomd or []:
            if "Killed" in r["msg"]:
                fid = ev.fact("systemd-oomd", r["msg"], r["ts"], "bad", "oomd")
                facts.setdefault("oomd_kills", []).append({"proc": r["msg"].split("Killed", 1)[-1].strip()[:60], "ts": r["ts"], "fid": fid})
                ev.event(r["ts"], "systemd-oomd", r["msg"], "error", "bad")
        rc, out, _ = await run_cmd(["journalctl", "--list-boots", "--no-pager", "-q"], timeout=4)
        if rc == 0 and len([ln for ln in out.splitlines() if ln.strip()]) <= 1:
            ev.gap("The journal only covers the current boot; anything before the last reboot is not visible.")

    async def targets():
        tasks = [_inv_unit_facts(u, ev, since_ts, facts) for u in scope["units"][:4]]
        if _docker_available():
            tasks += [_inv_container_facts(c, ev, since_ts, facts) for c in scope["containers"][:4]]
        await asyncio.gather(*tasks)
        for name in scope["pm2"][:4]:
            app = next((a for a in pm2 if a["name"] == name), None)
            if app:
                _inv_pm2_facts(app, ev, since_ts, facts)

    async def system_wide():
        if scope["kind"] != "server":
            return
        rows = await _inv_journal(["-p", "err"], since_ts, 300)
        if rows is None:
            return
        rows = [r for r in rows if not r["unit"].startswith((JOB_UNIT_PREFIX, TERM_UNIT_PREFIX, "myservers-test"))]
        for g in _inv_group(rows, "journal", key_fn=lambda r: (r["unit"] or r["ident"]) + _INV_NORM_RE.sub("#", r["msg"])[:120])[:15]:
            label = f"{g['count']}× " if g["count"] > 1 else ""
            fid = ev.fact("journal (errors)", f"{label}{g['sample']}", g["first"], "bad", "sys_log")
            facts.setdefault("log_fact_ids", []).append((fid, g["sample"]))
            facts.setdefault("log_lines", []).append(g["sample"])
            ev.event(g["first"], "journal", f"{label}{g['sample']}", "error", "bad")
        rc, out, _ = await run_cmd(["systemctl", "list-units", "--state=failed", "--no-legend", "--plain", "--no-pager"], timeout=6)
        for line in out.splitlines() if rc == 0 else []:
            unit = line.split()[0] if line.split() else ""
            if unit and not unit.startswith((JOB_UNIT_PREFIX, TERM_UNIT_PREFIX, "myservers-test")):
                scope["units"].append(unit)
        await asyncio.gather(*[_inv_unit_facts(u, ev, since_ts, facts) for u in scope["units"][:5]])
        for app in pm2:
            if app["looping"] or app["status"] in ("errored", "launching", "stopping"):
                _inv_pm2_facts(app, ev, since_ts, facts, targeted=False)
        if _docker_available():
            rc, out, _ = await run_cmd(["docker", "ps", "-a", "--format", "{{.Names}}\t{{.State}}"], timeout=6, nice_val=10)
            bad = [ln.split("\t")[0] for ln in out.splitlines() if rc == 0 and "\t" in ln and ln.split("\t")[1] in ("restarting", "exited", "dead")]
            await asyncio.gather(*[_inv_container_facts(c, ev, since_ts, facts) for c in bad[:4]])

    def resources():
        try:
            st = os.statvfs("/")
            used = (st.f_blocks - st.f_bfree) * st.f_frsize
            total = used + st.f_bavail * st.f_frsize
            facts["disk_pct"] = used * 100.0 / total if total else 0
            facts["disk_fid"] = ev.fact("statvfs /", f"Main disk {facts['disk_pct']:.0f}% full ({st.f_bavail * st.f_frsize / 1e9:.1f} GB free)", None,
                                        "bad" if facts["disk_pct"] >= 95 else "warn" if facts["disk_pct"] >= 85 else "ok", "disk")
            if st.f_files:
                facts["inode_pct"] = (st.f_files - st.f_ffree) * 100.0 / st.f_files
                if facts["inode_pct"] >= 80:
                    facts["inode_fid"] = ev.fact("statvfs /", f"File slots (inodes) {facts['inode_pct']:.0f}% used", None,
                                                 "bad" if facts["inode_pct"] >= 95 else "warn", "inodes")
        except OSError:
            pass
        mem = _memory_info()
        ev.fact("/proc/meminfo", f"Memory now: {mem['pct']:.0f}% used, {mem['available_bytes'] // 1048576} MB available, swap {mem['swap_used_bytes'] // 1048576}/{mem['swap_total_bytes'] // 1048576} MB",
                None, "bad" if mem["pct"] >= 95 else "warn" if mem["pct"] >= 85 else "ok", "mem")
        pts = [p for p in _mon["fine"] if p[0] >= since_ts]
        if not pts:
            ev.gap("No CPU/memory history for this window yet (Monitor collects one sample per minute).")
            return
        peak_cpu = max(pts, key=lambda p: p[1] or 0)
        if (peak_cpu[1] or 0) >= 90:
            facts["cpu_hot"] = peak_cpu[1]
            facts["cpu_fid"] = ev.fact("monitor history", f"CPU peaked at {peak_cpu[1]:.0f}%", peak_cpu[0], "warn", "cpu")
            ev.event(peak_cpu[0], "metrics", f"CPU peak {peak_cpu[1]:.0f}%", "metric", "warn")
        peak_mem = max(pts, key=lambda p: p[5] or 0)
        if (peak_mem[5] or 0) >= 90:
            ev.fact("monitor history", f"Memory peaked at {peak_mem[5]:.0f}%", peak_mem[0], "warn", "mem_peak")
            ev.event(peak_mem[0], "metrics", f"Memory peak {peak_mem[5]:.0f}%", "metric", "warn")
        psi = [p for p in pts if len(p) > 10 and p[10] is not None]
        if psi:
            peak_psi = max(psi, key=lambda p: p[10])
            if peak_psi[10] >= 20:
                facts["mem_pressure"] = peak_psi[10]
                facts["psi_fid"] = ev.fact("monitor history (PSI)", f"Memory pressure peaked at {peak_psi[10]:.0f}% of time stalled", peak_psi[0], "warn", "psi")
                ev.event(peak_psi[0], "metrics", f"Memory pressure {peak_psi[10]:.0f}%", "metric", "warn")
        steal = max(pts, key=lambda p: p[3] or 0)
        if (steal[3] or 0) >= 20:
            facts["steal_hot"] = steal[3]
            facts["steal_fid"] = ev.fact("monitor history", f"CPU steal peaked at {steal[3]:.0f}%", steal[0], "warn", "steal")

    def changes():
        for entry in _ledger_read(300, since_ts - 86400):
            if entry.get("action", "").startswith(("get ",)):
                continue
            text = f"{entry.get('actor')}: {entry.get('action')} {entry.get('detail') or entry.get('target') or ''}".strip()
            fid = ev.fact("MyServers change ledger", text, entry.get("ts"), "info", "change")
            facts.setdefault("changes", []).append({"ts": entry.get("ts", 0), "text": text, "fid": fid})
            ev.event(entry.get("ts"), "change", text, "change", "info")
        for apt in _inv_apt_changes(since_ts - 86400):
            text = "apt: " + "; ".join(apt["what"])
            fid = ev.fact("/var/log/apt/history.log", text, apt["ts"], "info", "change")
            facts.setdefault("changes", []).append({"ts": apt["ts"], "text": text, "fid": fid})
            ev.event(apt["ts"], "change", text, "change", "info")
        for fp in scope["nginx_files"]:
            try:
                mtime = os.path.getmtime(fp)
            except OSError:
                continue
            if mtime >= since_ts - 86400:
                fid = ev.fact("file times", f"nginx config {fp} was edited", mtime, "info", "change")
                facts.setdefault("changes", []).append({"ts": mtime, "text": f"nginx config {os.path.basename(fp)} edited", "fid": fid})
                ev.event(mtime, "change", f"nginx config {fp} edited", "change", "info")
        for alert in list(_mon["history"])[:60]:
            if alert.get("ts", 0) >= since_ts and alert.get("state") in ("firing", "event"):
                ev.event(alert["ts"], "alert", alert.get("title", ""), "alert", "warn")

    resources()
    changes()
    try:
        await asyncio.wait_for(asyncio.gather(probes(), tls_dns(), nginx_check(), kernel(), targets(), system_wide(),
                                              return_exceptions=True), timeout=INVESTIGATE_BUDGET_S)
    except asyncio.TimeoutError:
        ev.gap(f"Some checks took longer than {INVESTIGATE_BUDGET_S:.0f} s and were skipped.")

    if facts.get("backend_down_hint") and not facts.get("backend_down"):
        stopped = [u for u, i in facts.get("units", {}).items() if i.get("ActiveState") in ("failed", "inactive")]
        stopped += [n for n, st in facts.get("containers", {}).items() if st.get("Status") != "running"]
        if stopped:
            facts["backend_down"] = [{"port": None, "fid": f} for f in facts["backend_down_hint"][:2]]

    # --- 3. timeline + anchors
    events = sorted(ev.events, key=lambda e: e["ts"])
    bad_events = [e for e in events if e["level"] == "bad" and e["ts"] >= since_ts]
    facts["first_anomaly_ts"] = bad_events[0]["ts"] if bad_events else None
    change_events = [e for e in events if e["kind"] == "change" and (not bad_events or e["ts"] <= bad_events[0]["ts"] + 60)]
    anchors = {"first_anomaly": _inv_iso(bad_events[0]["ts"]) if bad_events else None,
               "last_change": _inv_iso(change_events[-1]["ts"]) if change_events else None}
    timeline = [{**e, "time": _inv_iso(e["ts"]),
                 "anchor": ("first_anomaly" if bad_events and e is bad_events[0] else
                            "last_change" if change_events and e is change_events[-1] else "")}
                for e in events if e["ts"] >= since_ts - 86400][-80:]

    hyps = _inv_rules(facts, ev, scope)
    bad_facts = [f for f in ev.facts if f["level"] == "bad"]
    if hyps and hyps[0]["confidence"] >= 55:
        status = "problem_found"
        summary = hyps[0]["title"] + "."
    elif bad_facts or hyps:
        status = "inconclusive"
        summary = "Something looks wrong, but the evidence does not point to one clear cause."
    else:
        status = "healthy"
        summary = ("Everything checked looks healthy right now." if scope["kind"] != "server"
                   else "No problems found on this server right now.")
        ev.gap("If the problem comes and goes, run this again while it is happening, or widen the time window.")

    next_actions = []
    seen = set()
    for h in hyps[:3]:
        for a in h["actions"]:
            if a["label"] not in seen:
                seen.add(a["label"])
                next_actions.append({**a, "for": h["id"]})
    order = {"read-only": 0, "preview": 1, "approval": 2}
    next_actions.sort(key=lambda a: order.get(a["kind"], 3))
    if status == "healthy":
        next_actions.append({"label": "Watch this site with an uptime check", "kind": "preview", "tab": "health", "sub": "monitor", "for": "healthy"})

    return {
        "status": status,
        "summary": summary,
        "symptom": _inv_clip(symptom, 200),
        "target": {k: scope[k] for k in ("input", "kind", "domain", "units", "containers", "pm2", "ports")},
        "window": {"minutes": window_minutes, "from": _inv_iso(since_ts), "to": _inv_iso(now_ts)},
        "evidence": [{k: v for k, v in f.items()} for f in ev.facts][:80],
        "timeline": timeline,
        "anchors": anchors,
        "hypotheses": [{k: v for k, v in h.items() if k != "actions"} for h in hyps[:6]],
        "gaps": ev.gaps,
        "next_actions": next_actions[:8],
        "took_ms": int((time.monotonic() - t_start) * 1000),
        "read_only": True,
        "generated_at": _inv_iso(now_ts),
    }


async def investigate_handler(request):
    data = await read_json(request)
    try:
        report = await investigate(str(data.get("target") or ""), str(data.get("symptom") or ""),
                                   data.get("window_minutes") or 60)
    except ValueError as err:
        return json_error(400, str(err))
    return web.json_response(report)


async def investigate_targets(request):
    sites = _parse_nginx_sites()
    pm2 = (await _pm2_apps()).get("apps", [])
    rc, out, _ = await run_cmd(["systemctl", "list-units", "--type=service", "--state=running,failed", "--no-legend",
                                "--plain", "--no-pager"], timeout=6)
    services = []
    for line in out.splitlines() if rc == 0 else []:
        parts = line.split(None, 4)
        if len(parts) >= 4 and not parts[0].startswith((JOB_UNIT_PREFIX, TERM_UNIT_PREFIX, "myservers-test", "systemd-", "user@", "getty", "serial-getty")):
            services.append({"name": parts[0], "state": parts[3], "description": parts[4] if len(parts) > 4 else ""})
    containers = []
    if _docker_available():
        rc, out, _ = await run_cmd(["docker", "ps", "-a", "--format", "{{.Names}}\t{{.State}}"], timeout=6, nice_val=10)
        for line in out.splitlines() if rc == 0 else []:
            name, _, state = line.partition("\t")
            containers.append({"name": name, "state": state})
    return web.json_response({
        "websites": [{"name": s["domain"]} for s in sites],
        "services": services[:80],
        "containers": containers[:40],
        "pm2": [{"name": a["name"], "state": a["status"]} for a in pm2],
        "alerts": [{"key": e["key"], "title": e["title"]} for e in _mon["active"].values()],
    })


# --------------------------------------------------------------------------- Phase 6: Config Guard (validate → snapshot → apply → confirm or auto-revert)
# Changes that can lock a person out (firewall rules, sshd_config) are applied with a
# dead-man's switch: the change stays only if the owner confirms it within
# GUARD_CONFIRM_SECONDS from the app. If they cannot (lost access) or the agent restarts,
# the snapshot is restored automatically. Validators (sshd -t, visudo -c) run on a staged
# copy before any live file is touched. Commands are fixed argument lists, never shell text.

GUARD_CONFIRM_SECONDS = max(3, int(os.environ.get("GUARD_CONFIRM_SECONDS", "90")))
GUARD_DIR = Path(os.environ.get("GUARD_DIR", str(DATA_DIR / "guard")))
UFW_RULES_DIR = Path(os.environ.get("UFW_RULES_DIR", "/etc/ufw"))
UFW_RULE_FILES = ("user.rules", "user6.rules")
SSHD_BIN = os.environ.get("SSHD_BIN", "").strip() or shutil.which("sshd") or "/usr/sbin/sshd"
SSHD_CONFIG = Path(os.environ.get("SSHD_CONFIG", "/etc/ssh/sshd_config"))
SSH_RELOAD_CMD = shlex.split(os.environ.get("SSH_RELOAD_CMD", "systemctl reload ssh"))
SSH_ACTIVE_CMD = shlex.split(os.environ.get("SSH_ACTIVE_CMD", "systemctl is-active ssh"))
VISUDO_BIN = os.environ.get("VISUDO_BIN", "").strip() or shutil.which("visudo") or "/usr/sbin/visudo"
_guard_pending = {}   # id -> state dict (also persisted in GUARD_DIR/pending-<id>.json)
_GUARD_ID_RE = re.compile(r"^[a-f0-9]{12}$")
_PORT_SPEC_RE = re.compile(r"^(\d{1,5})(?::(\d{1,5}))?$")


def _guard_diff(old_text, new_text, name):
    lines = list(difflib.unified_diff(old_text.splitlines(), new_text.splitlines(),
                                      fromfile=f"{name} (now)", tofile=f"{name} (new)", lineterm="", n=2))
    return "\n".join(lines[:500]) + ("\n… (diff cut)" if len(lines) > 500 else "")


def _guard_stage(content, suffix):
    GUARD_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(GUARD_DIR, 0o700)
    fd, tmp = tempfile.mkstemp(prefix="stage-", suffix=suffix, dir=str(GUARD_DIR))
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)
    os.chmod(tmp, 0o600)
    return tmp


async def _guard_validate(kind, content):
    """(ok, message) from the native validator, run against a staged copy."""
    if kind == "sshd":
        if not os.path.exists(SSHD_BIN):
            return False, "sshd is not installed here."
        tmp = _guard_stage(content, ".sshd_config")
        try:
            rc, out, err = await run_cmd([SSHD_BIN, "-t", "-f", tmp], timeout=15)
        finally:
            Path(tmp).unlink(missing_ok=True)
        msg = redact_secrets((err or out).strip()).replace(tmp, "sshd_config")
        return rc == 0, msg or ("sshd -t: configuration is valid" if rc == 0 else "sshd -t failed")
    if kind == "sudoers":
        if not os.path.exists(VISUDO_BIN):
            return False, "visudo is not installed here."
        tmp = _guard_stage(content, ".sudoers")
        try:
            rc, out, err = await run_cmd([VISUDO_BIN, "-c", "-f", tmp], timeout=15)
        finally:
            Path(tmp).unlink(missing_ok=True)
        msg = redact_secrets((err or out).strip()).replace(tmp, "sudoers")
        return rc == 0, msg or ("visudo: parsed OK" if rc == 0 else "visudo -c failed")
    return False, f"Unknown kind {kind}."


def _guard_snapshot(paths):
    snap = {}
    for p in paths:
        try:
            raw = Path(p).read_bytes()
            st = os.stat(p)
            snap[str(p)] = {"b64": base64.b64encode(raw).decode(), "mode": stat.S_IMODE(st.st_mode),
                            "uid": st.st_uid, "gid": st.st_gid, "sha256": hashlib.sha256(raw).hexdigest()}
        except FileNotFoundError:
            snap[str(p)] = None
    return snap


def _guard_restore_files(snap):
    for p, info in snap.items():
        path = Path(p)
        if info is None:
            path.unlink(missing_ok=True)
            continue
        raw = base64.b64decode(info["b64"])
        tmp = path.with_name(f".{path.name}.myservers-restore")
        tmp.write_bytes(raw)
        os.chmod(tmp, info["mode"])
        try:
            os.chown(tmp, info["uid"], info["gid"])
        except OSError:
            pass
        tmp.replace(path)


def _guard_persist(state):
    GUARD_DIR.mkdir(parents=True, exist_ok=True)
    data = {k: v for k, v in state.items() if k != "task"}
    _write_json_atomic(GUARD_DIR / f"pending-{state['id']}.json", data)


def _guard_public(state):
    out = {k: state[k] for k in ("id", "kind", "description", "created", "deadline", "status", "diff",
                                 "validator", "revert_reason") if k in state}
    out["seconds_left"] = max(0, int(state["deadline"] - time.time())) if state["status"] == "pending" else 0
    return out


async def _guard_revert(gid, reason):
    state = _guard_pending.get(gid)
    if not state or state["status"] != "pending":
        return state
    state["status"] = "reverting"
    try:
        _guard_restore_files(state["snapshot"])
        for cmd in state.get("revert_cmds", []):
            await run_cmd(cmd, timeout=30)
        state["status"] = "reverted"
        state["revert_reason"] = reason
        log(f"guard: {state['kind']} change {gid} reverted ({reason})")
        _ledger_add(f"guard.revert {state['kind']}", state["description"], reason, actor="system")
        _mon_event(f"guard:{gid}", "warning", f"Change undone: {state['description']}"[:120],
                   f"It was not confirmed within {GUARD_CONFIRM_SECONDS} s, so the previous settings were restored ({reason}).")
    except Exception as err:  # noqa: BLE001
        state["status"] = "revert_failed"
        state["revert_reason"] = f"{type(err).__name__}: {err}"
        log(f"guard: revert of {gid} FAILED: {err!r}")
        _mon_event(f"guard:{gid}", "critical", "Could not undo a change",
                   f"Restoring {state['description']} failed. Open Health → Config.")
    finally:
        (GUARD_DIR / f"pending-{gid}.json").unlink(missing_ok=True)
    return state


async def _guard_timer(gid):
    state = _guard_pending.get(gid)
    if not state:
        return
    try:
        await asyncio.sleep(max(0.0, state["deadline"] - time.time()))
    except asyncio.CancelledError:
        return
    if state["status"] == "pending":
        await _guard_revert(gid, "not confirmed in time")


def _guard_busy(kind):
    """Error response if a change of this kind still waits for Keep, else None.
    Each pending change's snapshot is the state BEFORE it; reverting an older one after a
    newer one was kept would silently throw the kept change away, so only one at a time."""
    for s in _guard_pending.values():
        if s.get("kind") == kind and s.get("status") in ("pending", "reverting"):
            return json_error(409, "Another change of this kind is still waiting. Press Keep or Undo "
                                   "on it first (Health → Safe changes).", pending=s.get("id"))
    return None


def _guard_register(kind, description, snapshot, revert_cmds, diff="", validator=""):
    gid = secrets.token_hex(6)
    state = {"id": gid, "kind": kind, "description": description[:200], "created": time.time(),
             "deadline": time.time() + GUARD_CONFIRM_SECONDS, "status": "pending", "snapshot": snapshot,
             "revert_cmds": revert_cmds, "diff": diff[:20000], "validator": validator[:2000]}
    _guard_pending[gid] = state
    _guard_persist(state)
    state["task"] = asyncio.ensure_future(_guard_timer(gid))
    return state


def _guard_recover_on_start():
    """Any change still pending when the agent stopped is reverted (nobody confirmed it)."""
    if not GUARD_DIR.is_dir():
        return
    for f in GUARD_DIR.glob("pending-*.json"):
        data = _read_json_safe(f)
        if not data or not _GUARD_ID_RE.match(str(data.get("id", ""))):
            f.unlink(missing_ok=True)
            continue
        data["status"] = "pending"
        data["deadline"] = min(float(data.get("deadline") or 0), time.time() + 5)
        _guard_pending[data["id"]] = data
        data["task"] = asyncio.ensure_future(_guard_timer(data["id"]))
    for f in GUARD_DIR.glob("stage-*"):
        f.unlink(missing_ok=True)


def _ufw_rule_args(data):
    action = str(data.get("action") or "").lower()
    if action not in ("allow", "deny", "limit", "delete-allow", "delete-deny"):
        raise ValueError("action must be allow, deny, limit, delete-allow or delete-deny.")
    port = str(data.get("port") or "").strip()
    m = _PORT_SPEC_RE.match(port)
    if not m or not 1 <= int(m.group(1)) <= 65535 or (m.group(2) and not int(m.group(1)) < int(m.group(2)) <= 65535):
        raise ValueError("Port must be a number 1-65535 or a range like 6000:6010.")
    proto = str(data.get("proto") or "tcp").lower()
    if proto not in ("tcp", "udp", "any"):
        raise ValueError("Protocol must be tcp, udp or any.")
    if m.group(2) and proto == "any":
        raise ValueError("Port ranges need tcp or udp.")
    src = str(data.get("from") or "").strip()
    if src and src != "any":
        try:
            src = str(ipaddress.ip_network(src, strict=False))
        except ValueError:
            raise ValueError("'from' must be an IP address or network like 203.0.113.0/24.") from None
    verb = action.replace("delete-", "")
    if src and src != "any":
        spec = [verb, "from", src, "to", "any", "port", port] + ([] if proto == "any" else ["proto", proto])
    else:
        spec = [verb, port + ("" if proto == "any" else f"/{proto}")]
    if action.startswith("delete-"):
        return ["delete", *spec], "remove firewall rule: " + " ".join(spec)
    return spec + ["comment", "myservers"], "firewall: " + " ".join(spec)


async def guard_firewall(request):
    data = await read_json(request)
    if not os.path.exists(UFW_BIN):
        return json_error(503, "ufw is not available on this server.")
    try:
        args, desc = _ufw_rule_args(data)
    except ValueError as err:
        return json_error(400, str(err))
    rc_st, out_st, _ = await run_cmd([UFW_BIN, "status"], timeout=10)
    if rc_st != 0 or "status: active" not in out_st.lower():
        return json_error(409, "The firewall (ufw) is not active, so there is nothing to change safely.")
    busy = _guard_busy("firewall")
    if busy is not None:
        return busy
    files = [UFW_RULES_DIR / f for f in UFW_RULE_FILES]
    snapshot = _guard_snapshot(files)
    rc, out, err = await run_cmd([UFW_BIN, *args], timeout=20)
    if rc != 0:
        _guard_restore_files(snapshot)
        await run_cmd([UFW_BIN, "reload"], timeout=30)
        return json_error(400, redact_secrets((err or out).strip()) or "ufw refused the rule.")
    after = _guard_snapshot(files)
    diff = "\n".join(
        _guard_diff(base64.b64decode(snapshot[p]["b64"]).decode("utf-8", "replace") if snapshot[p] else "",
                    base64.b64decode(after[p]["b64"]).decode("utf-8", "replace") if after[p] else "", Path(p).name)
        for p in snapshot)
    state = _guard_register("firewall", desc, snapshot, [[UFW_BIN, "reload"]], diff=diff, validator=(out or "").strip())
    _ledger_add("guard.apply firewall", desc, f"auto-undo in {GUARD_CONFIRM_SECONDS}s unless confirmed", actor=_ledger_actor(request))
    return web.json_response({"ok": True, "pending": _guard_public(state)})


async def guard_sshd_apply(request):
    data = await read_json(request)
    content = data.get("content")
    if not isinstance(content, str) or not content.strip() or len(content) > 256 * 1024:
        return json_error(400, "Send the full new sshd_config text (up to 256 KB).")
    ok, msg = await _guard_validate("sshd", content)
    if not ok:
        return json_error(400, "sshd rejected this configuration; nothing was changed.", validator=msg)
    try:
        current = SSHD_CONFIG.read_text(encoding="utf-8", errors="replace")
    except OSError:
        current = ""
    if current == content:
        return json_error(409, "That is the same as the current configuration.")
    busy = _guard_busy("sshd")
    if busy is not None:
        return busy
    snapshot = _guard_snapshot([SSHD_CONFIG])
    info = snapshot[str(SSHD_CONFIG)]
    tmp = SSHD_CONFIG.with_name(f".{SSHD_CONFIG.name}.myservers-new")
    tmp.write_text(content, encoding="utf-8")
    os.chmod(tmp, info["mode"] if info else 0o644)
    tmp.replace(SSHD_CONFIG)
    rc, out, err = await run_cmd(SSH_RELOAD_CMD, timeout=20)
    alive_rc, _, _ = await run_cmd(SSH_ACTIVE_CMD, timeout=10)
    if rc != 0 or alive_rc != 0:
        _guard_restore_files(snapshot)
        await run_cmd(SSH_RELOAD_CMD, timeout=20)
        return json_error(500, "SSH did not come back after the change, so it was undone immediately.",
                          validator=redact_secrets((err or out).strip()))
    state = _guard_register("sshd", "SSH server settings (sshd_config)", snapshot, [SSH_RELOAD_CMD],
                            diff=_guard_diff(current, content, "sshd_config"), validator=msg)
    _ledger_add("guard.apply sshd", str(SSHD_CONFIG), f"auto-undo in {GUARD_CONFIRM_SECONDS}s unless confirmed", actor=_ledger_actor(request))
    return web.json_response({"ok": True, "pending": _guard_public(state),
                              "hint": "Open a NEW SSH connection now to check you can still log in, then press Keep."})


async def guard_preview(request):
    data = await read_json(request)
    kind = str(data.get("kind") or "")
    content = data.get("content")
    if kind not in ("sshd", "sudoers") or not isinstance(content, str) or len(content) > 256 * 1024:
        return json_error(400, "kind must be sshd or sudoers, with the full new file text.")
    current_path = SSHD_CONFIG if kind == "sshd" else Path(str(data.get("path") or "/etc/sudoers"))
    if kind == "sudoers" and not (str(current_path) == "/etc/sudoers" or str(current_path).startswith("/etc/sudoers.d/")):
        return json_error(400, "sudoers path must be /etc/sudoers or inside /etc/sudoers.d/.")
    try:
        current = current_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        current = ""
    ok, msg = await _guard_validate(kind, content)
    return web.json_response({"valid": ok, "validator": msg, "diff": _guard_diff(current, content, current_path.name),
                              "changed": current != content,
                              "note": "Nothing was changed. This only tested a copy."})


async def guard_list(request):
    items = sorted((_guard_public(s) for s in _guard_pending.values()), key=lambda s: -s["created"])
    return web.json_response({"pending": [s for s in items if s["status"] == "pending"],
                              "recent": [s for s in items if s["status"] != "pending"][:20],
                              "confirm_seconds": GUARD_CONFIRM_SECONDS})


async def guard_confirm(request):
    gid = request.match_info["gid"]
    state = _guard_pending.get(gid)
    if not state:
        return json_error(404, "No such change.")
    if state["status"] != "pending" or time.time() > state["deadline"]:
        return json_error(409, f"Too late: this change is already {state['status']}.")
    state["status"] = "confirmed"
    task = state.get("task")
    if task:
        task.cancel()
    (GUARD_DIR / f"pending-{gid}.json").unlink(missing_ok=True)
    _ledger_add(f"guard.confirm {state['kind']}", state["description"], "kept by owner", actor=_ledger_actor(request))
    return web.json_response({"ok": True, "change": _guard_public(state)})


async def guard_undo(request):
    gid = request.match_info["gid"]
    state = _guard_pending.get(gid)
    if not state or state["status"] != "pending":
        return json_error(404, "No pending change with that id.")
    task = state.get("task")
    if task:
        task.cancel()
    await _guard_revert(gid, "undone by owner")
    return web.json_response({"ok": True, "change": _guard_public(state)})


async def guard_sshd_current(request):
    try:
        text = SSHD_CONFIG.read_text(encoding="utf-8", errors="replace")
    except OSError as err:
        return json_error(404, f"Cannot read {SSHD_CONFIG}: {type(err).__name__}")
    return web.json_response({"path": str(SSHD_CONFIG), "content": text})


# --------------------------------------------------------------------------- Phase 6: Backups ("Time Machine")
# Scheduled, verified tar.gz backups of chosen folders plus app-aware database dumps
# (SQLite online .backup copy, pg_dump, mysqldump --single-transaction). Every archive gets a
# manifest with its SHA-256 and a full integrity read; a weekly verify re-reads every archive
# and raises an alert on corruption. Restores go to a NEW staging folder by default; restoring
# in place first takes a safety backup of what will be overwritten. Runs at nice 19 / idle IO.

BACKUP_ROOT = Path(os.environ.get("BACKUP_ROOT", "/var/backups/myservers"))
BACKUP_CONFIG_FILE = Path(os.environ.get("BACKUP_CONFIG_FILE", str(DATA_DIR / "backups.json")))
BACKUP_TICK_SECONDS = max(5, int(os.environ.get("BACKUP_TICK_SECONDS", "60")))
BACKUP_VERIFY_EVERY = max(60, int(os.environ.get("BACKUP_VERIFY_EVERY", str(7 * 86400))))
BACKUP_MAX_JOBS = 20
_BACKUP_ID_RE = re.compile(r"^[a-z0-9]{6,16}$")
_SNAP_ID_RE = re.compile(r"^\d{8}-\d{6}-[a-z0-9]{4}$")
_DB_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
SCHEDULE_SECONDS = {"hourly": 3600, "daily": 86400, "weekly": 7 * 86400, "manual": 0}
_backup_state = {"running": {}, "last_verify": 0.0, "config": None}


def _backup_clean_job(raw, used):
    if not isinstance(raw, dict):
        raise ValueError("Each backup must be an object.")
    name = re.sub(r"\s+", " ", str(raw.get("name") or "")).strip()[:60]
    if not name:
        raise ValueError("Give the backup a name.")
    paths = raw.get("paths") or []
    if not isinstance(paths, list) or len(paths) > 20:
        raise ValueError("paths must be a list (max 20).")
    clean_paths = []
    for p in paths:
        p = os.path.normpath(str(p).strip())
        if not p.startswith("/") or p in ("/", "/proc", "/sys", "/dev", "/run") or p.startswith(("/proc/", "/sys/", "/dev/", "/run/")):
            raise ValueError(f"Cannot back up {p!r}: choose real folders such as /var/www or /home.")
        if Path(p) == BACKUP_ROOT or str(p).startswith(str(BACKUP_ROOT) + "/"):
            raise ValueError("Cannot back up the backup folder itself.")
        clean_paths.append(p)
    excludes = [str(x).strip()[:200] for x in (raw.get("exclude") or []) if str(x).strip()][:30]
    dbs = []
    for db in (raw.get("databases") or [])[:10]:
        if not isinstance(db, dict):
            continue
        kind = str(db.get("type") or "")
        if kind == "sqlite":
            path = os.path.normpath(str(db.get("path") or ""))
            if not path.startswith("/"):
                raise ValueError("SQLite database path must be absolute.")
            dbs.append({"type": "sqlite", "path": path})
        elif kind in ("postgres", "mysql"):
            dname = str(db.get("name") or "")
            if not _DB_NAME_RE.match(dname):
                raise ValueError(f"Database name {dname!r} is not valid.")
            dbs.append({"type": kind, "name": dname})
        else:
            raise ValueError("Database type must be sqlite, postgres or mysql.")
    if not clean_paths and not dbs:
        raise ValueError("Choose at least one folder or database.")
    schedule = str(raw.get("schedule") or "daily")
    if schedule not in SCHEDULE_SECONDS:
        raise ValueError("schedule must be hourly, daily, weekly or manual.")
    try:
        keep = min(90, max(1, int(raw.get("keep") or 7)))
    except (TypeError, ValueError):
        raise ValueError("keep must be a number.") from None
    at = str(raw.get("at") or "03:30")
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", at):
        raise ValueError("Time must look like 03:30.")
    bid = str(raw.get("id") or "")
    if not _BACKUP_ID_RE.match(bid) or bid in used:
        bid = secrets.token_hex(4)
    return {"id": bid, "name": name, "paths": clean_paths, "exclude": excludes, "databases": dbs,
            "schedule": schedule, "at": at, "keep": keep, "paused": bool(raw.get("paused", False))}


def _backup_config():
    if _backup_state["config"] is None:
        raw = _read_json_safe(BACKUP_CONFIG_FILE) or {}
        jobs = []
        used = set()
        for j in raw.get("jobs", []) if isinstance(raw.get("jobs"), list) else []:
            try:
                job = _backup_clean_job(j, used)
            except ValueError:
                continue
            job["last_run"] = float(j.get("last_run") or 0) if isinstance(j, dict) else 0
            used.add(job["id"])
            jobs.append(job)
        _backup_state["config"] = {"jobs": jobs}
    return _backup_state["config"]


def _backup_save_config():
    _write_json_atomic(BACKUP_CONFIG_FILE, _backup_state["config"])


def _job_dir(job_id):
    return BACKUP_ROOT / job_id


def _snapshots(job_id):
    d = _job_dir(job_id)
    out = []
    if not d.is_dir():
        return out
    for m in sorted(d.glob("*.json"), reverse=True):
        data = _read_json_safe(m)
        if data and _SNAP_ID_RE.match(str(data.get("id", ""))):
            out.append(data)
    return out


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _due(job, now_ts):
    period = SCHEDULE_SECONDS[job["schedule"]]
    if not period or job.get("paused"):
        return False
    last = float(job.get("last_run") or 0)
    if job["schedule"] == "hourly":
        return now_ts - last >= period
    if job["schedule"] == "weekly" and now_ts - last < 6.5 * 86400:
        return False
    hh, mm = (int(x) for x in job["at"].split(":"))
    lt = time.localtime(now_ts)
    slot = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, hh, mm, 0, 0, 0, -1))
    if slot > now_ts:
        slot -= 86400
    return last < slot and now_ts - slot < 6 * 3600


async def _dump_database(db, workdir):
    """Write one consistent dump into workdir. Returns (filename, note) or raises RuntimeError."""
    if db["type"] == "sqlite":
        import sqlite3  # local import: only needed here
        src = db["path"]
        if not os.path.isfile(src):
            raise RuntimeError(f"SQLite file not found: {src}")
        out = Path(workdir) / ("sqlite-" + re.sub(r"[^A-Za-z0-9_.-]", "_", src.strip("/")) + ".db")

        def _copy():
            con = sqlite3.connect(f"file:{src}?mode=ro", uri=True, timeout=30)
            dst = sqlite3.connect(str(out))
            with dst:
                con.backup(dst, pages=1024, sleep=0.01)
            dst.close()
            con.close()
        await asyncio.get_running_loop().run_in_executor(None, _copy)
        return out.name, "online .backup copy"
    if db["type"] == "postgres":
        pg_dump = shutil.which("pg_dump")
        if not pg_dump:
            raise RuntimeError("pg_dump is not installed.")
        out = Path(workdir) / f"postgres-{db['name']}.dump"
        cmd = ["runuser", "-u", "postgres", "--", pg_dump, "-Fc", db["name"]]
    else:
        dump = shutil.which("mysqldump") or shutil.which("mariadb-dump")
        if not dump:
            raise RuntimeError("mysqldump is not installed.")
        out = Path(workdir) / f"mysql-{db['name']}.sql"
        cmd = [dump, "--single-transaction", "--quick", "--routines", db["name"]]
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        proc = await asyncio.create_subprocess_exec("nice", "-n", "19", *cmd, stdout=fd, stderr=asyncio.subprocess.PIPE)
        _, err = await asyncio.wait_for(proc.communicate(), timeout=3600)
    finally:
        os.close(fd)
    if proc.returncode != 0:
        raise RuntimeError(redact_secrets(err.decode("utf-8", "replace").strip())[:300] or f"{cmd[0]} failed")
    return out.name, "logical dump"


async def _du_bytes(paths):
    total = 0
    for p in paths:
        rc, out, _ = await run_heavy_cmd(["du", "-sb", "--", p], timeout=300)
        if rc == 0 and out.split():
            try:
                total += int(out.split()[0])
            except ValueError:
                pass
    return total


async def _run_backup(job, reason="schedule"):
    jid = job["id"]
    if jid in _backup_state["running"]:
        raise RuntimeError("This backup is already running.")
    snap_id = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2)
    jdir = _job_dir(jid)
    jdir.mkdir(parents=True, exist_ok=True)
    os.chmod(BACKUP_ROOT, 0o700)
    archive = jdir / f"{snap_id}.tar.gz"
    work = DATA_DIR / "backup-work" / snap_id  # must be outside BACKUP_ROOT (excluded from tar)
    _backup_state["running"][jid] = {"snap": snap_id, "started": time.time(), "step": "estimating size"}
    t0 = time.time()
    notes, missing = [], []
    try:
        paths = [p for p in job["paths"] if os.path.exists(p)]
        missing = [p for p in job["paths"] if p not in paths]
        need = await _du_bytes(paths)
        st = os.statvfs(str(jdir))
        free = st.f_bavail * st.f_frsize
        if free - need < MIN_FREE_BYTES:
            raise RuntimeError(f"Not enough free disk: need about {need / 1e9:.1f} GB and must keep "
                               f"{MIN_FREE_BYTES / 1e9:.0f} GB free (only {free / 1e9:.1f} GB free).")
        work.mkdir(mode=0o700, parents=True)
        for db in job["databases"]:
            _backup_state["running"][jid]["step"] = f"dumping {db.get('name') or db.get('path')}"
            name, how = await _dump_database(db, work)
            notes.append(f"{name}: {how}")
        _backup_state["running"][jid]["step"] = "packing files"
        cmd = ["nice", "-n", "19"] + (["ionice", "-c3"] if IONICE_BIN else []) + [
            "tar", "--create", "--gzip", "--file", str(archive), "--warning=no-file-changed",
            "--ignore-failed-read", "--one-file-system", "--exclude", str(BACKUP_ROOT)]
        for ex in job["exclude"]:
            cmd += ["--exclude", ex]
        extra = []
        if any(work.iterdir()):
            sed_pat = "".join("\\" + c if c in ".[]*^$\\," else c for c in str(work))
            cmd += ["--transform", f"s,^{sed_pat},/__databases__,"]
            extra = [str(work)]
        cmd += ["--absolute-names", "--"] + paths + extra
        proc = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        _, err = await proc.communicate()
        if proc.returncode not in (0, 1) or not archive.is_file():
            raise RuntimeError(redact_secrets(err.decode("utf-8", "replace").strip())[:300] or "tar failed")
        _backup_state["running"][jid]["step"] = "verifying"
        ok, count, verr = await _verify_archive(archive)
        if not ok:
            raise RuntimeError(f"The new archive failed its integrity check: {verr}")
        os.chmod(archive, 0o600)
        manifest = {
            "id": snap_id, "job": jid, "name": job["name"], "created": time.time(), "reason": reason,
            "seconds": round(time.time() - t0, 1), "bytes": archive.stat().st_size, "source_bytes": need,
            "sha256": _sha256_file(archive), "files": count, "paths": paths, "missing": missing,
            "databases": notes, "verified_at": time.time(), "verify_ok": True,
            "warnings": (err.decode("utf-8", "replace").strip().splitlines()[-3:] if proc.returncode == 1 else []),
        }
        _write_json_atomic(jdir / f"{snap_id}.json", manifest)
        for old in _snapshots(jid)[job["keep"]:]:
            (jdir / f"{old['id']}.tar.gz").unlink(missing_ok=True)
            (jdir / f"{old['id']}.json").unlink(missing_ok=True)
        job["last_run"] = time.time()
        job["last_status"] = "ok"
        _backup_save_config()
        _ledger_add("backup.created", job["name"], f"{manifest['files']} files, {manifest['bytes'] // 1048576} MB, sha256 {manifest['sha256'][:12]}", actor="system")
        _mon_set(f"backup:{jid}", False, body=f"Backup {job['name']} works again")
        return manifest
    except Exception as err:
        archive.unlink(missing_ok=True)
        job["last_run"] = time.time()
        job["last_status"] = f"failed: {err}"[:300]
        _backup_save_config()
        _mon_set(f"backup:{jid}", True, "warning", f"Backup failed: {job['name']}", str(err)[:400])
        raise RuntimeError(str(err)) from None
    finally:
        shutil.rmtree(work, ignore_errors=True)
        _backup_state["running"].pop(jid, None)


async def _verify_archive(archive):
    proc = await asyncio.create_subprocess_exec(
        "nice", "-n", "19", "tar", "--list", "--gzip", "--file", str(archive),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    out, err = await proc.communicate()
    if proc.returncode != 0:
        return False, 0, err.decode("utf-8", "replace").strip()[:200] or "unreadable"
    return True, len(out.splitlines()), ""


async def _verify_all(reason="weekly check"):
    bad = []
    checked = 0
    for job in _backup_config()["jobs"]:
        for snap in _snapshots(job["id"]):
            archive = _job_dir(job["id"]) / f"{snap['id']}.tar.gz"
            ok = archive.is_file() and await asyncio.get_running_loop().run_in_executor(None, _sha256_file, archive) == snap.get("sha256")
            if ok:
                ok, _, _ = await _verify_archive(archive)
            snap["verified_at"] = time.time()
            snap["verify_ok"] = bool(ok)
            _write_json_atomic(_job_dir(job["id"]) / f"{snap['id']}.json", snap)
            checked += 1
            if not ok:
                bad.append(f"{job['name']} {snap['id']}")
    _backup_state["last_verify"] = time.time()
    if bad:
        _mon_event("backup-verify", "critical", "A backup is damaged",
                   f"{len(bad)} backup(s) failed the {reason}: {', '.join(bad[:3])}. Make a fresh backup now.")
    return {"checked": checked, "damaged": bad}


async def _backup_loop():
    await asyncio.sleep(min(30, BACKUP_TICK_SECONDS))
    while True:
        try:
            now_ts = time.time()
            for job in list(_backup_config()["jobs"]):
                if _due(job, now_ts) and job["id"] not in _backup_state["running"]:
                    try:
                        await _run_backup(job, "schedule")
                    except RuntimeError as err:
                        log(f"backup {job['id']} failed: {err}")
            if now_ts - _backup_state["last_verify"] >= BACKUP_VERIFY_EVERY and any(_backup_config()["jobs"]):
                if _backup_state["last_verify"] == 0:
                    _backup_state["last_verify"] = now_ts  # first verify one period after start
                else:
                    await _verify_all()
        except asyncio.CancelledError:
            raise
        except Exception as err:  # noqa: BLE001
            log(f"backup loop error: {type(err).__name__}: {err}")
        await asyncio.sleep(BACKUP_TICK_SECONDS)


def _backup_job_view(job):
    snaps = _snapshots(job["id"])
    return {**job, "snapshots": snaps[:50],
            "running": _backup_state["running"].get(job["id"]),
            "total_bytes": sum(s.get("bytes", 0) for s in snaps)}


async def backup_list(request):
    cfg = _backup_config()
    try:
        st = os.statvfs(str(BACKUP_ROOT if BACKUP_ROOT.exists() else BACKUP_ROOT.parent))
        free = st.f_bavail * st.f_frsize
    except OSError:
        free = None
    safety = []
    for j in cfg["jobs"]:
        snaps = _snapshots("pre" + j["id"][:10])
        if snaps:
            safety.append({"job": j["id"], "snapshots": snaps[:3]})
    return web.json_response({"jobs": [_backup_job_view(j) for j in cfg["jobs"]], "safety_copies": safety,
                              "root": str(BACKUP_ROOT),
                              "free_bytes": free, "last_verify": _backup_state["last_verify"],
                              "tools": {"pg_dump": bool(shutil.which("pg_dump")),
                                        "mysqldump": bool(shutil.which("mysqldump") or shutil.which("mariadb-dump"))}})


async def backup_save(request):
    data = await read_json(request)
    jobs_raw = data.get("jobs")
    if not isinstance(jobs_raw, list) or len(jobs_raw) > BACKUP_MAX_JOBS:
        return json_error(400, f"Send a list of at most {BACKUP_MAX_JOBS} backups.")
    old = {j["id"]: j for j in _backup_config()["jobs"]}
    jobs, used = [], set()
    try:
        for raw in jobs_raw:
            job = _backup_clean_job(raw, used)
            used.add(job["id"])
            if job["id"] in old:
                job["last_run"] = old[job["id"]].get("last_run", 0)
                job["last_status"] = old[job["id"]].get("last_status", "")
            jobs.append(job)
    except ValueError as err:
        return json_error(400, str(err))
    _backup_state["config"] = {"jobs": jobs}
    _backup_save_config()
    return web.json_response({"ok": True, "jobs": [_backup_job_view(j) for j in jobs]})


def _find_job(jid):
    return next((j for j in _backup_config()["jobs"] if j["id"] == jid), None)


async def backup_run_now(request):
    job = _find_job(request.match_info["jid"])
    if not job:
        return json_error(404, "No such backup.")
    if job["id"] in _backup_state["running"]:
        return json_error(409, "This backup is already running.")
    wait = request.query.get("wait") == "1"
    task = asyncio.ensure_future(_run_backup(job, "manual"))
    if not wait:
        task.add_done_callback(lambda t: t.exception() if not t.cancelled() else None)
        await asyncio.sleep(0.05)
        return web.json_response({"ok": True, "started": True})
    try:
        manifest = await task
    except RuntimeError as err:
        return json_error(500, str(err))
    return web.json_response({"ok": True, "snapshot": manifest})


async def backup_verify_now(request):
    return web.json_response(await _verify_all("manual check"))


def _safe_member_names(archive_path):
    with tarfile.open(archive_path, "r:gz") as tf:
        return [m for m in tf.getmembers()]


async def backup_restore(request):
    jid = request.match_info["jid"]
    sid = request.match_info["snap"]
    job = _find_job(jid)
    if not job or not _SNAP_ID_RE.match(sid):
        return json_error(404, "No such backup.")
    snap = next((s for s in _snapshots(jid) if s["id"] == sid), None)
    archive = _job_dir(jid) / f"{sid}.tar.gz"
    if not snap or not archive.is_file():
        return json_error(404, "That backup file is gone.")
    data = await read_json(request)
    mode = str(data.get("mode") or "staging")
    only = os.path.normpath(str(data.get("path") or "")) if data.get("path") else ""
    if await asyncio.get_running_loop().run_in_executor(None, _sha256_file, archive) != snap.get("sha256"):
        return json_error(409, "This backup is damaged (checksum mismatch); it will not be restored.")
    members = await asyncio.get_running_loop().run_in_executor(None, _safe_member_names, archive)
    chosen = []
    for m in members:
        name = "/" + m.name.lstrip("/")
        if m.isdev() or ".." in Path(name).parts:
            continue
        if only and not (name == only or name.startswith(only.rstrip("/") + "/")):
            continue
        chosen.append(m)
    if not chosen:
        return json_error(400, "Nothing in this backup matches that path.")
    if mode == "staging":
        dest = BACKUP_ROOT / "restores" / f"{jid}-{sid}-{secrets.token_hex(2)}"
        dest.mkdir(parents=True, mode=0o700)

        def _extract():
            skipped = 0
            with tarfile.open(archive, "r:gz") as tf:
                for m in chosen:
                    m.name = m.name.lstrip("/")
                    if (m.issym() or m.islnk()) and os.path.isabs(m.linkname):
                        skipped += 1
                        continue
                    try:
                        if hasattr(tarfile, "data_filter"):
                            tf.extract(m, path=str(dest), filter="data")
                        else:
                            tf.extract(m, path=str(dest))
                    except (tarfile.TarError, OSError):
                        skipped += 1
            return skipped
        skipped = await asyncio.get_running_loop().run_in_executor(None, _extract)
        _ledger_add("backup.restore staging", f"{job['name']} {sid}", f"{len(chosen)} items -> {dest}", actor=_ledger_actor(request))
        return web.json_response({"ok": True, "mode": "staging", "dest": str(dest), "items": len(chosen) - skipped,
                                  "skipped": skipped,
                                  "message": f"Restored a copy to {dest}. Nothing live was changed."})
    if mode != "in_place":
        return json_error(400, "mode must be staging or in_place.")
    expected = f"{job['name']}"
    if str(data.get("confirm") or "") != expected:
        return json_error(409, "confirm_required", message=f"Type the backup name '{expected}' to overwrite live files.")
    live_targets = sorted({"/" + m.name.lstrip("/") for m in chosen if not m.name.lstrip("/").startswith("__databases__")})
    roots = [p for p in job["paths"] if any(t == p or t.startswith(p.rstrip("/") + "/") for t in live_targets)]
    if only:
        roots = [only]
    if not roots:
        return json_error(400, "Nothing to restore in place (only database dumps matched; restore those to staging).")
    safety = {"id": "pre" + jid[:10], "name": f"before restore of {job['name']}", "paths": roots, "exclude": [],
              "databases": [], "schedule": "manual", "at": "03:30", "keep": 3, "paused": True}
    try:
        pre = await _run_backup(safety, "safety copy before in-place restore")
    except RuntimeError as err:
        return json_error(500, f"Could not make the safety copy first, so nothing was restored: {err}")

    allowed_roots = [os.path.normpath(r) for r in roots]

    def _inside_roots(target):
        return any(target == r or target.startswith(r.rstrip("/") + "/") for r in allowed_roots)

    def _through_symlink(target):
        """True if an existing folder on the way to target is a symlink. Restoring as root
        through a link a website user planted (uploads -> /etc) would write outside the
        backed-up folder."""
        cur = "/"
        for part in Path(target).parts[1:-1]:
            cur = os.path.join(cur, part)
            if os.path.islink(cur):
                return True
            if not os.path.exists(cur):
                return False
        return False

    def _extract_live():
        restored, skipped = 0, []
        with tarfile.open(archive, "r:gz") as tf:
            for m in chosen:
                if m.name.lstrip("/").startswith("__databases__"):
                    continue
                m.name = m.name.lstrip("/")
                target = os.path.normpath("/" + m.name)
                if not _inside_roots(target) or _through_symlink(target):
                    skipped.append(target)
                    continue
                # A live symlink at the target itself would be followed by a file write:
                # remove the link first so the archived entry replaces it.
                if os.path.islink(target) and not (m.issym() or m.islnk()):
                    os.unlink(target)
                if hasattr(tarfile, "data_filter"):
                    tf.extract(m, path="/", set_attrs=True, filter="fully_trusted")
                else:
                    tf.extract(m, path="/", set_attrs=True)
                restored += 1
        return restored, skipped
    restored, skipped = await asyncio.get_running_loop().run_in_executor(None, _extract_live)
    _ledger_add("backup.restore in_place", f"{job['name']} {sid}",
                f"{restored} items, {len(skipped)} skipped; safety copy {pre['id']}", actor=_ledger_actor(request))
    note = (f" {len(skipped)} item(s) were skipped because their live folder is now a link or lies "
            "outside this backup's folders; restore those to staging instead.") if skipped else ""
    return web.json_response({"ok": True, "mode": "in_place", "items": restored, "skipped": len(skipped),
                              "skipped_paths": skipped[:20], "safety_snapshot": pre["id"],
                              "message": "Restored over the live files. A safety copy of what was there is kept "
                                         f"under backup '{safety['name']}'." + note})


async def backup_delete_snapshot(request):
    jid, sid = request.match_info["jid"], request.match_info["snap"]
    if not _find_job(jid) or not _SNAP_ID_RE.match(sid):
        return json_error(404, "No such backup.")
    (_job_dir(jid) / f"{sid}.tar.gz").unlink(missing_ok=True)
    (_job_dir(jid) / f"{sid}.json").unlink(missing_ok=True)
    return web.json_response({"ok": True})


# --------------------------------------------------------------------------- Phase 6: App Launcher (zero-exposure)
# One-tap apps from vetted templates. Every container is published on 127.0.0.1 only (reach it
# through the hub's Ports forwarding, or publish a domain through nginx), runs with memory / CPU /
# pid caps and no-new-privileges, keeps its data in APPS_DATA_DIR/<name>, and is labelled so the
# launcher never touches containers it did not create. Updates roll back if the new container
# does not stay up. Commands are argument lists, never shell text.

APPS_PREFIX = re.sub(r"[^a-z0-9-]", "", os.environ.get("APPS_PREFIX", "ms-")) or "ms-"
APPS_DATA_DIR = Path(os.environ.get("APPS_DATA_DIR", "/srv/myservers-apps"))  # outside agent state: survives uninstall
APPS_FILE = Path(os.environ.get("APPS_FILE", str(DATA_DIR / "apps.json")))
APPS_PORT_RANGE = (20000, 29999)
APPS_NGINX_DIR = Path(os.environ.get("APPS_NGINX_DIR", NGINX_SITES_DIRS[0] if NGINX_SITES_DIRS else "/etc/nginx/sites-enabled"))
APPS_NGINX_TEST_CMD = os.environ.get("APPS_NGINX_TEST_CMD", "").strip()
APPS_NGINX_RELOAD_CMD = os.environ.get("APPS_NGINX_RELOAD_CMD", "").strip()
_APP_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,29}$")
_IMAGE_RE = re.compile(r"^[a-z0-9]+(?:[._/-][a-z0-9]+)*(?::[A-Za-z0-9_.-]{1,64})?$")
_ENV_KEY_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

APP_TEMPLATES = {
    "static-site": {"title": "Simple website", "desc": "Serve HTML files with nginx. Put files in the app folder.",
                    "image": "nginx:alpine", "port": 80, "mount": "/usr/share/nginx/html", "mem": 64, "cpus": 0.25},
    "uptime-kuma": {"title": "Uptime Kuma", "desc": "Status pages and uptime monitoring for your sites.",
                    "image": "louislam/uptime-kuma:1", "port": 3001, "mount": "/app/data", "mem": 256, "cpus": 0.5},
    "n8n": {"title": "n8n", "desc": "Workflow automation (connect apps, run jobs on a schedule).",
            "image": "n8nio/n8n:latest", "port": 5678, "mount": "/home/node/.n8n", "mem": 768, "cpus": 1.0,
            "env": {"N8N_SECURE_COOKIE": "false"}, "uid": "1000"},
    "gitea": {"title": "Gitea", "desc": "Your own private Git server with a web UI.",
              "image": "gitea/gitea:latest", "port": 3000, "mount": "/data", "mem": 512, "cpus": 1.0},
    "vaultwarden": {"title": "Vaultwarden", "desc": "Password manager server (works with Bitwarden apps).",
                    "image": "vaultwarden/server:latest", "port": 80, "mount": "/data", "mem": 128, "cpus": 0.5},
    "postgres": {"title": "PostgreSQL", "desc": "Database. A strong password is generated for you.",
                 "image": "postgres:16-alpine", "port": 5432, "mount": "/var/lib/postgresql/data", "mem": 512, "cpus": 1.0,
                 "env": {"POSTGRES_PASSWORD": "@secret"}, "http": False},
    "redis": {"title": "Redis", "desc": "In-memory cache / queue with a password.",
              "image": "redis:7-alpine", "port": 6379, "mount": "/data", "mem": 128, "cpus": 0.5, "http": False,
              "args": ["redis-server", "--appendonly", "yes", "--requirepass", "@secret"]},
    "custom": {"title": "Any Docker image", "desc": "Run an image you choose. Still private to this server.",
               "image": "", "port": 0, "mount": "/data", "mem": 256, "cpus": 0.5},
}
_apps_ops = {}   # name -> {"step", "error", "started"}


def _apps_load():
    data = _read_json_safe(APPS_FILE)
    return data if isinstance(data, dict) and isinstance(data.get("apps"), dict) else {"apps": {}}


def _apps_save(data):
    _write_json_atomic(APPS_FILE, data)
    try:
        os.chmod(APPS_FILE, 0o600)
    except OSError:
        pass


def _apps_free_port(used):
    taken = set(used)
    for port in range(*APPS_PORT_RANGE):
        if port in taken:
            continue
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
        return port
    raise RuntimeError("No free local port left for apps.")


def _app_run_args(name, meta):
    cname = APPS_PREFIX + name
    args = ["docker", "run", "-d", "--name", cname, "--restart", "unless-stopped",
            "--label", f"myservers.app={name}", "--label", f"myservers.ns={APPS_PREFIX}",
            "--label", f"myservers.template={meta['template']}",
            "-p", f"127.0.0.1:{meta['host_port']}:{meta['port']}",
            "--memory", f"{meta['mem']}m", "--memory-swap", f"{meta['mem']}m", "--cpus", str(meta["cpus"]),
            "--pids-limit", "512", "--security-opt", "no-new-privileges",
            "--log-opt", "max-size=10m", "--log-opt", "max-file=3",
            "-v", f"{meta['data_dir']}:{meta['mount']}"]
    if meta.get("uid"):
        args += ["--user", meta["uid"]]
    for k, v in sorted(meta.get("env", {}).items()):
        args += ["-e", f"{k}={v}"]
    args.append(meta["image"])
    args += meta.get("args", [])
    return args


async def _docker(args, timeout=60):
    return await run_cmd(["docker", *args], timeout=timeout)


async def _app_container_state(name):
    rc, out, _ = await _docker(["inspect", "--format", "{{.State.Status}}|{{.State.Restarting}}|{{.RestartCount}}",
                                APPS_PREFIX + name], timeout=15)
    if rc != 0:
        return None
    status, restarting, restarts = (out.strip().split("|") + ["", "", "0"])[:3]
    return {"status": status, "restarting": restarting == "true", "restarts": int(restarts or 0)}


async def _app_wait_stable(name, seconds=8):
    """True when the container is still running (not restarting) after `seconds`."""
    deadline = time.time() + seconds
    while time.time() < deadline:
        await asyncio.sleep(1)
        st = await _app_container_state(name)
        if not st or st["status"] in ("exited", "dead") or st["restarting"]:
            return False
    st = await _app_container_state(name)
    return bool(st and st["status"] == "running" and not st["restarting"])


async def _app_launch_task(name, meta):
    op = _apps_ops[name]
    try:
        op["step"] = f"downloading {meta['image']}"
        rc, out, err = await _docker(["pull", meta["image"]], timeout=1800)
        if rc != 0:
            raise RuntimeError(redact_secrets((err or out).strip())[-300:] or "docker pull failed")
        op["step"] = "starting"
        Path(meta["data_dir"]).mkdir(parents=True, exist_ok=True)
        if meta.get("uid"):
            try:
                os.chown(meta["data_dir"], int(meta["uid"]), int(meta["uid"]))
            except (OSError, ValueError):
                pass
        rc, out, err = await run_cmd(_app_run_args(name, meta), timeout=120)
        if rc != 0:
            raise RuntimeError(redact_secrets((err or out).strip())[-300:] or "docker run failed")
        op["step"] = "checking it stays up"
        if not await _app_wait_stable(name):
            _, logs, lerr = await _docker(["logs", "--tail", "15", APPS_PREFIX + name], timeout=15)
            await _docker(["rm", "-f", APPS_PREFIX + name], timeout=30)
            raise RuntimeError("The app stopped right after starting. Last log lines:\n"
                               + redact_secrets((logs + lerr).strip())[-800:])
        data = _apps_load()
        data["apps"][name] = meta
        _apps_save(data)
        _ledger_add("apps.launch", name, f"{meta['image']} on 127.0.0.1:{meta['host_port']}", actor="system")
        _apps_ops.pop(name, None)
    except Exception as err:  # noqa: BLE001
        op["step"] = "failed"
        op["error"] = str(err)[:1200]


def _app_view(name, meta, live):
    view = {k: meta.get(k) for k in ("template", "title", "image", "port", "host_port", "mem", "cpus", "created",
                                    "data_dir", "domain", "http")}
    view["name"] = name
    view["secret_keys"] = sorted(meta.get("secrets", {}).keys())
    view.update(live.get(name, {"state": "missing", "status": "container not found"}))
    return view


async def apps_list(request):
    data = _apps_load()
    live = {}
    if _docker_available():
        rc, out, _ = await _docker(["ps", "-a", "--filter", f"label=myservers.ns={APPS_PREFIX}", "--format",
                                    "{{.Label \"myservers.app\"}}\t{{.State}}\t{{.Status}}"], timeout=15)
        for line in out.splitlines() if rc == 0 else []:
            parts = line.split("\t")
            if len(parts) == 3:
                live[parts[0]] = {"state": parts[1], "status": parts[2]}
        names = [APPS_PREFIX + n for n in live]
        if names:
            rc, out, _ = await _docker(["stats", "--no-stream", "--format", "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}", *names], timeout=20)
            for line in out.splitlines() if rc == 0 else []:
                parts = line.split("\t")
                if len(parts) == 3 and parts[0].startswith(APPS_PREFIX):
                    n = parts[0][len(APPS_PREFIX):]
                    if n in live:
                        live[n].update({"cpu": parts[1], "mem_usage": parts[2]})
    apps = [_app_view(n, m, live) for n, m in sorted(data["apps"].items())]
    pending = [{"name": n, **op} for n, op in _apps_ops.items()]
    templates = [{"id": k, **{f: v[f] for f in ("title", "desc", "image", "port", "mem", "cpus")},
                  "http": v.get("http", True)} for k, v in APP_TEMPLATES.items()]
    return web.json_response({"apps": apps, "pending": pending, "templates": templates,
                              "docker": _docker_available(), "data_root": str(APPS_DATA_DIR)})


async def apps_launch(request):
    if not _docker_available():
        return json_error(503, "Docker is not installed on this server.")
    data = await read_json(request)
    tid = str(data.get("template") or "")
    tpl = APP_TEMPLATES.get(tid)
    if not tpl:
        return json_error(400, "Unknown app template.")
    name = str(data.get("name") or tid).strip().lower()
    if not _APP_NAME_RE.match(name):
        return json_error(400, "Name: 2-30 characters, lowercase letters, digits and dashes, starting with a letter.")
    apps = _apps_load()["apps"]
    if name in apps or name in _apps_ops:
        return json_error(409, f"An app called {name} already exists.")
    image, port = tpl["image"], tpl["port"]
    if tid == "custom":
        image = str(data.get("image") or "").strip()
        if not _IMAGE_RE.match(image):
            return json_error(400, "Image must look like nginx:alpine or ghcr.io/owner/app:1.2.")
        try:
            port = int(data.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        if not 1 <= port <= 65535:
            return json_error(400, "Enter the port the app listens on inside the container.")
    try:
        mem = min(8192, max(32, int(data.get("mem") or tpl["mem"])))
        cpus = min(float(os.cpu_count() or 1), max(0.1, float(data.get("cpus") or tpl["cpus"])))
    except (TypeError, ValueError):
        return json_error(400, "Memory and CPU limits must be numbers.")
    env, secrets_out = {}, {}
    for k, v in (tpl.get("env") or {}).items():
        if v == "@secret":
            v = secrets.token_urlsafe(24)
            secrets_out[k] = v
        env[k] = v
    for k, v in (data.get("env") or {}).items() if isinstance(data.get("env"), dict) else []:
        if not _ENV_KEY_RE.match(str(k)) or len(str(v)) > 2000 or "\n" in str(v):
            return json_error(400, f"Bad environment variable {str(k)[:40]!r}.")
        env[str(k)] = str(v)
    args = list(tpl.get("args") or [])
    if "@secret" in args:
        pw = secrets.token_urlsafe(24)
        secrets_out["PASSWORD"] = pw
        args = [pw if a == "@secret" else a for a in args]
    used = [m.get("host_port") for m in apps.values()]
    meta = {"template": tid, "title": tpl["title"] if tid != "custom" else image, "image": image, "port": port,
            "host_port": _apps_free_port(used), "mem": mem, "cpus": round(cpus, 2), "mount": tpl["mount"],
            "data_dir": str(APPS_DATA_DIR / name), "env": env, "args": args, "uid": tpl.get("uid", ""),
            "secrets": secrets_out, "created": time.time(), "http": tpl.get("http", True)}
    _apps_ops[name] = {"step": "queued", "error": "", "started": time.time()}
    asyncio.ensure_future(_app_launch_task(name, meta))
    return web.json_response({"ok": True, "name": name, "host_port": meta["host_port"], "secrets": secrets_out,
                              "message": "Starting. Passwords are shown once here and kept in the app's settings."})


def _app_or_404(name):
    return _apps_load()["apps"].get(name)


async def apps_action(request):
    name = request.match_info["name"]
    meta = _app_or_404(name)
    if not meta:
        if name in _apps_ops and _apps_ops[name].get("step") == "failed":
            _apps_ops.pop(name, None)
            return web.json_response({"ok": True, "dismissed": True})
        return json_error(404, "No such app.")
    data = await read_json(request)
    action = str(data.get("action") or "")
    cname = APPS_PREFIX + name
    if action in ("start", "stop", "restart"):
        rc, out, err = await _docker([action, cname], timeout=90)
        if rc != 0:
            return json_error(500, redact_secrets((err or out).strip())[-300:])
        _ledger_add(f"apps.{action}", name, "", actor=_ledger_actor(request))
        return web.json_response({"ok": True})
    if action == "remove":
        delete_data = bool(data.get("delete_data"))
        if delete_data and str(data.get("confirm") or "") != name:
            return json_error(409, "confirm_required", message=f"Type {name} to delete the app and its data.")
        await _docker(["rm", "-f", cname], timeout=60)
        if meta.get("domain"):
            (APPS_NGINX_DIR / f"myservers-app-{name}.conf").unlink(missing_ok=True)
            await run_cmd(shlex.split(APPS_NGINX_RELOAD_CMD) if APPS_NGINX_RELOAD_CMD else _nginx_reload_cmd(), timeout=30)
        all_apps = _apps_load()
        all_apps["apps"].pop(name, None)
        _apps_save(all_apps)
        if delete_data and str(meta["data_dir"]).startswith(str(APPS_DATA_DIR) + "/"):
            shutil.rmtree(meta["data_dir"], ignore_errors=True)
        _ledger_add("apps.remove", name, "data deleted" if delete_data else "data kept", actor=_ledger_actor(request))
        return web.json_response({"ok": True, "data_kept": not delete_data})
    if action == "update":
        rc, out, err = await _docker(["pull", meta["image"]], timeout=1800)
        if rc != 0:
            return json_error(500, "Could not download the new version: " + redact_secrets((err or out).strip())[-300:])
        old = cname + "-previous"
        await _docker(["rm", "-f", old], timeout=30)
        rc, out, err = await _docker(["rename", cname, old], timeout=30)
        if rc != 0:
            return json_error(500, redact_secrets((err or out).strip())[-300:])
        await _docker(["stop", old], timeout=90)
        rc, out, err = await run_cmd(_app_run_args(name, meta), timeout=120)
        if rc == 0 and await _app_wait_stable(name):
            await _docker(["rm", old], timeout=30)
            _ledger_add("apps.update", name, meta["image"], actor=_ledger_actor(request))
            return web.json_response({"ok": True, "message": "Updated to the newest version."})
        await _docker(["rm", "-f", cname], timeout=30)
        await _docker(["rename", old, cname], timeout=30)
        await _docker(["start", cname], timeout=90)
        _ledger_add("apps.update", name, "rolled back: new version did not stay up", actor=_ledger_actor(request))
        return json_error(500, "The new version did not stay up, so the previous one was put back.")
    return json_error(400, "action must be start, stop, restart, update or remove.")


async def apps_logs(request):
    name = request.match_info["name"]
    if not _app_or_404(name):
        return json_error(404, "No such app.")
    try:
        lines = min(1000, max(10, int(request.query.get("lines", "200"))))
    except ValueError:
        lines = 200
    rc, out, err = await _docker(["logs", "--tail", str(lines), "--timestamps", APPS_PREFIX + name], timeout=20)
    return web.json_response({"ok": rc == 0, "logs": redact_secrets((out + err)[-200000:])})


async def apps_secrets(request):
    meta = _app_or_404(request.match_info["name"])
    if not meta:
        return json_error(404, "No such app.")
    return web.json_response({"secrets": meta.get("secrets", {})})


def _app_nginx_conf(domain, port):
    return f"""# Managed by MyServers app launcher. Removing the app removes this file.
server {{
    listen 80;
    listen [::]:80;
    server_name {domain};
    client_max_body_size 100m;
    location / {{
        proxy_pass http://127.0.0.1:{port};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 300s;
    }}
}}
"""


async def apps_publish(request):
    name = request.match_info["name"]
    meta = _app_or_404(name)
    if not meta:
        return json_error(404, "No such app.")
    data = await read_json(request)
    domain = str(data.get("domain") or "").strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(domain):
        return json_error(400, "Enter a domain like app.example.com (its DNS must point to this server).")
    if not meta.get("http", True):
        return json_error(400, "This app is not a website; keep it private.")
    conf_path = APPS_NGINX_DIR / f"myservers-app-{name}.conf"
    try:
        sites = _parse_nginx_sites()
    except Exception:  # noqa: BLE001
        sites = []
    for site in sites:
        others = [f for f in site.get("source_files", []) if os.path.realpath(f) != os.path.realpath(conf_path)]
        if site.get("domain") == domain and others:
            return json_error(409, f"{domain} is already used by {others[0]}.")
    text = _app_nginx_conf(domain, meta["host_port"])
    if data.get("preview"):
        return web.json_response({"preview": text, "path": str(conf_path)})
    old = conf_path.read_text(encoding="utf-8") if conf_path.exists() else None
    APPS_NGINX_DIR.mkdir(parents=True, exist_ok=True)
    conf_path.write_text(text, encoding="utf-8")
    test_cmd = shlex.split(APPS_NGINX_TEST_CMD) if APPS_NGINX_TEST_CMD else _nginx_test_cmd()
    rc, out, err = await run_cmd(test_cmd, timeout=20)
    if rc != 0:
        if old is None:
            conf_path.unlink(missing_ok=True)
        else:
            conf_path.write_text(old, encoding="utf-8")
        return json_error(400, "nginx rejected the site, nothing was changed.", validator=redact_secrets((err or out).strip())[-600:])
    await run_cmd(shlex.split(APPS_NGINX_RELOAD_CMD) if APPS_NGINX_RELOAD_CMD else _nginx_reload_cmd(), timeout=30)
    tls_note = ""
    if data.get("https") and shutil.which("certbot"):
        rc, out, err = await run_cmd(["certbot", "--nginx", "-d", domain, "--non-interactive", "--agree-tos",
                                      "--register-unsafely-without-email", "--redirect"], timeout=300)
        tls_note = "HTTPS is on." if rc == 0 else "HTTPS could not be set up yet (check DNS): " + redact_secrets((err or out).strip())[-300:]
    all_apps = _apps_load()
    all_apps["apps"][name]["domain"] = domain
    _apps_save(all_apps)
    _ledger_add("apps.publish", name, domain, actor=_ledger_actor(request))
    return web.json_response({"ok": True, "domain": domain, "path": str(conf_path), "tls": tls_note})


# --------------------------------------------------------------------------- Scheduled tasks (cron & timers)
# MyServers-managed tasks live in DATA_DIR/cron.json and run from one generated /etc/cron.d file, so they keep
# running even if the agent is down. Each cron line calls this script with --cron-run, which records exit code,
# duration and the output tail per run. Root's crontab can be paused/resumed line by line (with a backup);
# /etc/crontab, /etc/cron.d, the cron.daily-style folders and systemd timers are listed read-only.
CRON_D_DIR = Path(os.environ.get("CRON_D_DIR", "/etc/cron.d"))
CRON_FILE_NAME = re.sub(r"[^a-z0-9_-]", "", os.environ.get("CRON_FILE_NAME", "myservers")) or "myservers"
CRONTAB_BIN = os.environ.get("CRONTAB_BIN", "crontab")
SYSTEM_CRONTAB = Path(os.environ.get("SYSTEM_CRONTAB", "/etc/crontab"))
CRON_PERIODIC_ROOT = Path(os.environ.get("CRON_PERIODIC_ROOT", "/etc"))
CRON_ACTIVE_CMD = os.environ.get("CRON_ACTIVE_CMD", "systemctl is-active --quiet cron || systemctl is-active --quiet crond")
CRON_WATCH_SECONDS = max(2, int(os.environ.get("CRON_WATCH_SECONDS", "30")))
_CRON_RUNS_KEEP = 50
_CRON_OUT_MAX = 16000
_CRON_MAX_JOBS = 100
_CRON_OFF_MARK = "#[myservers-off] "
_CRON_ID_RE = re.compile(r"^[a-f0-9]{10}$")
_CRON_MACROS = {"@hourly": "0 * * * *", "@daily": "0 0 * * *", "@midnight": "0 0 * * *",
                "@weekly": "0 0 * * 0", "@monthly": "0 0 1 * *", "@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *"}
_CRON_BOUNDS = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)]
_CRON_NAMES = {
    3: {m: i + 1 for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"))},
    4: {d: i for i, d in enumerate(("sun", "mon", "tue", "wed", "thu", "fri", "sat"))},
}
_DOW_LABEL = ("Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat")
_cron_watch = {"seen": {}}


def _cron_field(text, idx):
    lo, hi = _CRON_BOUNDS[idx]
    names = _CRON_NAMES.get(idx, {})

    def val(tok):
        tok = tok.lower()
        if tok in names:
            return names[tok]
        if not tok.isdigit():
            raise ValueError(f"'{tok}' is not a number")
        return int(tok)

    out = set()
    for part in text.split(","):
        if not part:
            raise ValueError("empty list item")
        step = 1
        if "/" in part:
            part, s = part.split("/", 1)
            if not s.isdigit() or int(s) < 1:
                raise ValueError(f"bad step '/{s}'")
            step = int(s)
        if part == "*":
            a, b = lo, hi
        elif "-" in part:
            x, y = part.split("-", 1)
            a, b = val(x), val(y)
        else:
            a = val(part)
            b = hi if step > 1 else a
        if not (lo <= a <= hi and lo <= b <= hi) or a > b:
            raise ValueError(f"'{part}' is outside {lo}-{hi}")
        out.update(range(a, b + 1, step))
    if idx == 4 and 7 in out:
        out.discard(7)
        out.add(0)
    return out


def _cron_parse(expr):
    """Parse a 5-field cron schedule (or @daily-style macro). Raises ValueError with a readable reason."""
    expr = " ".join(str(expr or "").split())
    if expr.lower() in _CRON_MACROS:
        expr = _CRON_MACROS[expr.lower()]
    if expr.lower() == "@reboot":
        return {"expr": "@reboot", "reboot": True}
    fields = expr.split(" ")
    if len(fields) != 5:
        raise ValueError("A schedule has 5 parts: minute hour day-of-month month day-of-week (e.g. 30 3 * * *).")
    labels = ("minute", "hour", "day of month", "month", "day of week")
    sets = []
    for i, f in enumerate(fields):
        try:
            sets.append(_cron_field(f, i))
        except ValueError as err:
            raise ValueError(f"{labels[i]}: {err}") from None
    return {"expr": expr, "reboot": False, "min": sets[0], "hour": sets[1], "dom": sets[2], "mon": sets[3],
            "dow": sets[4], "dom_star": fields[2].startswith("*"), "dow_star": fields[4].startswith("*")}


def _cron_next(expr, after_ts=None, count=3):
    try:
        p = _cron_parse(expr)
    except ValueError:
        return []
    if p["reboot"]:
        return []
    after_ts = time.time() if after_ts is None else after_ts
    out = []
    lt = time.localtime(after_ts)
    day = (lt.tm_year, lt.tm_mon, lt.tm_mday)
    hours, mins = sorted(p["hour"]), sorted(p["min"])
    for _ in range(1500):
        noon = time.mktime((day[0], day[1], day[2], 12, 0, 0, 0, 0, -1))
        d = time.localtime(noon)
        dow = (d.tm_wday + 1) % 7
        if p["dom_star"] or p["dow_star"]:
            day_ok = d.tm_mday in p["dom"] and dow in p["dow"]
        else:
            day_ok = d.tm_mday in p["dom"] or dow in p["dow"]
        if day_ok and d.tm_mon in p["mon"]:
            for h in hours:
                for m in mins:
                    ts = time.mktime((d.tm_year, d.tm_mon, d.tm_mday, h, m, 0, 0, 0, -1))
                    if ts > after_ts:
                        out.append(ts)
                        if len(out) >= count:
                            return out
        nxt = time.localtime(noon + 86400)
        day = (nxt.tm_year, nxt.tm_mon, nxt.tm_mday)
    return out


def _cron_describe(expr):
    try:
        p = _cron_parse(expr)
    except ValueError:
        return "invalid schedule"
    if p["reboot"]:
        return "at every boot"
    f = p["expr"].split(" ")
    mi, hr, dom, mon, dow = f
    if p["expr"] == "* * * * *":
        return "every minute"
    m = re.match(r"^\*/(\d+)$", mi)
    if m and hr == dom == mon == dow == "*":
        return f"every {m.group(1)} minutes"
    if mi.isdigit() and hr == dom == mon == dow == "*":
        return f"every hour at :{int(mi):02d}"
    m = re.match(r"^\*/(\d+)$", hr)
    if mi.isdigit() and m and dom == mon == dow == "*":
        return f"every {m.group(1)} hours at :{int(mi):02d}"
    if mi.isdigit() and hr.isdigit():
        at = f"{int(hr):02d}:{int(mi):02d}"
        if dom == mon == dow == "*":
            return f"every day at {at}"
        if dom == mon == "*":
            days = sorted(p["dow"])
            if days == [1, 2, 3, 4, 5]:
                return f"weekdays at {at}"
            return f"every {', '.join(_DOW_LABEL[x] for x in days)} at {at}"
        if dom.isdigit() and mon == dow == "*":
            return f"monthly on day {int(dom)} at {at}"
    return "custom: " + p["expr"]


def _cron_cfg():
    data = _read_json_safe(DATA_DIR / "cron.json")
    jobs = data.get("jobs") if isinstance(data, dict) else None
    return {"jobs": [j for j in (jobs or []) if isinstance(j, dict) and _CRON_ID_RE.match(str(j.get("id", "")))]}


def _cron_runs_path(jid):
    return DATA_DIR / "cron-runs" / f"{jid}.jsonl"


def _cron_runs(jid, limit=_CRON_RUNS_KEEP):
    try:
        lines = _cron_runs_path(jid).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    out = []
    for line in reversed(lines[-limit:]):
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def _cron_agent_cmd():
    agent = INSTALL_DIR / "host_agent.py"
    if not agent.is_file():
        agent = Path(__file__).resolve()
    return f"{sys.executable} {agent}"


def _cron_render(jobs):
    lines = ["# Managed by MyServers - edit tasks in the app, changes here are overwritten.",
             "SHELL=/bin/sh", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", ""]
    runner = _cron_agent_cmd()
    for j in jobs:
        if j.get("enabled", True):
            label = re.sub(r"[^\w .:-]", "", j["name"])[:60]
            lines.append(f"# {label}")
            lines.append(f"{j['schedule']} root {runner} --cron-run {j['id']} >/dev/null 2>&1")
    return "\n".join(lines) + "\n"


def _cron_save(jobs):
    """Persist jobs and regenerate the cron.d file (atomically, root-owned 0644 as cron requires)."""
    _write_json_atomic(DATA_DIR / "cron.json", {"jobs": jobs})
    target = CRON_D_DIR / CRON_FILE_NAME
    if not any(j.get("enabled", True) for j in jobs):
        target.unlink(missing_ok=True)
        return
    if not CRON_D_DIR.is_dir():
        raise RuntimeError(f"{CRON_D_DIR} does not exist - install cron first (apt install cron).")
    tmp = CRON_D_DIR / f".{CRON_FILE_NAME}.tmp"
    tmp.write_text(_cron_render(jobs), encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, target)


def _cron_parse_line(line, with_user):
    """Split a crontab line into (schedule, user, command); None for env lines/garbage."""
    s = line.strip()
    if not s or s.startswith("#"):
        return None
    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", s):
        return None
    parts = s.split()
    if parts[0].startswith("@"):
        sched, rest = parts[0], parts[1:]
    else:
        sched, rest = " ".join(parts[:5]), parts[5:]
    if with_user:
        if len(rest) < 2:
            return None
        user, rest = rest[0], rest[1:]
    else:
        user = "root"
        if not rest:
            return None
    try:
        _cron_parse(sched)
    except ValueError:
        return None
    return sched, user, " ".join(rest)


def _cron_entry(sched, user, cmd, source, **extra):
    nxt = _cron_next(sched, count=1)
    return {"schedule": sched, "describe": _cron_describe(sched), "user": user,
            "command": redact_secrets(cmd)[:500], "source": source, "next": nxt[0] if nxt else None, **extra}


async def _crontab_read():
    rc, out, err = await run_cmd([CRONTAB_BIN, "-l"], timeout=10)
    if rc != 0:
        if "no crontab" in (err or "").lower():
            return ""
        raise RuntimeError((err or out or "crontab -l failed").strip()[:300])
    return out


async def _crontab_write(text):
    proc = await asyncio.create_subprocess_exec(CRONTAB_BIN, "-", stdin=asyncio.subprocess.PIPE,
                                                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    out, err = await asyncio.wait_for(proc.communicate(text.encode("utf-8")), timeout=15)
    if proc.returncode != 0:
        raise RuntimeError((err or out).decode("utf-8", "replace").strip()[:300] or "crontab rejected the change")


def _crontab_entries(text):
    out = []
    for i, raw in enumerate(text.splitlines()):
        paused = raw.startswith(_CRON_OFF_MARK)
        body = raw[len(_CRON_OFF_MARK):] if paused else raw
        parsed = _cron_parse_line(body, with_user=False)
        if not parsed:
            continue
        eid = hashlib.sha256(body.encode("utf-8")).hexdigest()[:12]
        e = _cron_entry(parsed[0], "root", parsed[2], "root crontab", id=eid, line=i, enabled=not paused)
        if paused:
            e["next"] = None
        out.append(e)
    return out


def _cron_system_entries():
    out = []
    files = [SYSTEM_CRONTAB] if SYSTEM_CRONTAB.is_file() else []
    try:
        files += sorted(p for p in CRON_D_DIR.iterdir()
                        if p.is_file() and p.name != CRON_FILE_NAME and re.match(r"^[A-Za-z0-9_-]+$", p.name))
    except OSError:
        pass
    for fpath in files[:60]:
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")[:65536]
        except OSError:
            continue
        for raw in text.splitlines():
            parsed = _cron_parse_line(raw, with_user=True)
            if parsed:
                out.append(_cron_entry(parsed[0], parsed[1], parsed[2], str(fpath)))
    periodic = []
    for period in ("hourly", "daily", "weekly", "monthly"):
        d = CRON_PERIODIC_ROOT / f"cron.{period}"
        try:
            names = sorted(p.name for p in d.iterdir() if p.is_file() and not p.name.startswith(".") and p.name != "placeholder")
        except OSError:
            continue
        periodic.append({"period": period, "dir": str(d), "scripts": names[:100]})
    return out, periodic


async def _systemd_timers():
    rc, out, _ = await run_cmd(["systemctl", "list-timers", "--all", "--no-pager", "--output=json"], timeout=10)
    if rc != 0:
        return []
    try:
        rows = json.loads(out or "[]")
    except ValueError:
        return []
    timers = []
    for r in rows if isinstance(rows, list) else []:
        def ts(v):
            try:
                return int(v) / 1e6 if v else None
            except (TypeError, ValueError):
                return None
        timers.append({"unit": str(r.get("unit", "")), "activates": str(r.get("activates", "")),
                       "next": ts(r.get("next")), "last": ts(r.get("last"))})
    return timers[:200]


def _cron_job_view(job):
    runs = _cron_runs(job["id"], limit=20)
    nxt = _cron_next(job["schedule"], count=3) if job.get("enabled", True) else []
    return {**job, "describe": _cron_describe(job["schedule"]), "next": nxt, "runs": runs,
            "last": runs[0] if runs else None,
            "running": (DATA_DIR / "cron-runs" / f"{job['id']}.running").exists()}


async def cron_list(request):
    jobs = _cron_cfg()["jobs"]
    result = {"jobs": [_cron_job_view(j) for j in jobs], "cron_dir": str(CRON_D_DIR / CRON_FILE_NAME),
              "cron_installed": CRON_D_DIR.is_dir(), "now": time.time(), "tz": time.strftime("%Z")}
    rc, _, _ = await run_cmd(["/bin/sh", "-c", CRON_ACTIVE_CMD], timeout=10)
    result["cron_active"] = rc == 0
    try:
        result["crontab"] = _crontab_entries(await _crontab_read())
    except (RuntimeError, OSError) as err:
        result["crontab"], result["crontab_error"] = [], str(err)
    loop = asyncio.get_running_loop()
    result["system"], result["periodic"] = await loop.run_in_executor(None, _cron_system_entries)
    result["timers"] = await _systemd_timers()
    return web.json_response(result)


async def cron_preview(request):
    data = await read_json(request)
    expr = str(data.get("schedule") or "")
    try:
        _cron_parse(expr)
    except ValueError as err:
        return web.json_response({"ok": False, "error": str(err)})
    return web.json_response({"ok": True, "describe": _cron_describe(expr), "next": _cron_next(expr, count=5)})


def _cron_validate(data, existing=None):
    job = dict(existing or {})
    name = " ".join(str(data.get("name", job.get("name", ""))).split())[:60]
    if not name:
        raise ValueError("Give the task a name.")
    sched = " ".join(str(data.get("schedule", job.get("schedule", ""))).split())
    _cron_parse(sched)
    if sched.lower() in _CRON_MACROS:
        sched = _CRON_MACROS[sched.lower()]
    cmd = str(data.get("command", job.get("command", ""))).strip()
    if not cmd or len(cmd) > 4000 or "\x00" in cmd:
        raise ValueError("Command: 1-4000 characters.")
    user = str(data.get("user", job.get("user", "root"))).strip() or "root"
    try:
        pwd.getpwnam(user)
    except KeyError:
        raise ValueError(f"There is no user called {user} on this server.") from None
    cwd = str(data.get("cwd", job.get("cwd", "")) or "").strip()
    if cwd and (not cwd.startswith("/") or not Path(cwd).is_dir()):
        raise ValueError("Working folder must be an existing absolute path.")
    try:
        timeout = int(data.get("timeout", job.get("timeout", 3600)))
    except (TypeError, ValueError):
        raise ValueError("Timeout must be a number of seconds.") from None
    if not 5 <= timeout <= 6 * 3600:
        raise ValueError("Timeout: 5 seconds to 6 hours.")
    job.update({"name": name, "schedule": sched, "command": cmd, "user": user, "cwd": cwd, "timeout": timeout,
                "enabled": bool(data.get("enabled", job.get("enabled", True))),
                "alert": bool(data.get("alert", job.get("alert", True)))})
    return job


async def cron_create(request):
    data = await read_json(request)
    jobs = _cron_cfg()["jobs"]
    if len(jobs) >= _CRON_MAX_JOBS:
        return json_error(400, f"At most {_CRON_MAX_JOBS} tasks.")
    try:
        job = _cron_validate(data)
    except ValueError as err:
        return json_error(400, str(err))
    job["id"] = secrets.token_hex(5)
    job["created"] = time.time()
    try:
        _cron_save(jobs + [job])
    except (RuntimeError, OSError) as err:
        return json_error(503, str(err))
    return web.json_response({"job": _cron_job_view(job)})


async def cron_update(request):
    jid = request.match_info["jid"]
    data = await read_json(request)
    jobs = _cron_cfg()["jobs"]
    idx = next((i for i, j in enumerate(jobs) if j["id"] == jid), None)
    if idx is None:
        return json_error(404, "No such task.")
    try:
        jobs[idx] = _cron_validate(data, jobs[idx])
    except ValueError as err:
        return json_error(400, str(err))
    try:
        _cron_save(jobs)
    except (RuntimeError, OSError) as err:
        return json_error(503, str(err))
    return web.json_response({"job": _cron_job_view(jobs[idx])})


async def cron_delete(request):
    jid = request.match_info["jid"]
    jobs = _cron_cfg()["jobs"]
    left = [j for j in jobs if j["id"] != jid]
    if len(left) == len(jobs):
        return json_error(404, "No such task.")
    try:
        _cron_save(left)
    except (RuntimeError, OSError) as err:
        return json_error(503, str(err))
    _cron_runs_path(jid).unlink(missing_ok=True)
    return web.json_response({"ok": True})


async def cron_run_now(request):
    jid = request.match_info["jid"]
    if not any(j["id"] == jid for j in _cron_cfg()["jobs"]):
        return json_error(404, "No such task.")
    proc = await asyncio.create_subprocess_exec(
        sys.executable, str(Path(__file__).resolve()), "--cron-run", jid, "--cron-trigger", "manual",
        stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
        start_new_session=True)
    if request.query.get("wait") == "1":
        try:
            await asyncio.wait_for(proc.wait(), timeout=120)
        except asyncio.TimeoutError:
            return web.json_response({"started": True, "finished": False}, status=202)
        runs = _cron_runs(jid, limit=1)
        return web.json_response({"started": True, "finished": True, "run": runs[0] if runs else None})
    asyncio.get_running_loop().create_task(proc.wait())
    return web.json_response({"started": True}, status=202)


async def cron_crontab_toggle(request):
    data = await read_json(request)
    eid = str(data.get("id") or "")
    enable = bool(data.get("enabled"))
    try:
        text = await _crontab_read()
    except (RuntimeError, OSError) as err:
        return json_error(503, str(err))
    lines = text.splitlines()
    hit = None
    for i, raw in enumerate(lines):
        paused = raw.startswith(_CRON_OFF_MARK)
        body = raw[len(_CRON_OFF_MARK):] if paused else raw
        if _cron_parse_line(body, with_user=False) and hashlib.sha256(body.encode("utf-8")).hexdigest()[:12] == eid:
            hit = (i, body, paused)
            break
    if hit is None:
        return json_error(404, "That crontab line changed or no longer exists - reload the list.")
    i, body, paused = hit
    if paused == (not enable):
        return web.json_response({"ok": True, "changed": False})
    bdir = DATA_DIR / "cron-backups"
    bdir.mkdir(parents=True, exist_ok=True)
    bfile = bdir / f"crontab-root-{time.strftime('%Y%m%d-%H%M%S')}.txt"
    bfile.write_text(text, encoding="utf-8")
    os.chmod(bfile, 0o600)
    for old in sorted(bdir.glob("crontab-root-*.txt"))[:-20]:
        old.unlink(missing_ok=True)
    lines[i] = body if enable else _CRON_OFF_MARK + body
    try:
        await _crontab_write("\n".join(lines) + "\n")
    except (RuntimeError, OSError, asyncio.TimeoutError) as err:
        return json_error(500, f"crontab refused the change: {err}")
    return web.json_response({"ok": True, "changed": True, "backup": str(bfile)})


async def _cron_watch_loop():
    """Raise an alert for a scheduled-task failure that happened since the agent last looked."""
    for j in _cron_cfg()["jobs"]:
        last = _cron_runs(j["id"], limit=1)
        _cron_watch["seen"][j["id"]] = last[0].get("start", 0) if last else 0
    while True:
        await asyncio.sleep(CRON_WATCH_SECONDS)
        try:
            for j in _cron_cfg()["jobs"]:
                seen = _cron_watch["seen"].get(j["id"], 0)
                fresh = [r for r in _cron_runs(j["id"], limit=10) if r.get("start", 0) > seen]
                if not fresh:
                    continue
                _cron_watch["seen"][j["id"]] = max(r.get("start", 0) for r in fresh)
                failed = [r for r in fresh if r.get("status") in ("failed", "timeout")]
                if failed and j.get("alert", True):
                    r = failed[0]
                    why = "timed out" if r["status"] == "timeout" else f"exited with code {r.get('exit')}"
                    _mon_event(f"cron-{j['id']}", "warning", f"Scheduled task failed: {j['name']}",
                               f"{j['name']} {why} after {r.get('duration', 0):.0f}s.", r.get("output", "")[-1500:])
        except asyncio.CancelledError:
            raise
        except Exception as err:  # noqa: BLE001
            log(f"cron watch error: {type(err).__name__}: {err}")


def _cron_run_once(jid, trigger="cron"):
    """--cron-run entrypoint (called by cron or 'Run now'): run one task, record the result, return exit code."""
    import fcntl
    job = next((j for j in _cron_cfg()["jobs"] if j["id"] == jid), None)
    if job is None or (trigger == "cron" and not job.get("enabled", True)):
        return 0
    rdir = DATA_DIR / "cron-runs"
    rdir.mkdir(parents=True, exist_ok=True)
    os.chmod(rdir, 0o700)
    start = time.time()
    rec = {"start": round(start, 3), "trigger": trigger}
    lock_fh = open(rdir / f"{jid}.lock", "w")
    try:
        fcntl.flock(lock_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        rec.update({"status": "skipped", "exit": None, "duration": 0,
                    "output": "Skipped: the previous run was still going."})
        _cron_record(jid, rec)
        return 0
    marker = rdir / f"{jid}.running"
    marker.write_text(str(os.getpid()))
    out_path = rdir / f"{jid}.out"
    try:
        pw = pwd.getpwnam(job.get("user") or "root")
        env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME": pw.pw_dir,
               "SHELL": "/bin/sh", "LANG": os.environ.get("LANG", "C.UTF-8"), "USER": pw.pw_name,
               "LOGNAME": pw.pw_name, "MYSERVERS_TASK": job["name"]}

        def _drop():
            if pw.pw_uid != os.getuid():
                os.setgid(pw.pw_gid)
                os.initgroups(pw.pw_name, pw.pw_gid)
                os.setuid(pw.pw_uid)

        cwd = job.get("cwd") or pw.pw_dir or "/"
        if not Path(cwd).is_dir():
            cwd = "/"
        with open(out_path, "wb") as fh:
            proc = subprocess.Popen(["/bin/sh", "-c", job["command"]], stdin=subprocess.DEVNULL, stdout=fh,
                                    stderr=subprocess.STDOUT, cwd=cwd, env=env, start_new_session=True,
                                    preexec_fn=_drop)
            try:
                code = proc.wait(timeout=int(job.get("timeout") or 3600))
                status = "ok" if code == 0 else "failed"
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                proc.wait()
                code, status = None, "timeout"
        size = out_path.stat().st_size
        with open(out_path, "rb") as fh:
            fh.seek(max(0, size - _CRON_OUT_MAX))
            tail = fh.read().decode("utf-8", "replace")
        if size > _CRON_OUT_MAX:
            tail = f"[... {size - _CRON_OUT_MAX} earlier bytes not kept ...]\n" + tail
        rec.update({"status": status, "exit": code, "duration": round(time.time() - start, 2),
                    "output": redact_secrets(tail)})
    except Exception as err:  # noqa: BLE001
        rec.update({"status": "failed", "exit": None, "duration": round(time.time() - start, 2),
                    "output": f"Could not start: {type(err).__name__}: {err}"})
    finally:
        out_path.unlink(missing_ok=True)
        marker.unlink(missing_ok=True)
    _cron_record(jid, rec)
    lock_fh.close()
    return 0


def _cron_record(jid, rec):
    path = _cron_runs_path(jid)
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()[-(_CRON_RUNS_KEEP - 1):]
    except OSError:
        lines = []
    lines.append(json.dumps(rec))
    tmp = path.with_suffix(".tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


# --------------------------------------------------------------------------- Phase 4: AI parity & guardrails
# Pattern matching below is a speed bump, not a sandbox: a full AI key is
# trusted with root by the owner's choice. Protected operations and high-risk
# patterns require X-Hub-AI-Approved: 1 (set by the hub ONLY after owner Allow),
# and hard-blocked operations are refused even if approved.

_AI_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
_AI_RM_TARGET_DIRS = ("/", "/etc", "/usr", "/var", "/opt", "/root", "/home")
_AI_CMD_RULES = (
    (re.compile(r"\bmkfs(?:\.[A-Za-z0-9_]+)?\b"), "High-risk command: filesystem format (mkfs)"),
    (re.compile(r"\bdd\b[^\n;|&]*\bof=/dev/"), "High-risk command: raw device write (dd of=/dev/...)"),
    (re.compile(r"\b(?:shutdown|reboot|poweroff|halt)\b"), "High-risk command: system shutdown/reboot"),
    (re.compile(r"\bufw\s+(?:disable|reset)\b"), "High-risk command: firewall disable/reset (ufw)"),
    (re.compile(r"\biptables\b[^\n;|&]*\s-F(?:\s|$|[;|&])"), "High-risk command: flush firewall rules (iptables -F)"),
    (re.compile(r"\buserdel\b"), "High-risk command: delete user (userdel)"),
    (re.compile(r"\bpasswd\b"), "High-risk command: change password (passwd)"),
    (re.compile(r"\b(?:chmod|chown)\b[^\n;|&]*(?:\s-[A-Za-z]*R|\s--recursive)\b[^\n;|&]*\s+/(?:\s|$|[;|&])"),
     "High-risk command: recursive chmod/chown on /"),
    (re.compile(r"authorized_keys"), "High-risk command: touches SSH authorized_keys"),
    (re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|da|z|k|a)?sh\b"),
     "High-risk command: piping remote script to shell"),
)


def is_ai_approved(request):
    return (
        request.headers.get("X-Hub-Internal-RPC") == "1"
        and request.headers.get("X-Hub-AI-Approved") == "1"
    )


def _ai_expand_path(raw, home=None):
    base_home = home or Path.home().as_posix() or "/root"
    s = str(raw or "").strip() or "~"
    if s == "~":
        s = base_home
    elif s.startswith("~/"):
        s = os.path.join(base_home, s[2:])
    return os.path.normpath(os.path.abspath(s))


def _match_any_prefix(candidate, prefixes):
    for p in prefixes:
        norm_p = p.rstrip("/") or "/"
        if candidate == norm_p or (norm_p != "/" and candidate.startswith(norm_p + "/")):
            return norm_p
    return None


def is_ai_protected_write_path(target_path):
    raw = str(target_path or "").strip()
    if not raw:
        return True, "Empty path"
    for cand in path_variants(raw):
        matched = _match_any_prefix(cand, AI_PROTECTED_WRITE_PATHS)
        if matched:
            return True, f"Protected path: {matched}"
        if cand.startswith("/etc/sudoers"):
            return True, "Protected path: /etc/sudoers*"
    return False, ""


def is_ai_protected_read_path(target_path):
    raw = str(target_path or "").strip()
    if not raw:
        return True, "Empty path"
    for cand in path_variants(raw):
        if cand == "/etc/myservers" or cand.startswith("/etc/myservers/"):
            return True, "Protected secret path: /etc/myservers/*"
        if cand == "/etc/shadow" or cand == "/etc/shadow-":
            return True, "Protected secret path: /etc/shadow"
        if cand == "/root/.ssh" or cand.startswith("/root/.ssh/"):
            return True, "Protected secret path: /root/.ssh/*"
        if cand.startswith("/etc/letsencrypt/") or cand.startswith("/etc/ssl/private/"):
            base = os.path.basename(cand).lower()
            if base.endswith(".pem") or "key" in base:
                return True, f"Protected private key: {cand}"
        base = os.path.basename(cand)
        if base == ".env" or base.startswith(".env.") or base.endswith(".env"):
            return True, f"Protected .env file: {base}"
        reason = _ai_secret_read_reason(cand, base)
        if reason:
            return True, reason
    return False, ""


_AI_SECRET_PREFIXES = (
    "/var/lib/myservers", "/var/lib/docker/volumes", "/var/lib/docker/containers", "/etc/gshadow",
    "/etc/sudoers", "/etc/wireguard", "/etc/openvpn", "/etc/pki", str(BACKUP_ROOT), str(APPS_DATA_DIR),
)
_AI_SECRET_DIR_PARTS = (".ssh", ".gnupg", ".aws", ".azure", ".kube", ".password-store", ".vault-token")
_AI_SECRET_NAMES = (
    ".git-credentials", ".netrc", ".pgpass", ".my.cnf", ".npmrc", ".pypirc", "credentials", "credentials.json",
    "dump.pm2", "dump.pm2.bak", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "authorized_keys",
    "secrets.json", "secrets.yml", "secrets.yaml", "master.key", "wp-config.php", "hub.db", "vapid_private.pem",
)
_AI_SECRET_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".ovpn", ".kdbx", ".gpg", ".asc")


def _ai_secret_read_reason(cand, base):
    """Extra secret locations an AI must not read without the owner's approval."""
    if re.match(r"^/proc/(\d+|self|thread-self)/(environ|cmdline|mem|maps|auxv|task/)", cand):
        return "Protected: process environment/memory (can contain API keys)"
    if cand.startswith("/etc/ssh/ssh_host_") and not cand.endswith(".pub"):
        return "Protected: SSH host private key"
    matched = _match_any_prefix(cand, _AI_SECRET_PREFIXES)
    if matched:
        return f"Protected secret path: {matched}/*"
    parts = cand.split("/")
    if any(p in _AI_SECRET_DIR_PARTS for p in parts[:-1]) or base in _AI_SECRET_DIR_PARTS:
        return "Protected secret folder (keys / cloud credentials)"
    if "/.docker/" in cand and base == "config.json":
        return "Protected: Docker registry credentials"
    if "/.pm2/" in cand and base.startswith("dump"):
        return "Protected: saved PM2 app environments"
    if base in _AI_SECRET_NAMES or base.lower().endswith(_AI_SECRET_SUFFIXES):
        return f"Protected secret file: {base}"
    return ""


def is_ai_hard_blocked_delete(target_path):
    raw = str(target_path or "").strip()
    if not raw:
        return True, "Empty path"
    for cand in path_variants(raw):
        if cand in ("/etc/myservers", "/etc/myservers/hub.json"):
            return True, f"Hard-blocked: deleting {cand} is refused"
        if cand in (
            "/", "/etc", "/usr", "/bin", "/sbin", "/boot", "/proc", "/sys",
            "/dev", "/var", "/var/lib", "/var/lib/docker", "/root",
        ):
            return True, f"Hard-blocked: deleting system directory {cand} is refused"
        if _matches_lib_path(cand, include_subtree=False):
            return True, f"Hard-blocked: deleting system directory {cand} is refused"
        if cand.startswith(("/proc/", "/sys/", "/dev/", "/var/lib/docker/")):
            return True, f"Hard-blocked: deleting virtual/docker system path {cand} is refused"
    return False, ""


def is_ai_hard_blocked_write(target_path):
    raw = str(target_path or "").strip()
    if not raw:
        return True, "Empty path"
    for cand in path_variants(raw):
        if cand in ("/", "/proc", "/sys", "/dev") or cand.startswith(("/proc/", "/sys/", "/dev/")):
            return True, f"Hard-blocked: writing virtual/root path {cand} is refused"
    return False, ""


def _rm_has_rf_flags(tokens):
    has_r = False
    has_f = False
    targets = []
    after_dd = False
    for tok in tokens:
        if not after_dd and tok == "--":
            after_dd = True
            continue
        if not after_dd and tok.startswith("--"):
            if tok == "--recursive":
                has_r = True
            elif tok == "--force":
                has_f = True
            continue
        if not after_dd and tok.startswith("-") and len(tok) > 1:
            if "r" in tok or "R" in tok:
                has_r = True
            if "f" in tok:
                has_f = True
            continue
        targets.append(tok)
    return has_r and has_f, targets


def _split_shell_segments(text):
    return [seg.strip() for seg in re.split(r"[;\n|&]+", str(text or "")) if seg.strip()]


def _tokenize_lenient(segment):
    try:
        return shlex.split(segment, comments=False)
    except ValueError:
        return segment.split()


async def classify_command_text_host(text):
    """Classify a shell command or stdin text into hard_blocked / protected / normal."""
    raw = str(text or "")
    # 1. Hard blocks (refused even if owner approves)
    if re.search(r"(?:^|[;&|\n]\s*|sudo\s+)kill(?:\s+-[A-Za-z0-9]+)*\s+1(?=$|[;\s|&\n])", raw):
        return {"hard_blocked": True, "protected": True, "reason": "Hard-blocked: killing PID 1 is refused."}

    for seg in _split_shell_segments(raw):
        toks = _tokenize_lenient(seg)
        if not toks:
            continue
        idx = 1 if toks[0] == "sudo" and len(toks) > 1 else 0
        cmd = os.path.basename(toks[idx])
        rest = toks[idx + 1:]

        if cmd == "rm":
            is_rf, targets = _rm_has_rf_flags(rest)
            if is_rf:
                for t in targets:
                    norm_t = t.rstrip("/") or "/"
                    if t in ("/", "/*", "//", "//*") or norm_t == "/":
                        return {"hard_blocked": True, "protected": True,
                                "reason": "Hard-blocked: rm -rf / or /* is refused."}
                    if norm_t == "/etc/myservers" or t.startswith("/etc/myservers/"):
                        return {"hard_blocked": True, "protected": True,
                                "reason": "Hard-blocked: deleting /etc/myservers is refused."}
        if cmd in ("rmdir", "unlink"):
            for t in rest:
                if not t.startswith("-") and (t.rstrip("/") == "/etc/myservers" or t.startswith("/etc/myservers/")):
                    return {"hard_blocked": True, "protected": True,
                            "reason": "Hard-blocked: deleting /etc/myservers is refused."}

        if cmd == "systemctl":
            non_flags = [t for t in rest if not t.startswith("-")]
            if len(non_flags) >= 2 and non_flags[0] in ("stop", "disable", "mask", "kill", "restart"):
                verb = non_flags[0]
                for unit_arg in non_flags[1:]:
                    real_u = await canonical_unit(unit_arg)
                    if verb in ("stop", "disable", "mask") and (is_self_unit(unit_arg) or is_self_unit(real_u)):
                        return {"hard_blocked": True, "protected": True,
                                "reason": "Hard-blocked: cannot stop/disable/mask myservers-host."}

    # 2. Protected / high-risk patterns (require explicit owner Allow)
    # Also scan nested subcommands/wrappers (e.g. bash -c, env, nice, echo) so the
    # text-level speed bump catches high-risk patterns anywhere in the command text.
    if re.search(
        r"\brm\b[^\n;|&]*(?:\s-[A-Za-z]*[rR][A-Za-z]*f|\s-[A-Za-z]*f[A-Za-z]*[rR]"
        r"|\s--recursive[^\n;|&]*--force|\s--force[^\n;|&]*--recursive)[^\n;|&]*"
        r"\s+(?:/|/(?:etc|usr|var|opt|root|home))(?:/\*?)?(?=$|[\s;|&'\"])",
        raw,
    ):
        return {"hard_blocked": False, "protected": True,
                "reason": "High-risk command: rm -rf on a system directory"}

    for seg in _split_shell_segments(raw):
        toks = _tokenize_lenient(seg)
        if not toks:
            continue
        for i, tok in enumerate(toks):
            cmd = os.path.basename(tok)
            rest = toks[i + 1:]

            if cmd == "rm":
                is_rf, targets = _rm_has_rf_flags(rest)
                if is_rf:
                    for t in targets:
                        clean_t = t[:-2] if t.endswith("/*") else t.rstrip("/") or "/"
                        if clean_t in _AI_RM_TARGET_DIRS:
                            return {"hard_blocked": False, "protected": True,
                                    "reason": f"High-risk command: rm -rf targeting {t}"}
                        is_p, _ = is_ai_protected_write_path(clean_t)
                        if is_p:
                            return {"hard_blocked": False, "protected": True,
                                    "reason": f"High-risk command: rm -rf targeting protected path {t}"}

            if cmd == "systemctl":
                non_flags = [t for t in rest if not t.startswith("-")]
                if non_flags and non_flags[0] in ("stop", "restart", "disable", "mask", "kill"):
                    verb = non_flags[0]
                    for unit_arg in non_flags[1:]:
                        real_u = await canonical_unit(unit_arg)
                        if is_protected_unit(unit_arg) or is_protected_unit(real_u):
                            return {"hard_blocked": False, "protected": True,
                                    "reason": f"High-risk command: systemctl {verb} on protected unit {real_u}"}

            if cmd == "docker":
                non_flags = [t for t in rest if not t.startswith("-")]
                if non_flags and non_flags[0] in ("rm", "stop", "kill", "restart", "pause"):
                    verb = non_flags[0]
                    for cname in non_flags[1:]:
                        real_c = await canonical_container(cname)
                        if cname in PROTECTED_CONTAINERS or real_c in PROTECTED_CONTAINERS:
                            return {"hard_blocked": False, "protected": True,
                                    "reason": f"High-risk command: docker {verb} on protected container {real_c}"}

    for pat, reason in _AI_CMD_RULES:
        if pat.search(raw):
            return {"hard_blocked": False, "protected": True, "reason": reason}

    return {"hard_blocked": False, "protected": False, "reason": ""}


def _write_json_atomic(path_obj, payload):
    path_obj.parent.mkdir(parents=True, exist_ok=True)
    tmp = path_obj.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload))
    os.chmod(tmp, 0o600)
    tmp.replace(path_obj)


def _read_json_safe(path_obj):
    try:
        data = json.loads(Path(path_obj).read_text())
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _clip_ai_output(text):
    if len(text) <= AI_OUTPUT_LIMIT:
        return text
    half = AI_OUTPUT_LIMIT // 2
    cut = len(text) - AI_OUTPUT_LIMIT
    return f"{text[:half]}\n\n... [{cut} characters cut] ...\n\n{text[-half:]}"


def _job_paths(job_id):
    return {
        "meta": JOBS_DIR / f"{job_id}.json",
        "log": JOBS_DIR / f"{job_id}.log",
        "out": JOBS_DIR / f"{job_id}.out",
        "err": JOBS_DIR / f"{job_id}.err",
        "in": JOBS_DIR / f"{job_id}.in",
        "cmd": JOBS_DIR / f"{job_id}.cmd.sh",
    }


def _session_paths(session_id):
    return {
        "meta": AI_SESSIONS_DIR / f"{session_id}.json",
        "cwd": AI_SESSIONS_DIR / f"{session_id}.cwd",
        "env": AI_SESSIONS_DIR / f"{session_id}.env",
    }


def _prune_expired_ai_sessions():
    if not AI_SESSIONS_DIR.is_dir():
        return []
    cutoff = time.time() - AI_SESSION_IDLE_SECONDS
    active = []
    for p in AI_SESSIONS_DIR.glob("*.json"):
        data = _read_json_safe(p)
        if not data:
            p.unlink(missing_ok=True)
            continue
        if float(data.get("last_used") or data.get("created") or 0) < cutoff:
            sid = data.get("id") or p.stem
            sp = _session_paths(sid)
            for f in sp.values():
                f.unlink(missing_ok=True)
        else:
            active.append(data)
    return active


def _prune_old_jobs():
    if not JOBS_DIR.is_dir():
        return
    cutoff = time.time() - JOB_TTL_SECONDS
    finished = []
    total_bytes = 0
    known_names = set()
    for p in JOBS_DIR.glob("*.json"):
        data = _read_json_safe(p)
        if not data:
            try:
                if p.stat().st_mtime < cutoff:
                    p.unlink(missing_ok=True)
            except OSError:
                pass
            continue
        jid = data.get("id") or p.stem
        paths = _job_paths(jid)
        job_size = 0
        for fp in paths.values():
            known_names.add(fp.name)
            try:
                if fp.exists():
                    job_size += fp.stat().st_size
            except OSError:
                pass
        if data.get("status") != "running":
            fin = float(data.get("finished_at") or data.get("started_at") or 0)
            if fin < cutoff:
                for fp in paths.values():
                    fp.unlink(missing_ok=True)
            else:
                finished.append((fin, job_size, paths))
                total_bytes += job_size
        else:
            total_bytes += job_size
    # Enforce total JOBS_DIR size cap on finished jobs (oldest first).
    if total_bytes > JOBS_DIR_MAX_BYTES and finished:
        finished.sort(key=lambda item: item[0])
        for _, jsize, paths in finished:
            if total_bytes <= JOBS_DIR_MAX_BYTES:
                break
            for fp in paths.values():
                fp.unlink(missing_ok=True)
            total_bytes = max(0, total_bytes - jsize)
    # Remove orphaned job files older than TTL.
    try:
        for entry in JOBS_DIR.iterdir():
            if entry.name not in known_names and entry.is_file():
                try:
                    if entry.stat().st_mtime < cutoff:
                        entry.unlink(missing_ok=True)
                except OSError:
                    pass
    except OSError:
        pass


def _rotate_agent_logs():
    if not DATA_DIR.is_dir():
        return
    for p in DATA_DIR.glob("*.log"):
        if not p.is_file():
            continue
        try:
            if p.stat().st_size <= DATA_LOG_MAX_BYTES:
                continue
            for idx in range(DATA_LOG_KEEP, 1, -1):
                src = p.with_name(f"{p.name}.{idx - 1}")
                dst = p.with_name(f"{p.name}.{idx}")
                if src.is_file():
                    os.replace(src, dst)
            bak1 = p.with_name(f"{p.name}.1")
            if p.name == "agent.log":
                # Copy + truncate in place so open O_APPEND fds keep writing cleanly.
                shutil.copy2(p, bak1)
                os.chmod(bak1, 0o600)
                os.truncate(p, 0)
            else:
                os.replace(p, bak1)
                os.chmod(bak1, 0o600)
        except OSError:
            pass


def _pid_alive(pid):
    if not pid or pid <= 0:
        return False
    try:
        os.kill(int(pid), 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _refresh_job_status(meta):
    if not meta or meta.get("status") != "running":
        return meta
    pid = meta.get("pid")
    if pid and not _pid_alive(pid):
        # Runner exited unexpectedly (e.g. external SIGKILL); re-read in case it just updated.
        latest = _read_json_safe(_job_paths(meta["id"])["meta"])
        if latest and latest.get("status") != "running":
            return latest
        meta["status"] = "finished"
        meta["finished_at"] = meta.get("finished_at") or time.time()
        if meta.get("exit_code") is None:
            meta["exit_code"] = -1
        _write_json_atomic(_job_paths(meta["id"])["meta"], meta)
    return meta


def _format_head_tail_bytes(head_buf, tail_buf, total_bytes):
    if total_bytes <= len(head_buf):
        return bytes(head_buf).decode("utf-8", "replace")
    full = bytes(head_buf)
    if total_bytes <= AI_OUTPUT_LIMIT:
        return (full + bytes(tail_buf)).decode("utf-8", "replace") if total_bytes == len(head_buf) + len(tail_buf) else _clip_ai_output(
            (bytes(head_buf) + bytes(tail_buf)).decode("utf-8", "replace")
        )
    head_txt = bytes(head_buf[:AI_OUTPUT_LIMIT // 2]).decode("utf-8", "replace")
    tail_txt = bytes(tail_buf[-(AI_OUTPUT_LIMIT // 2):]).decode("utf-8", "replace")
    cut = max(0, total_bytes - len(head_buf[:AI_OUTPUT_LIMIT // 2]) - len(tail_buf[-(AI_OUTPUT_LIMIT // 2):]))
    return f"{head_txt}\n\n... [{cut} bytes cut] ...\n\n{tail_txt}"


async def _run_job_runner_async(job_id):
    paths = _job_paths(job_id)
    meta = _read_json_safe(paths["meta"])
    if not meta:
        return 1

    pw = pwd.getpwnam(meta["user"])
    timeout_s = max(1, min(int(meta.get("timeout_seconds") or 600), 86400))
    session_id = meta.get("session_id")
    cwd = meta.get("cwd") or pw.pw_dir or "/"
    if not os.path.isdir(cwd):
        cwd = "/"

    env = user_env(pw)
    if session_id:
        sp = _session_paths(session_id)
        if sp["cwd"].is_file():
            try:
                saved_cwd = sp["cwd"].read_text().strip()
                if saved_cwd and os.path.isdir(saved_cwd):
                    cwd = saved_cwd
            except OSError:
                pass
        env["__MS_CWD"] = cwd
        env["__MS_CWD_OUT"] = str(sp["cwd"])
        env["__MS_ENV"] = str(sp["env"])
        env["__MS_ENV_OUT"] = str(sp["env"])
        bash_script = (
            '__ms_save_state() { local rc=$?; '
            'pwd -P > "$__MS_CWD_OUT" 2>/dev/null || pwd > "$__MS_CWD_OUT"; '
            'declare -px 2>/dev/null | grep -v "^declare -[a-zA-Z]*r" '
            '| grep -Ev "^declare -x (SHLVL|PWD|OLDPWD|_|__MS_[A-Z0-9_]+)=" > "$__MS_ENV_OUT.tmp" 2>/dev/null '
            '&& mv -f "$__MS_ENV_OUT.tmp" "$__MS_ENV_OUT" 2>/dev/null || true; '
            'return $rc; }; '
            'trap __ms_save_state EXIT; '
            'cd "$__MS_CWD" 2>/dev/null || true; '
            'if [ -f "$__MS_ENV" ]; then source "$__MS_ENV" 2>/dev/null || true; fi; '
            'source "$1"'
        )
        bash_cmd = ["bash", "-c", bash_script, "ms-session", str(paths["cmd"])]
    else:
        bash_cmd = ["bash", "-lc", f"source {shlex.quote(str(paths['cmd']))}"]

    if not paths["in"].exists():
        os.mkfifo(paths["in"], 0o600)
    in_fd = os.open(paths["in"], os.O_RDWR | os.O_NONBLOCK)

    proc = await asyncio.create_subprocess_exec(
        *bash_cmd,
        cwd=cwd,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
        start_new_session=True,
        preexec_fn=drop_privs_fn(pw) if pw.pw_uid != 0 else None,
    )
    meta["pid"] = proc.pid
    meta["pgid"] = proc.pid
    _write_json_atomic(paths["meta"], meta)

    loop = asyncio.get_running_loop()

    def on_fifo_read():
        try:
            chunk = os.read(in_fd, 65536)
        except OSError:
            return
        if chunk and proc.stdin and not proc.stdin.is_closing():
            try:
                proc.stdin.write(chunk)
            except OSError:
                pass

    loop.add_reader(in_fd, on_fifo_read)

    log_fh = open(paths["log"], "ab")
    log_size = paths["log"].stat().st_size if paths["log"].exists() else 0
    dropped_bytes = int(meta.get("dropped_bytes") or 0)
    half_limit = AI_OUTPUT_LIMIT // 2
    out_head, out_tail, out_total = bytearray(), bytearray(), 0
    err_head, err_tail, err_total = bytearray(), bytearray(), 0
    log_lock = asyncio.Lock()

    async def append_log(chunk):
        nonlocal log_fh, log_size, dropped_bytes
        async with log_lock:
            if log_size + len(chunk) > JOB_LOG_MAX_BYTES:
                log_fh.flush()
                log_fh.close()
                keep = max(4096, JOB_LOG_MAX_BYTES // 2)
                tail_data = b""
                try:
                    with open(paths["log"], "rb") as rf:
                        cur_sz = rf.seek(0, os.SEEK_END)
                        start = max(0, cur_sz - keep)
                        rf.seek(start)
                        tail_data = rf.read()
                        dropped_bytes += start
                except OSError:
                    pass
                banner = b"\n[... log truncated to stay under 50 MB cap ...]\n"
                tmp_log = paths["log"].with_suffix(".log.tmp")
                with open(tmp_log, "wb") as wf:
                    wf.write(banner)
                    wf.write(tail_data)
                    wf.write(chunk)
                os.chmod(tmp_log, 0o600)
                tmp_log.replace(paths["log"])
                log_size = len(banner) + len(tail_data) + len(chunk)
                log_fh = open(paths["log"], "ab")
                meta["dropped_bytes"] = dropped_bytes
                _write_json_atomic(paths["meta"], meta)
            else:
                log_fh.write(chunk)
                log_fh.flush()
                log_size += len(chunk)

    def track_stream(head_buf, tail_buf, total_bytes, chunk):
        if len(head_buf) < half_limit:
            need = half_limit - len(head_buf)
            head_buf.extend(chunk[:need])
        tail_buf.extend(chunk)
        if len(tail_buf) > half_limit:
            del tail_buf[:len(tail_buf) - half_limit]
        return total_bytes + len(chunk)

    async def pump(stream, is_err):
        nonlocal out_total, err_total
        while True:
            chunk = await stream.read(65536)
            if not chunk:
                break
            if is_err:
                err_total = track_stream(err_head, err_tail, err_total, chunk)
            else:
                out_total = track_stream(out_head, out_tail, out_total, chunk)
            await append_log(chunk)

    timed_out = False
    t_out = asyncio.create_task(pump(proc.stdout, False))
    t_err = asyncio.create_task(pump(proc.stderr, True))
    wait_task = asyncio.create_task(proc.wait())
    try:
        await asyncio.wait_for(asyncio.shield(wait_task), timeout=timeout_s)
    except asyncio.TimeoutError:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            await asyncio.wait_for(asyncio.shield(wait_task), timeout=2)
        except asyncio.TimeoutError:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            await wait_task

    await asyncio.gather(t_out, t_err, return_exceptions=True)
    try:
        loop.remove_reader(in_fd)
    except Exception:
        pass
    try:
        os.close(in_fd)
    except OSError:
        pass
    if proc.stdin and not proc.stdin.is_closing():
        try:
            proc.stdin.close()
        except OSError:
            pass
    log_fh.flush()
    log_fh.close()

    stdout_txt = _format_head_tail_bytes(out_head, out_tail, out_total)
    stderr_txt = _format_head_tail_bytes(err_head, err_tail, err_total)
    paths["out"].write_text(stdout_txt, encoding="utf-8")
    paths["err"].write_text(stderr_txt, encoding="utf-8")
    os.chmod(paths["out"], 0o600)
    os.chmod(paths["err"], 0o600)

    final_cwd = cwd
    if session_id:
        sp = _session_paths(session_id)
        if sp["cwd"].is_file():
            try:
                val = sp["cwd"].read_text().strip()
                if val:
                    final_cwd = val
            except OSError:
                pass
        smeta = _read_json_safe(sp["meta"])
        if smeta:
            smeta["cwd"] = final_cwd
            smeta["last_used"] = time.time()
            _write_json_atomic(sp["meta"], smeta)

    latest = _read_json_safe(paths["meta"]) or meta
    rc = proc.returncode if proc.returncode is not None else -1
    if timed_out:
        status = "timed_out"
    elif latest.get("kill_requested"):
        status = "killed"
    else:
        status = "finished"
    latest.update({
        "status": status,
        "exit_code": rc,
        "timed_out": timed_out,
        "finished_at": time.time(),
        "cwd": final_cwd,
        "dropped_bytes": dropped_bytes,
    })
    _write_json_atomic(paths["meta"], latest)
    return 0


async def _launch_ai_job(command, pw, cwd, session_id=None, timeout_seconds=600):
    JOBS_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(JOBS_DIR, 0o700)
    _prune_old_jobs()

    job_id = secrets.token_hex(6)
    unit_name = f"{JOB_UNIT_PREFIX}{job_id}"
    paths = _job_paths(job_id)
    paths["cmd"].write_text(command + "\n", encoding="utf-8")
    os.chmod(paths["cmd"], 0o600)
    paths["log"].write_bytes(b"")
    os.chmod(paths["log"], 0o600)
    os.mkfifo(paths["in"], 0o600)

    meta = {
        "id": job_id,
        "unit": f"{unit_name}.service",
        "slice": JOB_SLICE,
        "command": command,
        "session_id": session_id,
        "user": pw.pw_name,
        "cwd": cwd,
        "timeout_seconds": timeout_seconds,
        "started_at": time.time(),
        "finished_at": None,
        "status": "running",
        "exit_code": None,
        "timed_out": False,
        "pid": None,
        "pgid": None,
        "dropped_bytes": 0,
    }
    _write_json_atomic(paths["meta"], meta)

    self_script = os.path.abspath(__file__)
    if os.geteuid() == 0 and os.path.exists(SYSTEMD_RUN_BIN):
        cmd = [
            SYSTEMD_RUN_BIN,
            f"--unit={unit_name}",
            f"--slice={JOB_SLICE}",
            "--property=Nice=5",
            "--collect",
            "--quiet",
            f"--setenv=DATA_DIR={DATA_DIR}",
            f"--setenv=JOBS_DIR={JOBS_DIR}",
            f"--setenv=AI_SESSIONS_DIR={AI_SESSIONS_DIR}",
            f"--setenv=JOB_LOG_MAX_BYTES={JOB_LOG_MAX_BYTES}",
            sys.executable, "-u", self_script, "--job-runner", job_id,
        ]
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        _, err = await proc.communicate()
        if proc.returncode != 0:
            for fp in paths.values():
                fp.unlink(missing_ok=True)
            raise RuntimeError(f"systemd-run failed: {err.decode('utf-8', 'replace').strip()}")
    else:
        await asyncio.create_subprocess_exec(
            sys.executable, "-u", self_script, "--job-runner", job_id,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            start_new_session=True,
        )
    return job_id


async def _classify_ai_action(tool, args):
    """Classify an AI tool call on the host: returns {hard_blocked, protected, reason}."""
    if tool == "run_command":
        return await classify_command_text_host(args.get("command", ""))
    if tool == "command_input":
        return await classify_command_text_host(args.get("text") or args.get("input") or "")
    if tool == "read_file":
        target = _ai_expand_path(args.get("path", "~"))
        is_p, reason = is_ai_protected_read_path(target)
        return {"hard_blocked": False, "protected": is_p, "reason": reason}
    if tool == "write_file":
        target = _ai_expand_path(args.get("path", ""))
        hb, h_reason = is_ai_hard_blocked_write(target)
        if hb:
            return {"hard_blocked": True, "protected": True, "reason": h_reason}
        is_p, reason = is_ai_protected_write_path(target)
        return {"hard_blocked": False, "protected": is_p, "reason": reason}
    if tool == "manage_file":
        op = str(args.get("op") or "").strip().lower()
        target = _ai_expand_path(args.get("path", ""))
        dest_raw = str(args.get("dest") or "").strip()
        dest = _ai_expand_path(dest_raw) if dest_raw else ""
        if op == "delete":
            hb, h_reason = is_ai_hard_blocked_delete(target)
            if hb:
                return {"hard_blocked": True, "protected": True, "reason": h_reason}
        elif op in ("move", "copy", "mkdir", "chmod", "chown"):
            if op == "move":
                hb, h_reason = is_ai_hard_blocked_delete(target)
                if hb:
                    return {"hard_blocked": True, "protected": True, "reason": h_reason}
            hb, h_reason = is_ai_hard_blocked_write(dest or target)
            if hb:
                return {"hard_blocked": True, "protected": True, "reason": h_reason}
        for check_p in ([target, dest] if dest else [target]):
            is_p, reason = is_ai_protected_write_path(check_p)
            if is_p:
                return {"hard_blocked": False, "protected": True, "reason": reason}
        return {"hard_blocked": False, "protected": False, "reason": ""}
    if tool == "service_control":
        unit = str(args.get("unit") or "").strip()
        action = str(args.get("action") or "").strip().lower()
        if not unit or not UNIT_RE.fullmatch(unit):
            return {"hard_blocked": False, "protected": False, "reason": ""}
        real_unit = await canonical_unit(unit)
        if (is_self_unit(unit) or is_self_unit(real_unit)) and action in ("stop", "disable", "mask", "kill"):
            return {"hard_blocked": True, "protected": True,
                    "reason": "Hard-blocked: cannot stop or disable myservers-host."}
        if action in ("stop", "restart", "disable", "mask", "kill") and (
            is_protected_unit(unit) or is_protected_unit(real_unit)
        ):
            return {"hard_blocked": False, "protected": True,
                    "reason": f"Protected unit: {real_unit}"}
        return {"hard_blocked": False, "protected": False, "reason": ""}
    if tool == "docker_control":
        name = str(args.get("name") or "").strip()
        action = str(args.get("action") or "").strip().lower()
        if action == "rm":
            action = "remove"
        if not name or not CONTAINER_RE.fullmatch(name):
            return {"hard_blocked": False, "protected": False, "reason": ""}
        real_name = await canonical_container(name)
        if action in ("stop", "restart", "remove", "kill", "pause") and (
            name in PROTECTED_CONTAINERS or real_name in PROTECTED_CONTAINERS
        ):
            return {"hard_blocked": False, "protected": True,
                    "reason": f"Protected container: {real_name}"}
        return {"hard_blocked": False, "protected": False, "reason": ""}
    if tool == "signal_process":
        try:
            pid = int(args.get("pid"))
        except (TypeError, ValueError):
            return {"hard_blocked": False, "protected": False, "reason": ""}
        if pid == 1 or pid == os.getpid() or (os.getppid() > 1 and pid == os.getppid()):
            return {"hard_blocked": True, "protected": True,
                    "reason": "Hard-blocked: cannot signal PID 1 or host agent."}
        ppid = _read_proc_ppid(pid)
        if pid == 2 or ppid == 2:
            return {"hard_blocked": True, "protected": True,
                    "reason": "Hard-blocked: cannot signal kernel threads."}
        cmap = await _container_id_map()
        prot_target = _protected_target_for_pid(pid, cmap)
        if prot_target:
            return {"hard_blocked": False, "protected": True,
                    "reason": f"Protected process ({prot_target})"}
        return {"hard_blocked": False, "protected": False, "reason": ""}
    return {"hard_blocked": False, "protected": False, "reason": ""}


async def ai_classify(request):
    data = await read_json(request)
    tool = str(data.get("tool") or "").strip()
    args = data.get("args") if isinstance(data.get("args"), dict) else {}
    res = await _classify_ai_action(tool, args)
    if tool == "run_command" and args.get("session_id"):
        sid = str(args["session_id"]).strip()
        if _AI_ID_RE.fullmatch(sid):
            smeta = _read_json_safe(_session_paths(sid)["meta"])
            if smeta:
                res["session_user"] = smeta.get("user")
                res["session_cwd"] = smeta.get("cwd")
    return web.json_response(res)


async def ai_shell_open(request):
    data = await read_json(request)
    username = str(data.get("user") or "root").strip()
    pw = resolve_user(username)
    if pw is None:
        return json_error(400, f"Invalid or non-login user: {username}")

    AI_SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(AI_SESSIONS_DIR, 0o700)
    active = _prune_expired_ai_sessions()
    if len(active) >= AI_SESSION_MAX:
        return json_error(429, f"Maximum {AI_SESSION_MAX} active shell sessions reached.")

    raw_cwd = str(data.get("cwd") or "").strip()
    cwd = _ai_expand_path(raw_cwd, pw.pw_dir) if raw_cwd else (pw.pw_dir if os.path.isdir(pw.pw_dir) else "/")
    if not os.path.isdir(cwd):
        return json_error(404, f"Working directory does not exist: {cwd}")

    sid = secrets.token_hex(6)
    sp = _session_paths(sid)
    sp["cwd"].write_text(cwd + "\n", encoding="utf-8")
    os.chmod(sp["cwd"], 0o600)
    sp["env"].write_text("", encoding="utf-8")
    os.chmod(sp["env"], 0o600)
    now_ts = time.time()
    smeta = {
        "id": sid,
        "user": pw.pw_name,
        "cwd": cwd,
        "created": now_ts,
        "last_used": now_ts,
    }
    _write_json_atomic(sp["meta"], smeta)
    return web.json_response({
        "session_id": sid,
        "user": pw.pw_name,
        "cwd": cwd,
        "expires_in": AI_SESSION_IDLE_SECONDS,
    })


async def ai_exec(request):
    data = await read_json(request)
    command = str(data.get("command") or "")
    if not command.strip():
        return json_error(400, "Empty command.")

    verdict = await classify_command_text_host(command)
    if verdict["hard_blocked"]:
        return json_error(403, verdict["reason"], hard_blocked=True)
    if verdict["protected"] and not is_ai_approved(request):
        return json_error(403, "approval_required", protected=True, reason=verdict["reason"])

    session_id = str(data.get("session_id") or "").strip() or None
    if session_id:
        if not _AI_ID_RE.fullmatch(session_id):
            return json_error(400, "Invalid session_id.")
        _prune_expired_ai_sessions()
        sp = _session_paths(session_id)
        smeta = _read_json_safe(sp["meta"])
        if not smeta:
            return json_error(404, f"Shell session not found or expired: {session_id}")
        pw = resolve_user(smeta["user"])
        if pw is None:
            return json_error(404, "Session user no longer exists.")
        cwd = smeta.get("cwd") or pw.pw_dir or "/"
        smeta["last_used"] = time.time()
        _write_json_atomic(sp["meta"], smeta)
    else:
        pw = pwd.getpwnam("root")
        cwd = pw.pw_dir if os.path.isdir(pw.pw_dir) else "/root"

    try:
        wait_seconds = max(0, min(int(data.get("wait_seconds") if data.get("wait_seconds") is not None else 30), 110))
    except (TypeError, ValueError):
        wait_seconds = 30
    try:
        raw_to = data.get("timeout_seconds") if data.get("timeout_seconds") is not None else data.get("timeout", 600)
        timeout_seconds = max(1, min(int(raw_to), 86400))
    except (TypeError, ValueError):
        timeout_seconds = 600

    started = time.monotonic()
    job_id = await _launch_ai_job(command, pw, cwd, session_id=session_id, timeout_seconds=timeout_seconds)
    paths = _job_paths(job_id)

    deadline = started + wait_seconds
    meta = None
    while True:
        meta = _refresh_job_status(_read_json_safe(paths["meta"]))
        if meta and meta.get("status") != "running":
            elapsed = round(time.monotonic() - started, 2)
            stdout_txt = paths["out"].read_text(encoding="utf-8", errors="replace") if paths["out"].is_file() else ""
            stderr_txt = paths["err"].read_text(encoding="utf-8", errors="replace") if paths["err"].is_file() else ""
            return web.json_response({
                "job_id": job_id,
                "status": meta.get("status"),
                "exit_code": meta.get("exit_code"),
                "timed_out": bool(meta.get("timed_out")),
                "stdout": stdout_txt,
                "stderr": stderr_txt,
                "cwd": meta.get("cwd") or cwd,
                "seconds": elapsed,
            })
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        step = 0.05 if (time.monotonic() - started) < 1.0 else 0.2
        await asyncio.sleep(min(step, rem))

    output_so_far = ""
    if paths["log"].is_file():
        try:
            with open(paths["log"], "rb") as fh:
                sz = fh.seek(0, os.SEEK_END)
                if sz > 32768:
                    fh.seek(sz - 32768)
                else:
                    fh.seek(0)
                output_so_far = fh.read().decode("utf-8", "replace")
        except OSError:
            pass
    return web.json_response({
        "job_id": job_id,
        "status": "running",
        "output_so_far": output_so_far,
        "cwd": (meta or {}).get("cwd") or cwd,
        "seconds": round(time.monotonic() - started, 2),
    })


async def ai_jobs_list(request):
    _prune_old_jobs()
    JOBS_DIR.mkdir(parents=True, exist_ok=True)
    jobs = []
    for p in JOBS_DIR.glob("*.json"):
        meta = _refresh_job_status(_read_json_safe(p))
        if not meta:
            continue
        jobs.append({
            "job_id": meta.get("id"),
            "status": meta.get("status"),
            "command": (meta.get("command") or "")[:200],
            "user": meta.get("user"),
            "cwd": meta.get("cwd"),
            "session_id": meta.get("session_id"),
            "unit": meta.get("unit"),
            "started_at": meta.get("started_at"),
            "finished_at": meta.get("finished_at"),
            "exit_code": meta.get("exit_code"),
        })
    jobs.sort(key=lambda j: float(j.get("started_at") or 0), reverse=True)
    return web.json_response({"jobs": jobs[:100]})


async def ai_job_status(request):
    job_id = request.match_info["id"]
    if not _AI_ID_RE.fullmatch(job_id):
        return json_error(400, "Invalid job id.")
    paths = _job_paths(job_id)
    meta = _refresh_job_status(_read_json_safe(paths["meta"]))
    if not meta:
        return json_error(404, f"Job not found: {job_id}")
    try:
        offset = max(0, int(request.query.get("offset") or 0))
    except ValueError:
        offset = 0

    dropped = int(meta.get("dropped_bytes") or 0)
    file_size = paths["log"].stat().st_size if paths["log"].is_file() else 0
    total_bytes = dropped + file_size
    truncated = offset < dropped
    rel_offset = max(0, offset - dropped)
    new_bytes = b""
    if paths["log"].is_file() and rel_offset < file_size:
        with open(paths["log"], "rb") as fh:
            fh.seek(rel_offset)
            new_bytes = fh.read(AI_READ_MAX_BYTES)
    next_offset = dropped + rel_offset + len(new_bytes)
    elapsed = round((meta.get("finished_at") or time.time()) - float(meta.get("started_at") or time.time()), 2)
    return web.json_response({
        "job_id": job_id,
        "status": meta.get("status"),
        "exit_code": meta.get("exit_code"),
        "timed_out": bool(meta.get("timed_out")),
        "output": new_bytes.decode("utf-8", "replace"),
        "offset": offset,
        "next_offset": next_offset,
        "total_bytes": total_bytes,
        "truncated": truncated,
        "cwd": meta.get("cwd"),
        "seconds": max(0.0, elapsed),
    })


async def ai_job_input(request):
    job_id = request.match_info["id"]
    if not _AI_ID_RE.fullmatch(job_id):
        return json_error(400, "Invalid job id.")
    paths = _job_paths(job_id)
    meta = _refresh_job_status(_read_json_safe(paths["meta"]))
    if not meta:
        return json_error(404, f"Job not found: {job_id}")
    if meta.get("status") != "running":
        return json_error(409, f"Job {job_id} is already {meta.get('status')}.")

    data = await read_json(request)
    text = data.get("text") if "text" in data else data.get("input", "")
    if not isinstance(text, str):
        return json_error(400, "Input text must be a string.")
    verdict = await classify_command_text_host(text)
    if verdict["hard_blocked"]:
        return json_error(403, verdict["reason"], hard_blocked=True)
    if verdict["protected"] and not is_ai_approved(request):
        return json_error(403, "approval_required", protected=True, reason=verdict["reason"])

    if not paths["in"].exists():
        return json_error(409, "Job input pipe is unavailable.")
    payload = text.encode("utf-8")
    try:
        fd = os.open(paths["in"], os.O_WRONLY | os.O_NONBLOCK)
    except OSError as err:
        return json_error(409, f"Job is no longer accepting input ({err}).")
    try:
        written = os.write(fd, payload)
    finally:
        os.close(fd)
    return web.json_response({"ok": True, "job_id": job_id, "bytes_written": written})


async def ai_job_kill(request):
    job_id = request.match_info["id"]
    if not _AI_ID_RE.fullmatch(job_id):
        return json_error(400, "Invalid job id.")
    paths = _job_paths(job_id)
    meta = _refresh_job_status(_read_json_safe(paths["meta"]))
    if not meta:
        return json_error(404, f"Job not found: {job_id}")
    data = await read_json(request)
    sig_raw = str(data.get("signal") or "TERM").strip().upper()
    sig_num = SIGNAL_MAP.get(sig_raw)
    if sig_num is None:
        return json_error(400, "Signal must be TERM, KILL, INT, or HUP.")
    if meta.get("status") != "running":
        return web.json_response({"ok": True, "job_id": job_id, "status": meta.get("status"), "already_finished": True})

    meta["kill_requested"] = True
    _write_json_atomic(paths["meta"], meta)
    pgid = meta.get("pgid")
    if pgid and pgid > 1 and pgid != os.getpid():
        try:
            os.killpg(int(pgid), sig_num)
        except ProcessLookupError:
            pass
    unit = meta.get("unit")
    if unit and sig_num == signal.SIGKILL:
        await run_cmd(["systemctl", "kill", "-s", sig_num.name, "--", unit], timeout=5)
    return web.json_response({"ok": True, "job_id": job_id, "signal": sig_num.name})


async def ai_read(request):
    data = await read_json(request)
    raw_path = str(data.get("path") or "").strip()
    if not raw_path:
        return json_error(400, "Missing path.")
    target = _ai_expand_path(raw_path)
    is_p, reason = is_ai_protected_read_path(target)
    if is_p and not is_ai_approved(request):
        return json_error(403, "approval_required", protected=True, reason=reason)
    if not os.path.exists(target):
        return json_error(404, f"File not found: {target}")
    if not os.path.isfile(target):
        return json_error(400, f"Not a regular file: {target}")

    try:
        offset = max(0, int(data.get("offset") or 0))
    except (TypeError, ValueError):
        return json_error(400, "Invalid offset.")
    try:
        max_bytes = max(1, min(int(data.get("max_bytes") or AI_READ_MAX_BYTES), AI_READ_MAX_BYTES))
    except (TypeError, ValueError):
        max_bytes = AI_READ_MAX_BYTES
    encoding = str(data.get("encoding") or "text").strip().lower()
    if encoding not in ("text", "base64"):
        return json_error(400, "encoding must be text or base64.")

    size = os.path.getsize(target)
    try:
        with open(target, "rb") as fh:
            if offset:
                fh.seek(offset)
            raw = fh.read(max_bytes)
    except OSError as err:
        return json_error(500, f"Cannot read file: {err}")

    bytes_read = len(raw)
    eof = (offset + bytes_read) >= size
    content = base64.b64encode(raw).decode("ascii") if encoding == "base64" else raw.decode("utf-8", errors="replace")
    return web.json_response({
        "path": target,
        "size": size,
        "offset": offset,
        "bytes_read": bytes_read,
        "eof": eof,
        "truncated": not eof,
        "encoding": encoding,
        "content": content,
    })


async def ai_write(request):
    data = await read_json(request)
    raw_path = str(data.get("path") or "").strip()
    if not raw_path:
        return json_error(400, "Missing path.")
    target = _ai_expand_path(raw_path)

    hb, h_reason = is_ai_hard_blocked_write(target)
    if hb:
        return json_error(403, h_reason, hard_blocked=True)
    is_p, reason = is_ai_protected_write_path(target)
    if is_p and not is_ai_approved(request):
        return json_error(403, "approval_required", protected=True, reason=reason)

    content = data.get("content")
    if not isinstance(content, str):
        return json_error(400, "content must be a string.")
    encoding = str(data.get("encoding") or "text").strip().lower()
    if encoding not in ("text", "base64"):
        return json_error(400, "encoding must be text or base64.")
    mode = str(data.get("mode") or ("append" if data.get("append") else "overwrite")).strip().lower()
    if mode not in ("overwrite", "append", "chunk"):
        return json_error(400, "mode must be overwrite, append, or chunk.")
    try:
        offset = max(0, int(data.get("offset") or 0))
    except (TypeError, ValueError):
        return json_error(400, "Invalid offset.")

    if encoding == "base64":
        try:
            payload = base64.b64decode(content, validate=True)
        except (ValueError, TypeError) as err:
            return json_error(400, f"Invalid base64 content: {err}")
    else:
        payload = content.encode("utf-8")

    parent = os.path.dirname(target)
    try:
        os.makedirs(parent, exist_ok=True)
    except OSError as err:
        return json_error(500, f"Cannot create parent directory: {err}")

    if shutil.disk_usage(parent).free - len(payload) < MIN_FREE_BYTES:
        return json_error(507, "Refused: free disk space would drop below 3 GB guard.")

    try:
        if mode == "overwrite":
            existed = os.path.lexists(target)
            orig_stat = os.stat(target) if existed and os.path.isfile(target) else None
            _write_bytes_preserving_meta(target, payload, orig_stat)
        elif mode == "append":
            with open(target, "ab") as fh:
                fh.write(payload)
        else:  # chunk
            open_mode = "r+b" if os.path.exists(target) else "w+b"
            with open(target, open_mode) as fh:
                fh.seek(offset)
                fh.write(payload)
    except OSError as err:
        return json_error(500, f"Cannot write file: {err}")

    return web.json_response({
        "ok": True,
        "path": target,
        "size": os.path.getsize(target),
        "bytes_written": len(payload),
        "mode": mode,
    })


async def ai_list(request):
    data = await read_json(request)
    target = _ai_expand_path(data.get("path") or "~")
    if not os.path.exists(target):
        return json_error(404, f"Path does not exist: {target}")
    if not os.path.isdir(target):
        return json_error(400, f"Not a directory: {target}")

    entries = []
    try:
        with os.scandir(target) as it:
            items = sorted(it, key=lambda e: e.name)[:500]
            for entry in items:
                try:
                    st = entry.lstat() if hasattr(entry, "lstat") else entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                is_link = stat.S_ISLNK(st.st_mode)
                is_dir = stat.S_ISDIR(st.st_mode) or (is_link and os.path.isdir(entry.path))
                entries.append({
                    "name": entry.name,
                    "dir": is_dir,
                    "type": "link" if is_link else ("dir" if is_dir else "file"),
                    "size": st.st_size,
                    "mode_octal": f"{stat.S_IMODE(st.st_mode):04o}",
                    "modified": int(st.st_mtime),
                })
    except PermissionError as err:
        return json_error(403, f"Permission denied: {err}")
    except OSError as err:
        return json_error(500, f"Cannot list directory: {err}")
    return web.json_response({"path": target, "entries": entries})


async def ai_fs_manage(request):
    data = await read_json(request)
    op = str(data.get("op") or "").strip().lower()
    if op not in ("mkdir", "move", "copy", "delete", "chmod", "chown"):
        return json_error(400, "op must be mkdir, move, copy, delete, chmod, or chown.")
    raw_path = str(data.get("path") or "").strip()
    if not raw_path:
        return json_error(400, "Missing path.")
    target = _ai_expand_path(raw_path)
    raw_dest = str(data.get("dest") or "").strip()
    dest = _ai_expand_path(raw_dest) if raw_dest else ""
    recursive = bool(data.get("recursive"))
    overwrite = bool(data.get("overwrite"))

    verdict = await _classify_ai_action("manage_file", data)
    if verdict["hard_blocked"]:
        return json_error(403, verdict["reason"], hard_blocked=True)
    if verdict["protected"] and not is_ai_approved(request):
        return json_error(403, "approval_required", protected=True, reason=verdict["reason"])

    if op == "mkdir":
        if os.path.lexists(target):
            if os.path.isdir(target):
                return web.json_response({"ok": True, "op": op, "path": target, "already_existed": True})
            return json_error(409, f"Path exists and is not a directory: {target}")
        try:
            os.makedirs(target, exist_ok=True)
        except OSError as err:
            return json_error(500, f"Cannot create directory: {err}")
        return web.json_response({"ok": True, "op": op, "path": target})

    if op == "delete":
        if not os.path.lexists(target):
            return json_error(404, f"Path not found: {target}")
        try:
            if os.path.isdir(target) and not os.path.islink(target):
                if not recursive and os.listdir(target):
                    return json_error(400, "Directory is not empty; pass recursive=true to delete it.")
                shutil.rmtree(target)
            else:
                os.unlink(target)
        except OSError as err:
            return json_error(500, f"Cannot delete {target}: {err}")
        return web.json_response({"ok": True, "op": op, "path": target, "recursive": recursive})

    if op == "move":
        if not dest:
            return json_error(400, "Missing dest path for move.")
        if not os.path.lexists(target):
            return json_error(404, f"Source not found: {target}")
        if os.path.lexists(dest) and not overwrite:
            return json_error(409, f"Destination already exists: {dest}")
        try:
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            shutil.move(target, dest)
        except OSError as err:
            return json_error(500, f"Cannot move: {err}")
        return web.json_response({"ok": True, "op": op, "src": target, "dest": dest})

    if op == "copy":
        if not dest:
            return json_error(400, "Missing dest path for copy.")
        if is_virtual_fs_path(target):
            return json_error(403, f"Refused: cannot copy special path {target}.")
        if not os.path.lexists(target):
            return json_error(404, f"Source not found: {target}")
        dest_parent = os.path.dirname(dest)
        os.makedirs(dest_parent, exist_ok=True)
        src_is_dir = os.path.isdir(target) and not os.path.islink(target)
        src_real = os.path.realpath(target)
        dst_real = os.path.realpath(dest)
        dst_parent_real = os.path.realpath(dest_parent)
        if src_real == dst_real or (src_is_dir and (dst_parent_real == src_real or dst_parent_real.startswith(src_real + "/"))):
            return json_error(400, "Cannot copy a folder into itself.")
        if os.path.lexists(dest):
            if not overwrite:
                return json_error(409, f"Destination already exists: {dest}")
            if src_is_dir != (os.path.isdir(dest) and not os.path.islink(dest)):
                return json_error(400, "Cannot overwrite a folder with a file or vice versa.")
        loop = asyncio.get_running_loop()
        needed = await loop.run_in_executor(None, _estimate_copy_size, target)
        if shutil.disk_usage(dest_parent).free - needed < MIN_FREE_BYTES:
            return json_error(507, "Refused: free disk space would drop below 3 GB guard.")
        try:
            await loop.run_in_executor(None, _copy_sync, target, dest, overwrite)
        except OSError as err:
            return json_error(500, f"Cannot copy: {err}")
        return web.json_response({"ok": True, "op": op, "src": target, "dest": dest})

    if op == "chmod":
        mode_raw = str(data.get("mode") or "").strip()
        if not re.fullmatch(r"0?[0-7]{3,4}", mode_raw):
            return json_error(400, "Invalid mode (use octal like 755 or 0644).")
        mode_int = int(mode_raw, 8)
        if not os.path.lexists(target):
            return json_error(404, f"Path not found: {target}")
        if os.path.islink(target):
            return json_error(400, "Cannot chmod a symbolic link.")
        changed = 0
        try:
            os.chmod(target, mode_int)
            changed += 1
            if recursive and os.path.isdir(target):
                for root_dir, dirs, files in os.walk(target, followlinks=False):
                    for name in dirs + files:
                        child = os.path.join(root_dir, name)
                        if os.path.islink(child):
                            continue
                        os.chmod(child, mode_int)
                        changed += 1
        except OSError as err:
            return json_error(500, f"Cannot chmod: {err}")
        return web.json_response({"ok": True, "op": op, "path": target, "mode_octal": f"{mode_int:04o}", "count": changed})

    # op == "chown"
    owner_raw = data.get("owner")
    group_raw = data.get("group")
    if isinstance(owner_raw, str) and ":" in owner_raw and group_raw is None:
        owner_part, group_part = owner_raw.split(":", 1)
        owner_raw = owner_part.strip() or None
        group_raw = group_part.strip() or None
    try:
        uid = _resolve_uid(owner_raw)
    except KeyError:
        return json_error(400, f"Unknown user: {owner_raw}")
    try:
        gid = _resolve_gid(group_raw)
    except KeyError:
        return json_error(400, f"Unknown group: {group_raw}")
    if uid == -1 and gid == -1:
        return json_error(400, "Provide owner and/or group.")
    if not os.path.lexists(target):
        return json_error(404, f"Path not found: {target}")
    changed = 0
    try:
        os.chown(target, uid, gid, follow_symlinks=False)
        changed += 1
        if recursive and os.path.isdir(target) and not os.path.islink(target):
            for root_dir, dirs, files in os.walk(target, followlinks=False):
                for name in dirs + files:
                    child = os.path.join(root_dir, name)
                    os.chown(child, uid, gid, follow_symlinks=False)
                    changed += 1
    except OSError as err:
        return json_error(500, f"Cannot chown: {err}")
    return web.json_response({"ok": True, "op": op, "path": target, "uid": uid, "gid": gid, "count": changed})


async def ai_services_list(request):
    unit = request.query.get("unit", "").strip()
    if unit:
        if not UNIT_RE.fullmatch(unit) or len(unit) > 200:
            return json_error(400, "Invalid unit name.")
        rc_s, out_s, err_s = await run_cmd(["systemctl", "show", unit, "--no-pager"], timeout=15)
        if rc_s != 0 and not out_s.strip():
            return json_error(500, err_s.strip() or f"Cannot inspect {unit}")
        props = {}
        for line in out_s.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                props[k] = v
        if props.get("LoadState") == "not-found" and props.get("ActiveState") == "inactive":
            return json_error(404, f"Unit not found: {unit}")
        real_u = props.get("Id") or unit
        wanted = ("Id", "Description", "LoadState", "ActiveState", "SubState",
                  "UnitFileState", "MainPID", "ExecMainStartTimestamp", "MemoryCurrent", "Result")
        return web.json_response({
            "unit": unit,
            "canonical_unit": real_u,
            "protected": is_protected_unit(unit) or is_protected_unit(real_u),
            "is_self": is_self_unit(unit) or is_self_unit(real_u),
            "properties": {k: props.get(k, "") for k in wanted if k in props},
        })
    return await sys_services_list(request)


async def ai_service_logs(request):
    unit = request.match_info["unit"]
    if not UNIT_RE.fullmatch(unit) or len(unit) > 200:
        return json_error(400, "Invalid unit name.")
    try:
        lines = max(1, min(int(request.query.get("lines") or 50), 500))
    except ValueError:
        lines = 50
    rc, out, err = await run_cmd(
        ["journalctl", "-u", unit, "-n", str(lines), "--no-pager", "-o", "short-iso"], timeout=15
    )
    if rc != 0 and not out.strip():
        return json_error(500, err.strip() or f"journalctl failed for {unit}")
    return web.json_response({
        "unit": unit,
        "lines": [redact_secrets(ln) for ln in out.splitlines()],
    })


async def ai_service_action(request):
    unit = request.match_info["unit"]
    if not UNIT_RE.fullmatch(unit) or len(unit) > 200:
        return json_error(400, "Invalid unit name.")
    data = await read_json(request)
    action = str(data.get("action") or "").strip().lower()
    if action not in ("start", "stop", "restart", "reload", "enable", "disable", "mask", "kill"):
        return json_error(400, "Unsupported service action.")
    verdict = await _classify_ai_action("service_control", {"unit": unit, "action": action})
    if verdict["hard_blocked"]:
        return json_error(403, verdict["reason"], hard_blocked=True)
    if verdict["protected"] and not is_ai_approved(request):
        return json_error(403, "approval_required", protected=True, reason=verdict["reason"])

    rc, out, err = await run_cmd(["systemctl", action, "--no-pager", "--", unit], timeout=30)
    if rc != 0:
        msg = err.strip() or out.strip() or f"systemctl {action} failed (exit {rc})"
        status = 404 if "not found" in msg.lower() or "not loaded" in msg.lower() else 500
        return json_error(status, msg)
    return web.json_response({"ok": True, "unit": unit, "action": action})


async def ai_docker_action(request):
    if not _docker_available():
        return json_error(503, "Docker is not installed.")
    name = request.match_info["name"]
    if not CONTAINER_RE.fullmatch(name) or len(name) > 128:
        return json_error(400, "Invalid container name.")
    data = await read_json(request)
    action = str(data.get("action") or "").strip().lower()
    if action == "rm":
        action = "remove"
    if action not in ("start", "stop", "restart", "remove", "kill", "pause"):
        return json_error(400, "Unsupported container action.")

    verdict = await _classify_ai_action("docker_control", {"name": name, "action": action})
    if verdict["protected"] and not is_ai_approved(request):
        return json_error(403, "approval_required", protected=True, reason=verdict["reason"])

    real_name = await canonical_container(name)
    cmd = ["docker", "rm", "-f", real_name] if action == "remove" else ["docker", action, real_name]
    rc, out, err = await run_cmd(cmd, timeout=30)
    if rc != 0:
        msg = err.strip() or out.strip() or f"docker {action} failed (exit {rc})"
        status = 404 if "no such container" in msg.lower() else 500
        return json_error(status, msg)
    return web.json_response({"ok": True, "name": real_name, "action": action})


async def ai_process_signal(request):
    try:
        pid = int(request.match_info["pid"])
    except ValueError:
        return json_error(400, "Invalid PID.")
    if pid <= 0:
        return json_error(400, "Invalid PID.")
    data = await read_json(request)
    sig_raw = str(data.get("signal") or "TERM").strip().upper()
    sig_num = SIGNAL_MAP.get(sig_raw)
    if sig_num is None:
        return json_error(400, "Signal must be TERM, KILL, HUP, or INT.")

    verdict = await _classify_ai_action("signal_process", {"pid": pid, "signal": sig_raw})
    if verdict["hard_blocked"]:
        return json_error(403, verdict["reason"], hard_blocked=True)
    if _read_proc_ppid(pid) is None:
        return json_error(404, f"Process {pid} not found.")
    if verdict["protected"] and not is_ai_approved(request):
        return json_error(403, "approval_required", protected=True, reason=verdict["reason"])

    try:
        os.kill(pid, sig_num)
    except ProcessLookupError:
        return json_error(404, f"Process {pid} no longer exists.")
    except PermissionError as err:
        return json_error(403, f"Permission denied: {err}")
    return web.json_response({"ok": True, "pid": pid, "signal": sig_num.name})


# --------------------------------------------------------------------------- static UI & internal server

async def index_page(request):
    return web.FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-store"})


async def static_asset(request):
    name = request.match_info["name"]
    if name not in ("terminal.js", "files.js", "system.js", "health.js", "ports.js"):
        return json_error(404, "Not found.")
    return web.FileResponse(STATIC / name, headers={"Cache-Control": "no-store"})


# --------------------------------------------------------------------------- Phase 3: ports & forwarding

def is_denied_port(port):
    if port == 22:
        return True, "SSH port 22 is blocked."
    if port in (8095, 8096):
        return True, "Hub listener port is blocked."
    if port in DENIED_FORWARD_PORTS:
        return True, f"Port {port} is blocked from forwarding."
    return False, ""


def _filter_port_cookie(raw_cookie):
    if not raw_cookie:
        return ""
    kept = []
    for part in raw_cookie.split(";"):
        piece = part.strip()
        if not piece or "=" not in piece:
            continue
        name = piece.split("=", 1)[0].strip().lower()
        if name not in ("hub_session", "ms_port"):
            kept.append(piece)
    return "; ".join(kept)


async def _probe_port_scheme(session, port, addr):
    now_mono = time.monotonic()
    cached = PORT_PROBE_CACHE.get(port)
    if cached and now_mono - cached[0] < PORT_PROBE_TTL:
        return cached[1]
    probe_host = "[::1]" if addr == "::1" else "127.0.0.1"
    probe_timeout = aiohttp.ClientTimeout(total=1.0, sock_connect=1.0)
    scheme = ""
    try:
        async with session.head(
            f"http://{probe_host}:{port}/", timeout=probe_timeout, allow_redirects=False,
        ):
            scheme = "http"
    except Exception:  # noqa: BLE001
        try:
            async with session.head(
                f"https://{probe_host}:{port}/", timeout=probe_timeout,
                allow_redirects=False, ssl=False,
            ):
                scheme = "https"
        except Exception:  # noqa: BLE001
            scheme = ""
    PORT_PROBE_CACHE[port] = (now_mono, scheme)
    return scheme


async def sys_ports_list(request):
    rc, out, err = await run_cmd(["ss", "-tlnpH"], timeout=5)
    if rc != 0:
        return json_error(500, err.strip() or "Failed to list listening ports.")
    by_port = {}
    addr_rank = {"127.0.0.1": 0, "0.0.0.0": 1, "::1": 2, "::": 3}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0] != "LISTEN":
            continue
        local = parts[3]
        if ":" not in local:
            continue
        addr_raw, port_str = local.rsplit(":", 1)
        addr = addr_raw.strip("[]")
        if addr == "*":
            addr = "0.0.0.0"
        if addr not in PORT_ALLOWED_ADDRS or not port_str.isdigit():
            continue
        port = int(port_str)
        if port < 1 or port > 65535:
            continue
        rest = " ".join(parts[5:]) if len(parts) > 5 else ""
        proc = ""
        pid = None
        m = re.search(r'\("([^"]*)",pid=(\d+)', rest)
        if m:
            proc = m.group(1)
            pid = int(m.group(2))
        entry = by_port.get(port)
        if entry is None:
            denied, deny_reason = is_denied_port(port)
            by_port[port] = {
                "port": port,
                "address": addr,
                "addresses": [addr],
                "process": proc,
                "pid": pid,
                "denied": denied,
                "deny_reason": deny_reason,
                "scheme": "",
            }
        else:
            if addr not in entry["addresses"]:
                entry["addresses"].append(addr)
                entry["addresses"].sort(key=lambda a: addr_rank.get(a, 9))
                entry["address"] = entry["addresses"][0]
            if not entry["process"] and proc:
                entry["process"] = proc
            if entry["pid"] is None and pid is not None:
                entry["pid"] = pid

    ports_list = [by_port[p] for p in sorted(by_port)]
    session = request.app["target_session"]
    probe_items = [item for item in ports_list if not item["denied"]]
    if probe_items:
        schemes = await asyncio.gather(
            *[_probe_port_scheme(session, item["port"], item["address"]) for item in probe_items]
        )
        for item, scheme in zip(probe_items, schemes):
            item["scheme"] = scheme
    return web.json_response({"ports": ports_list})


async def port_forward(request):
    if request.headers.get("X-Hub-Port-Forward") != "1":
        return json_error(403, "Forbidden.")
    raw_port = request.match_info["port"]
    if not raw_port.isdigit():
        return json_error(400, "Invalid port.")
    port = int(raw_port)
    if port < 1 or port > 65535:
        return json_error(400, "Port out of range.")
    denied, reason = is_denied_port(port)
    if denied:
        return json_error(403, reason)

    tail = request.match_info.get("tail", "")
    target_path = "/" + tail.lstrip("/")
    if request.query_string:
        target_path += "?" + request.query_string

    out_headers = {
        k: v for k, v in request.headers.items()
        if k.lower() not in PORT_REQ_DROP and not k.lower().startswith("x-hub-")
    }
    if "Cookie" in out_headers:
        cleaned = _filter_port_cookie(out_headers["Cookie"])
        if cleaned:
            out_headers["Cookie"] = cleaned
        else:
            del out_headers["Cookie"]

    session = request.app["target_session"]
    is_ws = request.headers.get("Upgrade", "").lower() == "websocket"

    if is_ws:
        for host_lit in ("127.0.0.1", "[::1]"):
            try:
                async with session.ws_connect(
                    f"http://{host_lit}:{port}{target_path}",
                    headers=out_headers, heartbeat=20, max_msg_size=MAX_MSG,
                ) as ws_target:
                    ws_server = web.WebSocketResponse(heartbeat=20, max_msg_size=MAX_MSG)
                    await ws_server.prepare(request)

                    async def pipe(src, dst):
                        async for msg in src:
                            if msg.type == WSMsgType.TEXT:
                                await dst.send_str(msg.data)
                            elif msg.type == WSMsgType.BINARY:
                                await dst.send_bytes(msg.data)

                    tasks = [
                        asyncio.ensure_future(pipe(ws_server, ws_target)),
                        asyncio.ensure_future(pipe(ws_target, ws_server)),
                    ]
                    await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                    for task in tasks:
                        task.cancel()
                    await ws_server.close()
                    return ws_server
            except (aiohttp.ClientConnectorError, ConnectionRefusedError):
                if host_lit == "127.0.0.1":
                    continue
                return json_error(502, f"Port {port} is not reachable on loopback.")
            except aiohttp.WSServerHandshakeError as err:
                return json_error(502, f"Target rejected WebSocket ({err.status}).")
            except asyncio.TimeoutError:
                return json_error(504, f"Timed out connecting to port {port}.")
            except aiohttp.ClientError:
                return json_error(502, f"Connection error on port {port}.")
        return json_error(502, f"Port {port} is not reachable.")

    body_started = False
    prepared = False

    async def _req_body():
        nonlocal body_started
        body_started = True
        async for chunk in request.content.iter_chunked(CHUNK):
            yield chunk

    data = _req_body() if request.body_exists else None
    for host_lit in ("127.0.0.1", "[::1]"):
        try:
            async with session.request(
                request.method, f"http://{host_lit}:{port}{target_path}",
                headers=out_headers, data=data, allow_redirects=False,
            ) as resp:
                out = web.StreamResponse(status=resp.status)
                for k, v in resp.headers.items():
                    if k.lower() in PORT_RESP_DROP:
                        continue
                    out.headers.add(k, v)
                await out.prepare(request)
                prepared = True
                async for chunk in resp.content.iter_chunked(CHUNK):
                    await out.write(chunk)
                await out.write_eof()
                return out
        except (aiohttp.ClientConnectorError, ConnectionRefusedError):
            if not body_started and host_lit == "127.0.0.1":
                continue
            return json_error(502, f"Port {port} is not reachable on loopback.")
        except asyncio.TimeoutError:
            return json_error(504, f"Timed out connecting to port {port}.")
        except aiohttp.ClientError:
            if prepared:
                return out
            return json_error(502, f"Target closed connection on port {port}.")
    return json_error(502, f"Port {port} is not reachable.")


@web.middleware
async def internal_auth_middleware(request, handler):
    # Only requests relayed from our own hub stream carry INTERNAL_TOKEN.
    if request.headers.get("X-Agent-Internal") != INTERNAL_TOKEN:
        return json_error(403, "Forbidden.")
    return await handler(request)


GATED_PREFIXES = ("/api/fs", "/api/sys", "/api/guard", "/api/apps", "/api/backup", "/api/cron")


@web.middleware
async def fs_reauth_middleware(request, handler):
    # All host file & system operations run as root and require hub password re-auth.
    # /api/ai/* is only reachable via hub internal RPC (MCP / card badges) or re-authed sessions.
    p = request.path
    if p == "/api/ai" or p.startswith("/api/ai/"):
        if request.headers.get("X-Hub-Internal-RPC") == "1" or is_reauth(request):
            return await handler(request)
        return json_error(403, "reauth_required", message="Re-enter your hub password to access host AI endpoints.")
    if any(p == pref or p.startswith(pref + "/") for pref in GATED_PREFIXES) and not is_reauth(request):
        msg = (
            "Re-enter your hub password to access host files."
            if p.startswith("/api/fs")
            else "Re-enter your hub password to access host system controls."
        )
        return json_error(403, "reauth_required", message=msg)
    return await handler(request)


def build_internal_app():
    app = web.Application(
        middlewares=[internal_auth_middleware, fs_reauth_middleware, ledger_middleware],
        client_max_size=16 * 1024 * 1024,
    )
    app.add_routes([
        web.get("/", index_page),
        web.get("/{name:terminal\\.js|files\\.js|system\\.js|health\\.js|ports\\.js|monitor\\.js|investigate\\.js|ui\\.css}", static_asset),
        web.get("/api/term/users", term_users),
        web.get("/api/term/sessions", term_list_sessions),
        web.post("/api/term/sessions", term_create_session),
        web.patch("/api/term/sessions/{tid}", term_rename_session),
        web.delete("/api/term/sessions/{tid}", term_delete_session),
        web.get("/api/term/{tid}/ws", term_ws),
        web.get("/api/fs/list", fs_list),
        web.get("/api/fs/stat", fs_stat),
        web.get("/api/fs/download", fs_download),
        web.get("/api/fs/archive", fs_archive),
        web.post("/api/fs/upload/init", fs_upload_init),
        web.put("/api/fs/upload/{uid}", fs_upload_chunk),
        web.post("/api/fs/upload/{uid}/finish", fs_upload_finish),
        web.delete("/api/fs/upload/{uid}", fs_upload_abort),
        web.get("/api/fs/read", fs_read),
        web.put("/api/fs/write", fs_write),
        web.post("/api/fs/mkdir", fs_mkdir),
        web.post("/api/fs/rename", fs_rename),
        web.post("/api/fs/copy", fs_copy),
        web.post("/api/fs/chmod", fs_chmod),
        web.post("/api/fs/chown", fs_chown),
        web.post("/api/fs/delete", fs_delete),
        web.get("/api/sys/services", sys_services_list),
        web.get("/api/sys/services/{unit}", sys_service_detail),
        web.post("/api/sys/services/{unit}/action", sys_service_action),
        web.get("/api/sys/processes", sys_processes_list),
        web.post("/api/sys/processes/{pid}/signal", sys_process_signal),
        web.get("/api/sys/docker", sys_docker_list),
        web.get("/api/sys/docker/{name}/logs", sys_docker_logs),
        web.post("/api/sys/docker/{name}/action", sys_docker_action),
        web.get("/api/sys/logs/ws", sys_logs_ws),
        web.get("/api/sys/health/overview", health_overview),
        web.get("/api/sys/health/du", health_du),
        web.get("/api/sys/health/cleanup/preview", health_cleanup_preview),
        web.post("/api/sys/health/cleanup/run", health_cleanup_run),
        web.get("/api/sys/health/configs", health_configs_list),
        web.get("/api/sys/health/config/backups", health_config_backups),
        web.post("/api/sys/health/config/apply", health_config_apply),
        web.post("/api/sys/health/config/restore", health_config_restore),
        web.post("/api/sys/health/app-restart", health_app_restart),
        web.get("/api/sys/health/ssl-dns", health_ssl_dns),
        web.post("/api/sys/health/cert/renew", health_cert_renew),
        web.get("/api/sys/health/security", health_security),
        web.post("/api/sys/health/firewall/block", health_firewall_block),
        web.post("/api/sys/health/firewall/unblock", health_firewall_unblock),
        web.get("/api/sys/health/snapshot", health_snapshot),
        web.get("/api/sys/health/summary", health_summary),
        web.get("/api/sys/ports", sys_ports_list),
        web.get("/api/update/status", update_status_handler),
        web.post("/api/sys/update/apply", update_apply_handler),
        web.route("*", "/_port/{port}", port_forward),
        web.route("*", "/_port/{port}/{tail:.*}", port_forward),
        web.get("/api/mon/metrics", mon_metrics),
        web.get("/api/mon/status", mon_status),
        web.put("/api/mon/config", mon_config_put),
        web.post("/api/mon/check-now", mon_check_now),
        web.post("/api/mon/test-alert", mon_test_alert),
        web.get("/api/mon/ledger", ledger_list),
        web.get("/api/mon/ledger/verify", ledger_verify),
        web.post("/api/investigate", investigate_handler),
        web.get("/api/investigate/targets", investigate_targets),
        web.get("/api/guard", guard_list),
        web.post("/api/guard/preview", guard_preview),
        web.post("/api/guard/firewall", guard_firewall),
        web.get("/api/guard/sshd", guard_sshd_current),
        web.post("/api/guard/sshd", guard_sshd_apply),
        web.post("/api/guard/{gid}/confirm", guard_confirm),
        web.post("/api/guard/{gid}/undo", guard_undo),
        web.get("/api/backup", backup_list),
        web.put("/api/backup", backup_save),
        web.post("/api/backup/verify", backup_verify_now),
        web.post("/api/backup/{jid}/run", backup_run_now),
        web.post("/api/backup/{jid}/{snap}/restore", backup_restore),
        web.delete("/api/backup/{jid}/{snap}", backup_delete_snapshot),
        web.get("/api/apps", apps_list),
        web.post("/api/apps", apps_launch),
        web.post("/api/apps/{name}/action", apps_action),
        web.get("/api/apps/{name}/logs", apps_logs),
        web.get("/api/apps/{name}/secrets", apps_secrets),
        web.post("/api/apps/{name}/publish", apps_publish),
        web.get("/api/cron", cron_list),
        web.post("/api/cron/preview", cron_preview),
        web.post("/api/cron/jobs", cron_create),
        web.put("/api/cron/jobs/{jid}", cron_update),
        web.delete("/api/cron/jobs/{jid}", cron_delete),
        web.post("/api/cron/jobs/{jid}/run", cron_run_now),
        web.post("/api/cron/crontab", cron_crontab_toggle),
        web.get("/api/ai/metrics", ai_metrics),
        web.get("/api/ai/ops", ai_ops),
        web.post("/api/ai/investigate", investigate_handler),
        web.get("/api/ai/changes", ledger_list),
        web.get("/api/ai/health-summary", ai_health_summary),
        web.get("/api/ai/snapshot", ai_snapshot),
        web.get("/api/ai/health", ai_host_health),
        web.post("/api/ai/classify", ai_classify),
        web.post("/api/ai/shell/open", ai_shell_open),
        web.post("/api/ai/exec", ai_exec),
        web.get("/api/ai/jobs", ai_jobs_list),
        web.get("/api/ai/jobs/{id}", ai_job_status),
        web.post("/api/ai/jobs/{id}/input", ai_job_input),
        web.post("/api/ai/jobs/{id}/kill", ai_job_kill),
        web.post("/api/ai/read", ai_read),
        web.post("/api/ai/write", ai_write),
        web.post("/api/ai/list", ai_list),
        web.post("/api/ai/fs/manage", ai_fs_manage),
        web.get("/api/ai/services", ai_services_list),
        web.get("/api/ai/services/{unit}/logs", ai_service_logs),
        web.post("/api/ai/services/{unit}/action", ai_service_action),
        web.get("/api/ai/docker", sys_docker_list),
        web.post("/api/ai/docker/{name}/action", ai_docker_action),
        web.get("/api/ai/ports", sys_ports_list),
        web.get("/api/ai/processes", sys_processes_list),
        web.post("/api/ai/processes/{pid}/signal", ai_process_signal),
    ])
    return app


# --------------------------------------------------------------------------- self-update & rollback

_update_ctx = {
    "hub_session": None,
    "hub_url": "",
    "auth": {},
    "stop_event": None,
    "restart_requested": False,
    "lock": None,
    "state": {
        "current_version": VERSION,
        "latest_version": "",
        "sha256": "",
        "size": 0,
        "update_available": False,
        "last_checked": 0.0,
        "status": "idle",
        "error": "",
    },
}


def _systemd_active():
    return os.path.isdir("/run/systemd/system") and os.environ.get("MYSERVERS_TEST_NO_SYSTEMD") != "1"


def _safe_extract_tar(tar_path, dest_dir):
    dest_real = os.path.realpath(dest_dir)
    with tarfile.open(tar_path, "r:gz") as tf:
        for member in tf.getmembers():
            rel = member.name.lstrip("./") if member.name not in (".", "./") else ""
            if not rel:
                continue
            if member.name.startswith("/") or ".." in Path(member.name).parts:
                raise ValueError(f"Unsafe tar entry path: {member.name}")
            if not (member.isfile() or member.isdir()):
                raise ValueError(f"Unsupported tar entry type: {member.name}")
            target = os.path.realpath(os.path.join(dest_real, member.name))
            if target != dest_real and not target.startswith(dest_real + os.sep):
                raise ValueError(f"Tar path escape: {member.name}")
            if member.isdir():
                os.makedirs(target, exist_ok=True)
            else:
                os.makedirs(os.path.dirname(target), exist_ok=True)
                src_f = tf.extractfile(member)
                if src_f is None:
                    continue
                with src_f, open(target, "wb") as out_f:
                    shutil.copyfileobj(src_f, out_f)
                os.chmod(target, 0o755 if (member.mode & 0o111) else 0o644)


def _copy_agent_tree(src_dir, dst_dir):
    dst_dir.mkdir(parents=True, exist_ok=True)
    for name in ("host_agent.py", "myservers-host.service"):
        sp = src_dir / name
        if sp.is_file():
            dp = dst_dir / name
            shutil.copy2(sp, dp)
            os.chmod(dp, 0o755 if name == "host_agent.py" else 0o644)
    for ext in ("*.slice", "*.sh"):
        for sp in src_dir.glob(ext):
            if sp.is_file():
                dp = dst_dir / sp.name
                shutil.copy2(sp, dp)
                os.chmod(dp, 0o755 if sp.suffix == ".sh" else 0o644)
    if (src_dir / "static").is_dir():
        st_dst = dst_dir / "static"
        shutil.rmtree(st_dst, ignore_errors=True)
        shutil.copytree(src_dir / "static", st_dst)


def _sync_systemd_unit(src_dir):
    unit_dst = Path("/etc/systemd/system/myservers-host.service")
    unit_src = src_dir / "myservers-host.service"
    if not (_systemd_active() and unit_dst.exists() and unit_src.is_file()):
        return
    txt = unit_src.read_text(encoding="utf-8")
    if sys.executable != "/usr/bin/python3":
        txt = txt.replace("/usr/bin/python3", sys.executable)
    tmp = unit_dst.with_suffix(".service.tmp")
    tmp.write_text(txt, encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, unit_dst)
    for sp in src_dir.glob("*.slice"):
        if sp.is_file():
            dst_s = Path("/etc/systemd/system") / sp.name
            tmp_s = dst_s.with_suffix(".slice.tmp")
            shutil.copy2(sp, tmp_s)
            os.chmod(tmp_s, 0o644)
            os.replace(tmp_s, dst_s)


def _restore_from_previous(reason):
    prev_dir = INSTALL_DIR / "previous"
    if not (prev_dir / "host_agent.py").is_file():
        log(f"rollback aborted: {prev_dir / 'host_agent.py'} missing")
        return False
    log(f"rolling back to previous version: {reason}")
    tmp_py = INSTALL_DIR / ".host_agent.py.rb"
    shutil.copy2(prev_dir / "host_agent.py", tmp_py)
    os.chmod(tmp_py, 0o755)
    os.replace(tmp_py, INSTALL_DIR / "host_agent.py")
    if (prev_dir / "myservers-host.service").is_file():
        tmp_svc = INSTALL_DIR / ".myservers-host.service.rb"
        shutil.copy2(prev_dir / "myservers-host.service", tmp_svc)
        os.chmod(tmp_svc, 0o644)
        os.replace(tmp_svc, INSTALL_DIR / "myservers-host.service")
    for ext in ("*.slice", "*.sh"):
        for p in prev_dir.glob(ext):
            if p.is_file():
                tmp_f = INSTALL_DIR / f".{p.name}.rb"
                shutil.copy2(p, tmp_f)
                os.chmod(tmp_f, 0o755 if p.suffix == ".sh" else 0o644)
                os.replace(tmp_f, INSTALL_DIR / p.name)
    if (prev_dir / "static").is_dir():
        st_new = INSTALL_DIR / ".static.rb"
        st_old = INSTALL_DIR / ".static.bad"
        shutil.rmtree(st_new, ignore_errors=True)
        shutil.rmtree(st_old, ignore_errors=True)
        shutil.copytree(prev_dir / "static", st_new)
        if (INSTALL_DIR / "static").exists():
            os.replace(INSTALL_DIR / "static", st_old)
        os.replace(st_new, INSTALL_DIR / "static")
        shutil.rmtree(st_old, ignore_errors=True)
    _sync_systemd_unit(prev_dir)
    (DATA_DIR / "update-pending.json").unlink(missing_ok=True)
    _write_json_atomic(DATA_DIR / "last-rollback.json", {
        "rolled_back_at": time.time(),
        "reason": reason,
    })
    return True


def _run_update_watchdog():
    pending_file = DATA_DIR / "update-pending.json"
    info = _read_json_safe(pending_file)
    if not info:
        return 0
    deadline = float(info.get("deadline") or (time.time() + UPDATE_ROLLBACK_TIMEOUT))
    target_ver = str(info.get("target_version") or "")
    while time.time() < deadline:
        if not pending_file.exists():
            log(f"update to {target_ver} verified online")
            return 0
        time.sleep(1.0)
    if not pending_file.exists():
        log(f"update to {target_ver} verified online")
        return 0
    if not _restore_from_previous(f"new version {target_ver} did not report online within {UPDATE_ROLLBACK_TIMEOUT}s"):
        return 1
    if _systemd_active():
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        subprocess.run(["systemctl", "restart", "myservers-host"], check=False)
    else:
        pid_file = SOCK_PATH.parent / "agent.pid"
        if pid_file.is_file():
            try:
                old_pid = int(pid_file.read_text().strip())
                if old_pid > 1 and _pid_alive(old_pid):
                    os.kill(old_pid, signal.SIGTERM)
                    for _ in range(20):
                        if not _pid_alive(old_pid):
                            break
                        time.sleep(0.1)
                    if _pid_alive(old_pid):
                        os.kill(old_pid, signal.SIGKILL)
            except (OSError, ValueError):
                pass
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        log_f = open(DATA_DIR / "agent.log", "ab")
        try:
            proc = subprocess.Popen(
                [sys.executable, "-u", str(INSTALL_DIR / "host_agent.py")],
                stdin=subprocess.DEVNULL,
                stdout=log_f,
                stderr=log_f,
                start_new_session=True,
                close_fds=True,
            )
            pid_file.parent.mkdir(parents=True, exist_ok=True)
            pid_file.write_text(str(proc.pid) + "\n")
        finally:
            log_f.close()
    return 0


def _rollback_if_expired():
    pending_file = DATA_DIR / "update-pending.json"
    info = _read_json_safe(pending_file)
    if not info:
        return 0
    deadline = float(info.get("deadline") or 0)
    if deadline and time.time() >= deadline:
        target_ver = str(info.get("target_version") or "")
        _restore_from_previous(f"pending update {target_ver} expired before online confirmation")
    return 0


# Signed bundles (nightly review M2). The owner signs version/sha256/size of each bundle with an offline
# ed25519 key (tools/sign_bundle.py). Once its public key is pinned in update.pub (next to hub.json), this
# agent refuses any bundle that is unsigned or signed by another key, even if the hub itself is compromised.
# With no key pinned it keeps today's behaviour (sha256 from the hub only) so nothing breaks before the
# owner makes a key.
UPDATE_PUBKEY_FILE = Path(os.environ.get("UPDATE_PUBKEY_FILE", str(HUB_STATE.parent / "update.pub")))
_BUNDLE_SIG_CONTEXT = b"myservers-host-agent v1\n"
_ED_P = 2 ** 255 - 19
_ED_D = -121665 * pow(121666, _ED_P - 2, _ED_P) % _ED_P
_ED_Q = 2 ** 252 + 27742317777372353535851937790883648493


def _ed_add(a, b):
    x = (a[1] - a[0]) * (b[1] - b[0]) % _ED_P
    y = (a[1] + a[0]) * (b[1] + b[0]) % _ED_P
    c = 2 * a[3] * b[3] * _ED_D % _ED_P
    dd = 2 * a[2] * b[2] % _ED_P
    e, f, g, h = y - x, dd - c, dd + c, y + x
    return (e * f, g * h, f * g, e * h)


def _ed_mul(s, pt):
    acc = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            acc = _ed_add(acc, pt)
        pt = _ed_add(pt, pt)
        s >>= 1
    return acc


def _ed_decompress(raw):
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= _ED_P:
        return None
    x2 = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P) % _ED_P
    if x2 == 0:
        if sign:
            return None
        return (0, y, 1, 0)
    x = pow(x2, (_ED_P + 3) // 8, _ED_P)
    if (x * x - x2) % _ED_P != 0:
        x = x * pow(2, (_ED_P - 1) // 4, _ED_P) % _ED_P
    if (x * x - x2) % _ED_P != 0:
        return None
    if (x & 1) != sign:
        x = _ED_P - x
    return (x, y, 1, x * y % _ED_P)


def _ed25519_verify_py(pub, msg, sig):
    """RFC 8032 ed25519 verification in pure Python (used when the cryptography package is missing)."""
    if len(pub) != 32 or len(sig) != 64:
        return False
    a_pt, r_pt = _ed_decompress(pub), _ed_decompress(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if a_pt is None or r_pt is None or s >= _ED_Q:
        return False
    gy = 4 * pow(5, _ED_P - 2, _ED_P) % _ED_P
    g_pt = _ed_decompress(int.to_bytes(gy, 32, "little"))
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _ED_Q
    left, right = _ed_mul(s, g_pt), _ed_add(r_pt, _ed_mul(h, a_pt))
    return ((left[0] * right[2] - right[0] * left[2]) % _ED_P == 0
            and (left[1] * right[2] - right[1] * left[2]) % _ED_P == 0)


def _ed25519_verify(pub, msg, sig):
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return _ed25519_verify_py(pub, msg, sig)
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def _update_pubkey():
    """(key bytes or None, problem). A problem means a key is pinned but unusable: callers fail closed."""
    raw = os.environ.get("UPDATE_PUBKEY", "").strip()
    src = "UPDATE_PUBKEY"
    if not raw:
        try:
            raw = UPDATE_PUBKEY_FILE.read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            return None, ""
        except OSError as err:
            return None, f"cannot read {UPDATE_PUBKEY_FILE}: {err}"
        src = str(UPDATE_PUBKEY_FILE)
    for tok in raw.split():
        try:
            key = base64.b64decode(tok, validate=True)
        except ValueError:
            continue
        if len(key) == 32:
            return key, ""
    return None, f"{src} does not contain an ed25519 public key"


def _bundle_sig_check(meta, size=None):
    """Check host-agent.json's signature against the pinned key.
    Returns (state, message); state is 'verified', 'unpinned' (no key pinned: accepted as before) or 'refused'."""
    pub, problem = _update_pubkey()
    if problem:
        return "refused", f"An update key is pinned but unusable ({problem}). Updates are refused until it is fixed."
    if pub is None:
        return "unpinned", "No update signing key is pinned on this server; the bundle is checked by sha256 only."
    kid = hashlib.sha256(pub).hexdigest()[:16]
    sig_b64 = str(meta.get("sig") or "")
    if not sig_b64:
        return "refused", ("This update is not signed, and this server only installs updates signed with its "
                           f"pinned key ({kid}). Sign the bundle with tools/sign_bundle.py and redeploy the hub.")
    if str(meta.get("sig_alg") or "ed25519") != "ed25519":
        return "refused", f"Unsupported signature type {meta.get('sig_alg')!r}; update refused."
    try:
        sig = base64.b64decode(sig_b64, validate=True)
    except ValueError:
        return "refused", "The update signature is malformed; update refused."
    size = int(meta.get("size") or 0) if size is None else int(size)
    msg = _BUNDLE_SIG_CONTEXT + f"{meta.get('version')}\n{str(meta.get('sha256') or '').lower()}\n{size}\n".encode("utf-8")
    if not _ed25519_verify(pub, msg, sig):
        return "refused", (f"The update signature does not match this server's pinned key ({kid}). "
                           "The bundle may have been tampered with; update refused.")
    return "verified", f"Signed with the pinned update key ({kid})."


async def _fetch_bundle_meta():
    hub_session = _update_ctx.get("hub_session")
    hub_url = _update_ctx.get("hub_url") or ""
    auth = _update_ctx.get("auth") or {}
    if not hub_session or not hub_url:
        raise RuntimeError("Hub session not ready.")
    async with hub_session.get(
        hub_url + "dl/host-agent.json",
        headers=auth,
        timeout=aiohttp.ClientTimeout(total=15),
    ) as resp:
        if resp.status != 200:
            raise RuntimeError(f"Hub returned {resp.status} for host-agent.json.")
        data = await resp.json(content_type=None)
    if not isinstance(data, dict) or not data.get("version") or not data.get("sha256"):
        raise RuntimeError("Invalid host-agent.json metadata.")
    return data


async def _check_for_update():
    st = _update_ctx["state"]
    try:
        meta = await _fetch_bundle_meta()
        latest = str(meta["version"])
        sig_state, sig_msg = _bundle_sig_check(meta)
        st.update({
            "current_version": VERSION,
            "latest_version": latest,
            "sha256": str(meta["sha256"]),
            "size": int(meta.get("size") or 0),
            "update_available": bool(latest and latest != VERSION),
            "signature": sig_state,
            "signature_message": sig_msg,
            "last_checked": time.time(),
            "error": sig_msg if (sig_state == "refused" and latest != VERSION) else "",
        })
    except Exception as err:  # noqa: BLE001
        st["last_checked"] = time.time()
        st["error"] = str(err)
    return dict(st)


async def _update_check_loop():
    await asyncio.sleep(5)
    while True:
        await _check_for_update()
        await asyncio.sleep(UPDATE_CHECK_INTERVAL)


async def _hygiene_loop():
    while True:
        await asyncio.sleep(3600)
        _prune_old_jobs()
        _prune_expired_ai_sessions()
        _rotate_agent_logs()


def _trigger_self_restart():
    _update_ctx["restart_requested"] = True
    ev = _update_ctx.get("stop_event")
    if ev is not None:
        ev.set()


async def update_status_handler(request):
    if request.query.get("check") == "1":
        await _check_for_update()
    st = dict(_update_ctx["state"])
    rb = _read_json_safe(DATA_DIR / "last-rollback.json")
    if rb:
        st["last_rollback"] = rb
    return web.json_response(st)


async def update_apply_handler(request):
    lock = _update_ctx.get("lock")
    if lock is None:
        return json_error(503, "Update subsystem not initialized.")
    body = await read_json(request)
    force = bool(body.get("force"))
    async with lock:
        hub_session = _update_ctx.get("hub_session")
        hub_url = _update_ctx.get("hub_url") or ""
        auth = _update_ctx.get("auth") or {}
        if not hub_session or not hub_url:
            return json_error(503, "Not connected to hub.")
        _update_ctx["state"]["status"] = "checking"
        try:
            meta = await _fetch_bundle_meta()
        except Exception as err:  # noqa: BLE001
            _update_ctx["state"]["status"] = "error"
            _update_ctx["state"]["error"] = str(err)
            return json_error(502, str(err))

        new_ver = str(meta["version"])
        expected_sha = str(meta["sha256"]).lower().strip()
        expected_size = int(meta.get("size") or 0)
        if not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
            return json_error(502, "Invalid sha256 in host-agent.json.")
        if new_ver == VERSION and not force:
            _update_ctx["state"]["status"] = "idle"
            _update_ctx["state"]["update_available"] = False
            return web.json_response({
                "ok": True,
                "updated": False,
                "from_version": VERSION,
                "to_version": VERSION,
                "message": "Already running the latest version.",
            })

        # Signature over version/sha256/size is checked before downloading; the download is then held to
        # that sha256 and size below, so a hub that swaps the bundle cannot get past a pinned key.
        sig_state, sig_msg = _bundle_sig_check(meta)
        _update_ctx["state"]["signature"] = sig_state
        _update_ctx["state"]["signature_message"] = sig_msg
        if sig_state == "refused":
            _update_ctx["state"]["status"] = "error"
            _update_ctx["state"]["error"] = sig_msg
            _ledger_add("update.refused", f"{VERSION} -> {new_ver}", sig_msg, actor=_ledger_actor(request), status="refused")
            log(f"update to {new_ver} refused: {sig_msg}")
            return json_error(502, sig_msg, signature="refused")
        if sig_state == "unpinned":
            log(f"update to {new_ver}: {sig_msg}")

        _update_ctx["state"]["status"] = "downloading"
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        # bundle + staged copy + previous/ copy must fit, with a safety floor left over
        need = max(expected_size, 2 * 1024 * 1024) * 4 + 64 * 1024 * 1024
        for where in (DATA_DIR, INSTALL_DIR):
            try:
                stv = os.statvfs(str(where))
            except OSError:
                continue
            if stv.f_bavail * stv.f_frsize < need:
                _update_ctx["state"]["status"] = "error"
                _update_ctx["state"]["error"] = f"Not enough free disk on {where} for a safe update."
                return json_error(507, f"Not enough free disk on {where} to update safely "
                                       f"(need about {need // 1048576} MB). Free some space and try again.")
        swapped = False
        tmp_dir = Path(tempfile.mkdtemp(prefix="ms-upd-", dir=str(DATA_DIR)))
        tgz_path = tmp_dir / "host-agent.tar.gz"
        stage_dir = tmp_dir / "stage"
        try:
            hasher = hashlib.sha256()
            actual_size = 0
            async with hub_session.get(
                hub_url + "dl/host-agent.tar.gz",
                headers=auth,
                timeout=aiohttp.ClientTimeout(total=120),
            ) as resp:
                if resp.status != 200:
                    return json_error(502, f"Bundle download failed (HTTP {resp.status}).")
                with open(tgz_path, "wb") as fh:
                    async for chunk in resp.content.iter_chunked(CHUNK):
                        fh.write(chunk)
                        hasher.update(chunk)
                        actual_size += len(chunk)

            actual_sha = hasher.hexdigest().lower()
            if expected_size and actual_size != expected_size:
                return json_error(502, f"Bundle size mismatch ({actual_size} != {expected_size}).")
            if not secrets.compare_digest(actual_sha, expected_sha):
                return json_error(502, "Bundle sha256 verification failed; update aborted.")

            stage_dir.mkdir(parents=True, exist_ok=True)
            _safe_extract_tar(tgz_path, stage_dir)
            if not (stage_dir / "host_agent.py").is_file() or not (stage_dir / "myservers-host.service").is_file():
                return json_error(502, "Downloaded bundle is missing host_agent.py or service unit.")

            # Save current files to INSTALL_DIR/previous/ before swapping.
            prev_tmp = INSTALL_DIR / ".previous.tmp"
            prev_dir = INSTALL_DIR / "previous"
            prev_old = INSTALL_DIR / ".previous.old"
            shutil.rmtree(prev_tmp, ignore_errors=True)
            shutil.rmtree(prev_old, ignore_errors=True)
            _copy_agent_tree(INSTALL_DIR, prev_tmp)
            if prev_dir.exists():
                os.replace(prev_dir, prev_old)
            os.replace(prev_tmp, prev_dir)
            shutil.rmtree(prev_old, ignore_errors=True)

            # Mark the update as pending BEFORE touching live files, so a crash or a failure
            # half-way through is rolled back by the watchdog / ExecStartPre deadline check.
            _write_json_atomic(DATA_DIR / "update-pending.json", {
                "from_version": VERSION,
                "target_version": new_ver,
                "started_at": time.time(),
                "deadline": time.time() + UPDATE_ROLLBACK_TIMEOUT,
                "install_dir": str(INSTALL_DIR),
            })
            swapped = True

            # Atomically swap new files into INSTALL_DIR.
            tmp_py = INSTALL_DIR / ".host_agent.py.new"
            shutil.copy2(stage_dir / "host_agent.py", tmp_py)
            os.chmod(tmp_py, 0o755)
            os.replace(tmp_py, INSTALL_DIR / "host_agent.py")

            tmp_svc = INSTALL_DIR / ".myservers-host.service.new"
            shutil.copy2(stage_dir / "myservers-host.service", tmp_svc)
            os.chmod(tmp_svc, 0o644)
            os.replace(tmp_svc, INSTALL_DIR / "myservers-host.service")

            for ext in ("*.slice", "*.sh"):
                for sp in stage_dir.glob(ext):
                    if sp.is_file():
                        dp = INSTALL_DIR / f".{sp.name}.new"
                        shutil.copy2(sp, dp)
                        os.chmod(dp, 0o755 if sp.suffix == ".sh" else 0o644)
                        os.replace(dp, INSTALL_DIR / sp.name)

            if (stage_dir / "static").is_dir():
                st_new = INSTALL_DIR / ".static.new"
                st_old = INSTALL_DIR / ".static.old"
                shutil.rmtree(st_new, ignore_errors=True)
                shutil.rmtree(st_old, ignore_errors=True)
                shutil.copytree(stage_dir / "static", st_new)
                if (INSTALL_DIR / "static").exists():
                    os.replace(INSTALL_DIR / "static", st_old)
                os.replace(st_new, INSTALL_DIR / "static")
                shutil.rmtree(st_old, ignore_errors=True)

            _sync_systemd_unit(stage_dir)

            _write_json_atomic(DATA_DIR / "update-pending.json", {
                "from_version": VERSION,
                "target_version": new_ver,
                "started_at": time.time(),
                "deadline": time.time() + UPDATE_ROLLBACK_TIMEOUT,
                "install_dir": str(INSTALL_DIR),
            })

            watchdog_script = prev_dir / "host_agent.py"
            if watchdog_script.is_file():
                log_f = open(DATA_DIR / "agent.log", "ab")
                try:
                    subprocess.Popen(
                        [sys.executable, "-u", str(watchdog_script), "--update-watchdog"],
                        stdin=subprocess.DEVNULL,
                        stdout=log_f,
                        stderr=log_f,
                        start_new_session=True,
                        close_fds=True,
                    )
                finally:
                    log_f.close()

            _update_ctx["state"]["status"] = "restarting"
            _update_ctx["state"]["error"] = ""
            log(f"updated {VERSION} -> {new_ver}; restarting")
            asyncio.get_running_loop().call_later(0.4, _trigger_self_restart)
            return web.json_response({
                "ok": True,
                "updated": True,
                "from_version": VERSION,
                "to_version": new_ver,
                "restarting": True,
            })
        except Exception as err:  # noqa: BLE001
            _update_ctx["state"]["status"] = "error"
            _update_ctx["state"]["error"] = str(err)
            if swapped:
                try:
                    restored = _restore_from_previous(f"update failed while installing: {err}")
                except Exception as rb_err:  # noqa: BLE001
                    restored = False
                    log(f"in-place rollback failed: {rb_err!r}; watchdog/ExecStartPre will retry")
                msg = "the previous version was put back" if restored else "rollback will run at the next restart"
                return json_error(500, f"Update failed: {err}; {msg}.")
            return json_error(500, f"Update failed: {err}")
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)


# --------------------------------------------------------------------------- outbound hub connector

def hub_url_for(link=None):
    raw = HUB_URL_ENV or (link or {}).get("hub_url", "")
    return raw.rstrip("/") + "/" if raw else ""


async def claim(session, hub_url, code):
    """Trade a one-time pairing code for server_id and secret, saved 0600."""
    for attempt in range(10):
        try:
            async with session.post(
                hub_url + "agent/claim",
                json={"code": code, "capabilities": ["host"], "version": VERSION},
            ) as response:
                data = await response.json(content_type=None)
                if response.status != 200:
                    log(f"could not link: {data.get('error')}")
                    return None
            break
        except (aiohttp.ClientError, OSError, asyncio.TimeoutError) as error:
            log(f"hub unreachable ({error!r}); retrying")
            await asyncio.sleep(min(2 ** attempt, 30))
    else:
        return None
    data["hub_url"] = hub_url
    HUB_STATE.parent.mkdir(parents=True, exist_ok=True)
    temp = HUB_STATE.with_suffix(".tmp")
    temp.write_text(json.dumps(data))
    os.chmod(temp, 0o600)
    temp.replace(HUB_STATE)
    log(f"linked to your account as \"{data['name']}\" ({data['server_id']})")
    return data


async def body_from(hub):
    while True:
        msg = await hub.receive()
        if msg.type != WSMsgType.BINARY:
            return
        yield msg.data


async def serve_http(local_session, hub, head, headers):
    method = head["method"]
    if "has_body" in head:
        if head["has_body"]:
            data = body_from(hub)
        else:
            data = None
            await hub.receive()  # consume {"end":true}
    else:
        data = body_from(hub) if method in ("POST", "PUT", "PATCH") else None
    async with local_session.request(
        method, "http://localhost" + head["path"],
        headers=headers, data=data, allow_redirects=False,
    ) as response:
        await hub.send_json({
            "status": response.status,
            "headers": list(response.headers.items()),
        })
        async for chunk in response.content.iter_chunked(CHUNK):
            await hub.send_bytes(chunk)


async def serve_websocket(local_session, hub, path, headers):
    async with local_session.ws_connect(
        "http://localhost" + path, headers=headers, max_msg_size=MAX_MSG,
    ) as local:
        async def pipe(source, target):
            async for msg in source:
                if msg.type == WSMsgType.TEXT:
                    await target.send_str(msg.data)
                elif msg.type == WSMsgType.BINARY:
                    await target.send_bytes(msg.data)

        tasks = [
            asyncio.ensure_future(pipe(hub, local)),
            asyncio.ensure_future(pipe(local, hub)),
        ]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in tasks:
            task.cancel()


async def serve(hub_session, local_session, hub_url, auth, rid):
    try:
        async with hub_session.ws_connect(
            hub_url + f"agent/stream/{rid}",
            headers=auth, heartbeat=30, max_msg_size=MAX_MSG,
        ) as hub:
            head = await hub.receive_json()
            headers = {k: v for k, v in head["headers"].items() if k.lower() not in DROP_HEADERS}
            headers["X-Agent-Internal"] = INTERNAL_TOKEN
            if head.get("host"):
                headers["Host"] = head["host"]
            if head["ws"]:
                await serve_websocket(local_session, hub, head["path"], headers)
            else:
                await serve_http(local_session, hub, head, headers)
    except Exception as error:  # noqa: BLE001 - never log headers or tokens
        status = getattr(error, "status", "")
        log(f"request failed ({type(error).__name__} {status})")


async def stay_connected(hub_session, local_session, hub_url, link):
    auth = {"Authorization": f"Bearer {link['server_id']}.{link['secret']}"}
    _update_ctx["hub_session"] = hub_session
    _update_ctx["hub_url"] = hub_url
    _update_ctx["auth"] = auth
    stop_event = _update_ctx["stop_event"]
    delay = 1
    while not stop_event.is_set():
        watch_task = None
        try:
            async with hub_session.ws_connect(
                hub_url + "agent/control", headers=auth, heartbeat=25,
            ) as control:
                async def _watch_stop():
                    await stop_event.wait()
                    await control.close()

                watch_task = asyncio.create_task(_watch_stop())
                await control.send_json({
                    "op": "hello",
                    "version": VERSION,
                    "capabilities": ["host"],
                    "os": get_os_pretty_name(),
                    "hostname": socket.gethostname(),
                })
                pending_file = DATA_DIR / "update-pending.json"
                if pending_file.is_file():
                    pinfo = _read_json_safe(pending_file)
                    if pinfo and str(pinfo.get("target_version") or "") == VERSION:
                        pending_file.unlink(missing_ok=True)
                        log(f"update to {VERSION} confirmed online")
                log("online")
                delay = 1
                asyncio.ensure_future(_mon_on_connect(control))
                async for msg in control:
                    if msg.type != WSMsgType.TEXT:
                        continue
                    message = json.loads(msg.data)
                    if message.get("op") == "open":
                        asyncio.ensure_future(
                            serve(hub_session, local_session, hub_url, auth, message["id"]))
                    elif message.get("op") == "unlinked":
                        HUB_STATE.unlink(missing_ok=True)
                        log("removed from its account in the app; no longer reachable")
                        return
            if stop_event.is_set():
                return
            log("connection to hub closed; reconnecting")
        except aiohttp.WSServerHandshakeError as error:
            if error.status == 401:
                HUB_STATE.unlink(missing_ok=True)
                log("the hub no longer knows this server; add it again with a new code")
                return
            log(f"hub refused ({error.status}); retrying")
        except (aiohttp.ClientError, OSError, asyncio.TimeoutError) as error:
            if stop_event.is_set():
                return
            log(f"hub unreachable ({error!r}); retrying in {delay} s")
        finally:
            _mon["control"] = None
            if watch_task is not None:
                watch_task.cancel()
        if stop_event.is_set():
            return
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=delay)
            return
        except asyncio.TimeoutError:
            pass
        delay = min(delay * 2, 30)


async def run_agent(claim_only=False):
    timeout = aiohttp.ClientTimeout(total=None, sock_connect=15)
    target_timeout = aiohttp.ClientTimeout(total=None, sock_connect=PORT_CONNECT_TIMEOUT)
    async with aiohttp.ClientSession(
        timeout=timeout, auto_decompress=False, cookie_jar=aiohttp.DummyCookieJar(),
    ) as hub_session:
        link = json.loads(HUB_STATE.read_text()) if HUB_STATE.exists() else None
        hub_url = hub_url_for(link)
        code = os.environ.get("CLAIM_CODE", "").strip()
        if link is None or (claim_only and code):
            if not code or not hub_url.startswith("http"):
                log("not linked and CLAIM_CODE / HUB_URL not set")
                return 1
            link = await claim(hub_session, hub_url, code)
            if link is None:
                return 1
        elif not hub_url.startswith("http"):
            log("HUB_URL missing from state and environment")
            return 1
        if claim_only:
            return 0

        hub_port = urlparse(hub_url).port
        if hub_port and 1 <= hub_port <= 65535:
            DENIED_FORWARD_PORTS.add(hub_port)

        SOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
        SOCK_PATH.unlink(missing_ok=True)
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        _prune_old_jobs()
        _prune_expired_ai_sessions()
        _rotate_agent_logs()

        _update_ctx["stop_event"] = asyncio.Event()
        _update_ctx["restart_requested"] = False
        _update_ctx["lock"] = asyncio.Lock()

        async with aiohttp.ClientSession(
            timeout=target_timeout, auto_decompress=False, cookie_jar=aiohttp.DummyCookieJar(),
        ) as target_session:
            app = build_internal_app()
            app["target_session"] = target_session
            runner = web.AppRunner(app, access_log=None)
            await runner.setup()
            site = web.UnixSite(runner, str(SOCK_PATH))
            await site.start()
            os.chmod(SOCK_PATH, 0o600)

            local_conn = aiohttp.UnixConnector(path=str(SOCK_PATH))
            async with aiohttp.ClientSession(
                connector=local_conn, timeout=timeout, auto_decompress=False,
                cookie_jar=aiohttp.DummyCookieJar(),
            ) as local_session:
                update_task = asyncio.create_task(_update_check_loop())
                hygiene_task = asyncio.create_task(_hygiene_loop())
                _mon["checks_changed"] = asyncio.Event()
                _mon["flush_lock"] = asyncio.Lock()
                mon_task = asyncio.create_task(_mon_loop())
                checks_task = asyncio.create_task(_mon_checks_loop())
                _guard_recover_on_start()
                backup_task = asyncio.create_task(_backup_loop())
                cron_task = asyncio.create_task(_cron_watch_loop())
                try:
                    await stay_connected(hub_session, local_session, hub_url, link)
                finally:
                    update_task.cancel()
                    hygiene_task.cancel()
                    mon_task.cancel()
                    checks_task.cancel()
                    backup_task.cancel()
                    cron_task.cancel()
                    await asyncio.gather(update_task, hygiene_task, mon_task, checks_task, backup_task, cron_task,
                                         return_exceptions=True)
                    await runner.cleanup()
                    SOCK_PATH.unlink(missing_ok=True)
    return 0


def main():
    parser = argparse.ArgumentParser(description="My Servers native host agent")
    parser.add_argument("--claim-only", action="store_true",
                        help="Claim CLAIM_CODE into HUB_STATE and exit.")
    parser.add_argument("--job-runner", metavar="JOB_ID",
                        help="Internal transient-unit job runner entrypoint.")
    parser.add_argument("--update-watchdog", action="store_true",
                        help="Internal rollback watchdog for self-update.")
    parser.add_argument("--rollback-if-expired", action="store_true",
                        help="Internal ExecStartPre check for expired pending update.")
    parser.add_argument("--cron-run", metavar="TASK_ID", help="Internal: run one scheduled task and record it.")
    parser.add_argument("--cron-trigger", default="cron", choices=("cron", "manual"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.cron_run:
        rc = _cron_run_once(args.cron_run, args.cron_trigger) if _CRON_ID_RE.match(args.cron_run) else 2
    elif args.update_watchdog:
        rc = _run_update_watchdog()
    elif args.rollback_if_expired:
        rc = _rollback_if_expired()
    elif args.job_runner:
        rc = asyncio.run(_run_job_runner_async(args.job_runner))
    else:
        rc = asyncio.run(run_agent(claim_only=args.claim_only))
        if _update_ctx.get("restart_requested"):
            if _systemd_active():
                subprocess.Popen(
                    ["/bin/sh", "-c", "systemctl daemon-reload >/dev/null 2>&1 || true; exec systemctl restart myservers-host"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                    close_fds=True,
                )
                time.sleep(2.0)
                sys.exit(0)
            else:
                os.execv(sys.executable, [sys.executable, "-u", str(INSTALL_DIR / "host_agent.py")])
    if rc:
        sys.exit(rc)


if __name__ == "__main__":
    main()
