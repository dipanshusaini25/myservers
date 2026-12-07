#!/usr/bin/env python3
"""Isolated regression suite for hub, host agent, ports (Phase 3), and AI/Web Push (Phase 4)."""
import argparse
import asyncio
import base64
import hashlib
import io
import json
import os
import pathlib
import secrets
import shutil
import subprocess
import tarfile
import time
from pathlib import Path

import aiohttp
from aiohttp import WSMsgType, web

from common import (
    CheckRunner,
    assert_eq,
    assert_true,
    hub_req,
    mcp_call,
    pick_free_ports,
    wait_for,
    wait_http_ready,
)


def run_cmd(cmd, check=True):
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def make_local_target_app(port_holder):
    """Test HTTP + WebSocket target bound on 127.0.0.1 for Phase 3 port-forwarding tests."""
    app = web.Application()

    async def hello(request):
        return web.json_response({
            "method": request.method,
            "path": request.path_qs,
            "headers": {k.lower(): v for k, v in request.headers.items()},
            "cookie": request.headers.get("Cookie", ""),
        })

    async def echo_post(request):
        body = await request.read()
        return web.json_response({
            "method": request.method,
            "len": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
            "text": body.decode("utf-8", "replace"),
        })

    async def redirect_me(request):
        p = port_holder["port"]
        return web.Response(
            status=302,
            headers={"Location": f"http://127.0.0.1:{p}/hello?from=redir"},
        )

    async def set_cookie(request):
        resp = web.Response(text="cookies-set")
        resp.headers.add("Set-Cookie", "hub_session=forged_hub; Path=/; HttpOnly")
        resp.headers.add("Set-Cookie", "ms_port=forged_port; Path=/; HttpOnly")
        resp.headers.add("Set-Cookie", "app_sess=good_app_cookie; Path=/")
        return resp

    async def large_blob(request):
        size = int(request.query.get("size", str(8 * 1024 * 1024)))
        chunk = (b"MSPORTTEST012345" * 4096)[:65536]
        resp = web.StreamResponse(status=200, headers={"Content-Type": "application/octet-stream"})
        await resp.prepare(request)
        rem = size
        while rem > 0:
            part = chunk if rem >= len(chunk) else chunk[:rem]
            await resp.write(part)
            rem -= len(part)
        await resp.write_eof()
        return resp

    async def ws_echo(request):
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        async for msg in ws:
            if msg.type == WSMsgType.TEXT:
                await ws.send_str("echo:" + msg.data)
            elif msg.type == WSMsgType.BINARY:
                await ws.send_bytes(b"bin:" + msg.data)
        return ws

    app.add_routes([
        web.get("/hello", hello),
        web.post("/echo", echo_post),
        web.get("/redirect", redirect_me),
        web.get("/setcookie", set_cookie),
        web.get("/large", large_blob),
        web.get("/ws", ws_echo),
    ])
    return app


async def main_async(args):
    suites = set(args.suites)
    results_path = Path(args.results)
    work_dir = Path(args.workdir)
    src_dir = Path(args.srcdir)

    hub_port, port_fwd_port, mock_push_port, app_port = pick_free_ports(4)
    hub_url = f"http://127.0.0.1:{hub_port}/"
    hub_origin = f"http://127.0.0.1:{hub_port}"
    port_origin = f"http://127.0.0.1:{port_fwd_port}"

    hub_data_dir = work_dir / "hub-data"
    hub_data_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(hub_data_dir, 0o777)

    host_sb = work_dir / "host-sandbox"
    for d in ("etc", "run", "data", "data/jobs", "data/ai-sessions", "data/config-backups"):
        (host_sb / d).mkdir(parents=True, exist_ok=True)
    scratch_dir = work_dir / "scratch"
    scratch_dir.mkdir(parents=True, exist_ok=True)
    prot_dir = work_dir / "protected-dir"
    prot_dir.mkdir(parents=True, exist_ok=True)
    fake_dir = work_dir / "fakes"
    (fake_dir / "ufw-rules").mkdir(parents=True, exist_ok=True)
    (fake_dir / "ufw-rules/user.rules").write_text("*filter\n### RULES ###\n### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\nCOMMIT\n")
    (fake_dir / "ufw-rules/user6.rules").write_text("*filter\n### RULES ###\nCOMMIT\n")
    (fake_dir / "sshd_config").write_text("Port 22\nPermitRootLogin prohibit-password\n")
    (fake_dir / "ufw").write_text(
        "#!/bin/bash\n"
        f"D={str(fake_dir)!r}\n"
        'echo "$*" >> "$D/ufw-calls.log"\n'
        'case "$1" in\n'
        '  status) echo "Status: active"; echo; echo "To Action From"; echo "-- ------ ----"; echo "22/tcp ALLOW Anywhere";;\n'
        '  reload) echo "Firewall reloaded";;\n'
        '  delete) shift; echo "### deleted ### $*" >> "$D/ufw-rules/user.rules"; echo "Rule deleted";;\n'
        '  *) echo "### tuple ### $*" >> "$D/ufw-rules/user.rules"; echo "Rule added";;\n'
        'esac\n')
    (fake_dir / "sshd").write_text(
        "#!/bin/bash\n"
        'f="$3"\n'
        'if grep -q BADDIRECTIVE "$f"; then echo "$f: line 2: Bad configuration option: BADDIRECTIVE" >&2; exit 255; fi\n'
        'exit 0\n')
    (fake_dir / "cron.d").mkdir(parents=True, exist_ok=True)
    (fake_dir / "cron.daily").mkdir(parents=True, exist_ok=True)
    (fake_dir / "cron.daily/logrotate").write_text("#!/bin/sh\n")
    (fake_dir / "cron.d/kit-system").write_text("17 * * * * www-data /usr/bin/true kit-system-line\n")
    (fake_dir / "crontab-root.txt").write_text("MAILTO=\"\"\n# a comment\n0 4 * * * /usr/bin/true kit-root-line\n")
    (fake_dir / "crontab").write_text(
        "#!/bin/bash\n"
        f"F={str(fake_dir / 'crontab-root.txt')!r}\n"
        'case "$1" in\n'
        '  -l) [ -f "$F" ] && cat "$F" || { echo "no crontab for root" >&2; exit 1; };;\n'
        '  -) cat > "$F";;\n'
        '  *) exit 2;;\n'
        'esac\n')
    os.chmod(fake_dir / "crontab", 0o755)
    os.chmod(fake_dir / "ufw", 0o755)
    os.chmod(fake_dir / "sshd", 0o755)

    # Ensure workspace-hub:kit-test exists (built by remote_run.sh or here if invoked standalone).
    chk_img = run_cmd(["docker", "image", "inspect", "workspace-hub:kit-test"], check=False)
    if chk_img.returncode != 0:
        raise RuntimeError("workspace-hub:kit-test image is not built")

    # Start myservers-test-hub container.
    run_cmd(["docker", "rm", "-f", "myservers-test-hub"], check=False)
    run_cmd([
        "docker", "run", "-d", "--name", "myservers-test-hub",
        "--cpus=0.5", "--memory=256m", "--pids-limit=128",
        "-p", f"127.0.0.1:{hub_port}:{hub_port}",
        "-p", f"127.0.0.1:{port_fwd_port}:{port_fwd_port}",
        "-v", f"{hub_data_dir}:/data",
        "-e", f"PORT={hub_port}",
        "-e", "DB=/data/hub.db",
        "-e", f"PUBLIC_URL={hub_url}",
        "-e", f"PORT_LISTEN=0.0.0.0:{port_fwd_port}",
        "-e", f"PORT_PUBLIC_URL={port_origin}",
        "-e", "APPROVAL_WAIT=2",
        "-e", "FORWARD_DENY=19998",
        "workspace-hub:kit-test",
    ])

    await wait_http_ready(hub_url, timeout_s=25)

    # Start mock push endpoint inside myservers-test-hub if AI suite is enabled.
    mock_push_log = hub_data_dir / "mock_push.jsonl"
    if "ai" in suites:
        run_cmd(["docker", "cp", str(Path(__file__).with_name("mock_push.py")), "myservers-test-hub:/tmp/mock_push.py"])
        run_cmd([
            "docker", "exec", "-d", "myservers-test-hub",
            "python3", "/tmp/mock_push.py", str(mock_push_port), "/data/mock_push.jsonl",
        ])
        await asyncio.sleep(0.4)

    # Start test transient unit and test container if host or ai suite is enabled.
    if suites & {"host", "ai"}:
        run_cmd(["systemctl", "stop", "myservers-test-svc.service"], check=False)
        run_cmd(["systemctl", "reset-failed", "myservers-test-svc.service"], check=False)
        run_cmd([
            "systemd-run", "--unit=myservers-test-svc", "--description=MyServers Test Unit",
            "/bin/sleep", "300",
        ])
        run_cmd(["docker", "rm", "-f", "myservers-test-prot"], check=False)
        run_cmd([
            "docker", "run", "-d", "--name", "myservers-test-prot",
            "--cpus=0.1", "--memory=32m", "debian:bookworm-slim", "sleep", "300",
        ])

    # Start local HTTP+WS target app if ports suite is enabled.
    target_runner = None
    if "ports" in suites:
        port_holder = {"port": app_port}
        t_app = make_local_target_app(port_holder)
        target_runner = web.AppRunner(t_app, access_log=None)
        await target_runner.setup()
        await web.TCPSite(target_runner, "127.0.0.1", app_port).start()

    agent_proc = None
    jar = aiohttp.CookieJar(unsafe=True)
    timeout = aiohttp.ClientTimeout(total=120)

    try:
        async with aiohttp.ClientSession(cookie_jar=jar, timeout=timeout) as sess:
            # Shared account setup (unless hub suite runs its own signup test first).
            main_email = f"kit-{secrets.token_hex(4)}@example.com"
            main_pw = "TestPass!23456"
            host_sid = None

            async def ensure_signed_up_and_host_online():
                nonlocal agent_proc, host_sid
                if host_sid:
                    return host_sid
                # Check if logged in already
                st, _, _, me_d, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/me")
                if st != 200:
                    st, _, _, d, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", "/api/signup",
                        {"email": main_email, "password": main_pw},
                    )
                    assert_eq(st, 200, f"signup failed: {d}")

                st, _, _, code_d, _ = await hub_req(sess, hub_url, hub_origin, "POST", "/api/codes")
                assert_eq(st, 200, f"new_code failed: {code_d}")
                code = code_d["code"]

                agent_env = os.environ.copy()
                agent_env.update({
                    "HUB_URL": hub_url,
                    "HUB_STATE": str(host_sb / "etc/hub.json"),
                    "SOCK_PATH": str(host_sb / "run/agent.sock"),
                    "DATA_DIR": str(host_sb / "data"),
                    "JOBS_DIR": str(host_sb / "data/jobs"),
                    "AI_SESSIONS_DIR": str(host_sb / "data/ai-sessions"),
                    "CONFIG_BACKUP_DIR": str(host_sb / "data/config-backups"),
                    "TMUX_SOCKET": "myservers-test",
                    "JOB_SLICE": "myservers-test-jobs.slice",
                    "JOB_UNIT_PREFIX": "myservers-test-job-",
                    "TERM_SLICE": "myservers-test-term.slice",
                    "TERM_UNIT_PREFIX": "myservers-test-term-",
                    "EXTRA_PROTECTED_UNITS": "myservers-test-svc*",
                    "EXTRA_PROTECTED_CONTAINERS": "myservers-test-prot",
                    "EXTRA_PROTECTED_PATHS": str(prot_dir),
                    "FORWARD_DENY": "19998",
                    "MONITOR_INTERVAL": "2",
                    "MONITOR_MIN_CHECK_INTERVAL": "2",
                    "MONITOR_UNIT_CHECK_SECONDS": "6",
                    "MONITOR_SAVE_SECONDS": "30",
                    "UFW_BIN": str(fake_dir / "ufw"),
                    "UFW_RULES_DIR": str(fake_dir / "ufw-rules"),
                    "SSHD_BIN": str(fake_dir / "sshd"),
                    "SSHD_CONFIG": str(fake_dir / "sshd_config"),
                    "SSH_RELOAD_CMD": "true",
                    "SSH_ACTIVE_CMD": "true",
                    "GUARD_CONFIRM_SECONDS": "4",
                    "BACKUP_ROOT": str(fake_dir / "backups"),
                    "BACKUP_TICK_SECONDS": "3600",
                    "APPS_PREFIX": "mskit-",
                    "APPS_DATA_DIR": str(fake_dir / "apps"),
                    "APPS_NGINX_DIR": str(fake_dir / "nginx-sites"),
                    "APPS_NGINX_TEST_CMD": "true",
                    "APPS_NGINX_RELOAD_CMD": "true",
                    "CRON_D_DIR": str(fake_dir / "cron.d"),
                    "CRON_FILE_NAME": "myservers-kit",
                    "CRONTAB_BIN": str(fake_dir / "crontab"),
                    "SYSTEM_CRONTAB": str(fake_dir / "no-system-crontab"),
                    "CRON_PERIODIC_ROOT": str(fake_dir),
                    "CRON_ACTIVE_CMD": "true",
                    "CRON_WATCH_SECONDS": "2",
                })

                host_py = str(src_dir / "host/host_agent.py")
                claim_env = dict(agent_env, CLAIM_CODE=code)
                cres = subprocess.run(
                    ["python3", "-u", host_py, "--claim-only"],
                    env=claim_env, capture_output=True, text=True, check=False,
                )
                assert_eq(cres.returncode, 0, f"claim-only failed: {cres.stdout} {cres.stderr}")

                log_fh = open(work_dir / "host-agent.log", "wb")
                agent_proc = subprocess.Popen(
                    ["nice", "-n", "15", "python3", "-u", host_py],
                    env=agent_env,
                    stdout=log_fh,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
                (work_dir / "pids").mkdir(parents=True, exist_ok=True)
                (work_dir / "pids/host_agent.pid").write_text(str(agent_proc.pid))

                async def _wait_online():
                    st2, _, _, srvs, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/servers")
                    if st2 != 200 or not srvs:
                        return None
                    for s in srvs:
                        if s.get("online") and "host" in s.get("capabilities", []):
                            return s
                    return None

                srv = await wait_for(_wait_online, timeout_s=20, desc="host agent online")
                host_sid = srv["id"]
                return host_sid

            # =============================================================== HUB SUITE
            if "hub" in suites:
                hr = CheckRunner("hub", results_path)

                async def check_signup_login_logout():
                    # Invalid email / short pw
                    st, _, _, _, _ = await hub_req(sess, hub_url, hub_origin, "POST", "/api/signup", {"email": "bad", "password": "123"})
                    assert_eq(st, 400, "invalid email")
                    st, _, _, _, _ = await hub_req(sess, hub_url, hub_origin, "POST", "/api/signup", {"email": main_email, "password": "short"})
                    assert_eq(st, 400, "short password")
                    # Valid signup
                    st, _, _, d, _ = await hub_req(sess, hub_url, hub_origin, "POST", "/api/signup", {"email": main_email, "password": main_pw})
                    assert_eq(st, 200, f"signup: {d}")
                    # Duplicate signup
                    st, _, _, _, _ = await hub_req(sess, hub_url, hub_origin, "POST", "/api/signup", {"email": main_email, "password": main_pw})
                    assert_eq(st, 409, "duplicate signup")
                    # /api/me
                    st, _, _, me_d, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/me")
                    assert_eq(st, 200)
                    assert_eq(me_d["email"], main_email)
                    assert_eq(me_d["reauth_active"], False)
                    # Logout
                    st, _, _, _, _ = await hub_req(sess, hub_url, hub_origin, "POST", "/api/logout")
                    assert_eq(st, 200)
                    st, _, _, _, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/me")
                    assert_eq(st, 401, "after logout")
                    # Wrong login
                    st, _, _, _, _ = await hub_req(sess, hub_url, hub_origin, "POST", "/api/login", {"email": main_email, "password": "wrongpassword"})
                    assert_eq(st, 401, "wrong password")
                    # Good login
                    st, _, _, _, _ = await hub_req(sess, hub_url, hub_origin, "POST", "/api/login", {"email": main_email, "password": main_pw})
                    assert_eq(st, 200, "good login")
                    return "signup/login/logout/me ok"

                async def check_cookie_flags():
                    async with aiohttp.ClientSession(timeout=timeout) as raw_s:
                        async with raw_s.post(
                            hub_url.rstrip("/") + "/api/login",
                            json={"email": main_email, "password": main_pw},
                            headers={
                                "Origin": hub_origin,
                                "X-Forwarded-Proto": "https",
                                "X-Forwarded-Prefix": "/hub/",
                            },
                        ) as resp:
                            assert_eq(resp.status, 200)
                            sc = resp.headers.get("Set-Cookie", "")
                            scl = sc.lower()
                            assert_true("hub_session=" in scl, f"missing cookie name: {sc}")
                            assert_true("httponly" in scl, f"missing HttpOnly: {sc}")
                            assert_true("samesite=strict" in scl, f"missing SameSite=Strict: {sc}")
                            assert_true("secure" in scl, f"missing Secure under https: {sc}")
                            assert_true("path=/hub/" in scl, f"missing Path=/hub/: {sc}")
                            return "HttpOnly; SameSite=Strict; Secure; Path=/hub/"

                async def check_csrf_rules():
                    # Missing Origin & Referer -> 403
                    async with aiohttp.ClientSession(cookie_jar=jar, timeout=timeout) as s2:
                        async with s2.post(hub_url.rstrip("/") + "/api/codes") as r:
                            assert_eq(r.status, 403, "missing origin/referer")
                        async with s2.post(hub_url.rstrip("/") + "/api/codes", headers={"Origin": "https://evil.example"}) as r:
                            assert_eq(r.status, 403, "evil origin")
                        async with s2.post(hub_url.rstrip("/") + "/api/codes", headers={"Origin": hub_origin + "/extra"}) as r:
                            assert_eq(r.status, 403, "origin with path")
                        async with s2.post(hub_url.rstrip("/") + "/api/codes", headers={"Referer": "https://evil.example/x"}) as r:
                            assert_eq(r.status, 403, "evil referer")
                        async with s2.post(hub_url.rstrip("/") + "/api/codes", headers={"Referer": hub_origin + "/page"}) as r:
                            assert_eq(r.status, 200, "valid referer fallback")
                        # WS Origin check (must get 403 on bad origin before reaching agent)
                        async with s2.get(
                            hub_url.rstrip("/") + "/s/nonexistent/api/term/x/ws",
                            headers={"Connection": "Upgrade", "Upgrade": "websocket", "Origin": "https://evil.example"},
                        ) as r:
                            assert_eq(r.status, 403, "WS evil origin")
                        async with s2.get(
                            hub_url.rstrip("/") + "/s/nonexistent/api/term/x/ws",
                            headers={"Connection": "Upgrade", "Upgrade": "websocket"},
                        ) as r:
                            assert_eq(r.status, 403, "WS missing origin")
                    return "POST/WS Origin+Referer enforced"

                async def check_rate_limits():
                    # Use isolated X-Real-IPs so test runner IP is not blocked.
                    for i in range(10):
                        st, _, _, _, _ = await hub_req(
                            sess, hub_url, hub_origin, "POST", "/api/login",
                            {"email": main_email, "password": "wrongpw999"},
                            headers={"X-Real-IP": "203.0.113.99"},
                        )
                        assert_eq(st, 401, f"login fail #{i+1}")
                    st, _, _, _, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", "/api/login",
                        {"email": main_email, "password": "wrongpw999"},
                        headers={"X-Real-IP": "203.0.113.99"},
                    )
                    assert_eq(st, 429, "login rate limit 11th attempt")

                    for i in range(20):
                        st, _, _, _, _ = await hub_req(
                            sess, hub_url, hub_origin, "POST", "/agent/claim",
                            {"code": "ZZZZZZ"},
                            headers={"X-Real-IP": "203.0.113.98"},
                        )
                        assert_eq(st, 400, f"claim fail #{i+1}")
                    st, _, _, _, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", "/agent/claim",
                        {"code": "ZZZZZZ"},
                        headers={"X-Real-IP": "203.0.113.98"},
                    )
                    assert_eq(st, 429, "claim rate limit 21st attempt")
                    return "login 10/429, claim 20/429"

                async def check_pairing_list_rename():
                    sid = await ensure_signed_up_and_host_online()
                    st, _, _, srvs, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/servers")
                    assert_eq(st, 200)
                    mine = next((s for s in srvs if s["id"] == sid), None)
                    assert_true(mine is not None and mine["online"], "server listed online")
                    assert_true("host" in mine["capabilities"], "host capability present")
                    assert_true(bool(mine["version"]), "version present")

                    new_name = "Test Host Renamed"
                    st, _, _, _, _ = await hub_req(sess, hub_url, hub_origin, "PATCH", f"/api/servers/{sid}", {"name": new_name})
                    assert_eq(st, 200)
                    st, _, _, srvs2, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/servers")
                    assert_eq(next(s for s in srvs2 if s["id"] == sid)["name"], new_name)

                    st, _, _, badges, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/servers/badges")
                    assert_eq(st, 200)
                    assert_true(sid in badges, "badge fetched for host server")
                    return f"sid={sid}, caps={mine['capabilities']}"

                async def check_reauth_gate():
                    sid = await ensure_signed_up_and_host_online()
                    # Before reauth -> 403 reauth_required on /api/fs and root terminal
                    st, _, _, d1, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid}/api/fs/list?path=/tmp")
                    assert_eq(st, 403, f"fs gated before reauth: {d1}")
                    assert_eq(d1.get("error"), "reauth_required")

                    st, _, _, d2, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/s/{sid}/api/term/sessions", {"user": "root"},
                    )
                    assert_eq(st, 403, f"root term gated before reauth: {d2}")
                    assert_eq(d2.get("error"), "reauth_required")

                    # Wrong password -> 401
                    st, _, _, _, _ = await hub_req(sess, hub_url, hub_origin, "POST", "/api/reauth", {"password": "bad"})
                    assert_eq(st, 401)
                    # Right password -> 200
                    st, _, _, rd, _ = await hub_req(sess, hub_url, hub_origin, "POST", "/api/reauth", {"password": main_pw})
                    assert_eq(st, 200)
                    assert_eq(rd.get("expires_in"), 900)

                    st, _, _, me_d, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/me")
                    assert_eq(me_d.get("reauth_active"), True)

                    st, _, _, fs_d, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid}/api/fs/list?path=/tmp")
                    assert_eq(st, 200, f"fs allowed after reauth: {fs_d}")
                    return "gate 403->200 (15m)"

                async def check_activity_approvals_audit():
                    st1, _, _, act, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/activity")
                    assert_eq(st1, 200)
                    assert_true(isinstance(act, list), "activity is list")
                    st2, _, _, app_l, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/approvals")
                    assert_eq(st2, 200)
                    assert_true(isinstance(app_l, list), "approvals is list")
                    st3, _, _, aud, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/audit")
                    assert_eq(st3, 200)
                    assert_true(isinstance(aud, list) and len(aud) >= 3, f"audit entries: {len(aud)}")
                    return f"audit={len(aud)} entries"

                await hr.run_async("hub.signup_login_logout", check_signup_login_logout)
                await hr.run_async("hub.cookie_flags", check_cookie_flags)
                await hr.run_async("hub.csrf_origin_referer", check_csrf_rules)
                await hr.run_async("hub.rate_limits", check_rate_limits)
                await hr.run_async("hub.pairing_list_rename", check_pairing_list_rename)
                await hr.run_async("hub.reauth_gate", check_reauth_gate)
                await hr.run_async("hub.activity_approvals_audit", check_activity_approvals_audit)

            # Ensure host online & reauth unlocked if hub suite wasn't run
            if suites & {"host", "ports", "ai"}:
                sid = await ensure_signed_up_and_host_online()
                st, _, _, me_d, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/me")
                if not (me_d or {}).get("reauth_active"):
                    st, _, _, _, _ = await hub_req(sess, hub_url, hub_origin, "POST", "/api/reauth", {"password": main_pw})
                    assert_eq(st, 200, "unlock reauth")

            # =============================================================== HOST SUITE
            if "host" in suites:
                hor = CheckRunner("host", results_path)

                async def check_terminal_tmux():
                    st, _, _, ud, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid}/api/term/users")
                    assert_eq(st, 200)
                    assert_true(any(u["name"] == "root" for u in ud["users"]), "root in term users")

                    st, _, _, td, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/s/{sid}/api/term/sessions",
                        {"user": "root", "cols": 80, "rows": 24, "cwd": str(scratch_dir), "name": "kit-term"},
                    )
                    assert_eq(st, 200, f"create term: {td}")
                    tid = td["id"]

                    st, _, _, rd, _ = await hub_req(
                        sess, hub_url, hub_origin, "PATCH", f"/s/{sid}/api/term/sessions/{tid}",
                        {"name": "kit-term-renamed"},
                    )
                    assert_eq(st, 200)
                    assert_eq(rd["name"], "kit-term-renamed")

                    ws_url = hub_url.rstrip("/") + f"/s/{sid}/api/term/{tid}/ws?cols=80&rows=24"
                    async with sess.ws_connect(ws_url, headers={"Origin": hub_origin}) as ws:
                        first = await ws.receive_json(timeout=10)
                        assert_eq(first.get("op"), "ready")
                        await ws.send_json({"op": "ping", "t": 77})
                        await ws.send_json({"op": "resize", "cols": 100, "rows": 30})
                        await asyncio.sleep(0.2)
                        await ws.send_bytes(b"echo __KIT_TERM_1__ && stty size\n")

                        got_pong = False
                        buf = b""
                        deadline = time.monotonic() + 10
                        while time.monotonic() < deadline:
                            msg = await ws.receive(timeout=5)
                            if msg.type == WSMsgType.TEXT:
                                j = json.loads(msg.data)
                                if j.get("op") == "pong" and j.get("t") == 77:
                                    got_pong = True
                            elif msg.type == WSMsgType.BINARY:
                                buf += msg.data
                                if b"__KIT_TERM_1__" in buf and b"30 100" in buf and got_pong:
                                    break
                        assert_true(got_pong, "did not receive pong")
                        assert_true(b"__KIT_TERM_1__" in buf, f"missing marker in PTY output: {buf!r}")
                        assert_true(b"30 100" in buf, f"resize 30x100 not reflected in stty size: {buf!r}")

                    # Disconnect and verify tmux session still exists, then reattach
                    st, _, _, slist, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid}/api/term/sessions")
                    assert_eq(st, 200)
                    assert_true(any(s["id"] == tid for s in slist["sessions"]), "session vanished after WS close")

                    async with sess.ws_connect(ws_url, headers={"Origin": hub_origin}) as ws2:
                        first2 = await ws2.receive_json(timeout=10)
                        assert_eq(first2.get("op"), "ready")
                        await ws2.send_bytes(b"echo __KIT_REATTACH_OK__\n")
                        buf2 = b""
                        deadline = time.monotonic() + 8
                        while time.monotonic() < deadline:
                            msg = await ws2.receive(timeout=5)
                            if msg.type == WSMsgType.BINARY:
                                buf2 += msg.data
                                if b"__KIT_REATTACH_OK__" in buf2:
                                    break
                        assert_true(b"__KIT_REATTACH_OK__" in buf2, "reattach output missing")

                    st, _, _, _, _ = await hub_req(sess, hub_url, hub_origin, "DELETE", f"/s/{sid}/api/term/sessions/{tid}")
                    assert_eq(st, 200)
                    return "open/resize 100x30/reattach ok"

                async def check_files_chunked_20mb():
                    sub_dir = scratch_dir / "fs20"
                    st, _, _, _, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid}/api/fs/mkdir", {"path": str(sub_dir)})
                    assert_eq(st, 200)
                    st, _, _, ld, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid}/api/fs/list?path={scratch_dir}")
                    assert_eq(st, 200)
                    assert_true(any(e["name"] == "fs20" and e["is_dir"] for e in ld["entries"]), "mkdir missing in list")

                    size_bytes = 20 * 1024 * 1024
                    block = os.urandom(1024 * 1024)
                    payload = block * 20
                    expected_sha = hashlib.sha256(payload).hexdigest()

                    t0 = time.monotonic()
                    st, _, _, init_d, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/s/{sid}/api/fs/upload/init",
                        {"dir": str(sub_dir), "name": "blob20.bin", "size": size_bytes, "overwrite": True},
                    )
                    assert_eq(st, 200, f"upload init: {init_d}")
                    uid = init_d["upload_id"]
                    csz = init_d["chunk_size"]

                    offset = 0
                    while offset < size_bytes:
                        part = payload[offset:offset + csz]
                        async with sess.put(
                            hub_url.rstrip("/") + f"/s/{sid}/api/fs/upload/{uid}?offset={offset}",
                            data=part,
                            headers={"Origin": hub_origin},
                        ) as resp:
                            assert_eq(resp.status, 200, f"chunk at {offset}")
                        offset += len(part)

                    st, _, _, fin_d, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/s/{sid}/api/fs/upload/{uid}/finish",
                    )
                    assert_eq(st, 200, f"upload finish: {fin_d}")
                    assert_eq(fin_d["size"], size_bytes)

                    dl_hasher = hashlib.sha256()
                    dl_bytes = 0
                    async with sess.get(hub_url.rstrip("/") + f"/s/{sid}/api/fs/download?path={sub_dir}/blob20.bin") as resp:
                        assert_eq(resp.status, 200)
                        async for chunk in resp.content.iter_chunked(262144):
                            dl_hasher.update(chunk)
                            dl_bytes += len(chunk)
                    assert_eq(dl_bytes, size_bytes, "downloaded size mismatch")
                    assert_eq(dl_hasher.hexdigest(), expected_sha, "20 MB sha256 mismatch")

                    # Clean up the 20 MB test file right away
                    st, _, _, _, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/s/{sid}/api/fs/delete",
                        {"paths": [str(sub_dir)]},
                    )
                    assert_eq(st, 200)
                    return f"20 MB sha256 ok ({time.monotonic() - t0:.2f}s)"

                async def check_files_ops_guards():
                    fdir = scratch_dir / "ops"
                    await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid}/api/fs/mkdir", {"path": str(fdir)})
                    fpath = str(fdir / "script.sh")
                    st, _, _, _, _ = await hub_req(
                        sess, hub_url, hub_origin, "PUT", f"/s/{sid}/api/fs/write",
                        {"path": fpath, "content": "#!/bin/sh\necho v1\n", "create": True},
                    )
                    assert_eq(st, 200)
                    st, _, _, _, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/s/{sid}/api/fs/chmod",
                        {"path": fpath, "mode": "0755"},
                    )
                    assert_eq(st, 200)
                    # Overwrite preserves mode 0755
                    st, _, _, wd, _ = await hub_req(
                        sess, hub_url, hub_origin, "PUT", f"/s/{sid}/api/fs/write",
                        {"path": fpath, "content": "#!/bin/sh\necho v2\n", "create": False},
                    )
                    assert_eq(st, 200)
                    assert_eq(wd["mode_octal"], "0755", "write must preserve mode 0755")

                    # chown to daemon:daemon then back to root:root
                    st, _, _, _, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/s/{sid}/api/fs/chown",
                        {"path": fpath, "owner": "daemon", "group": "daemon"},
                    )
                    assert_eq(st, 200)
                    st, _, _, sd, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid}/api/fs/stat?path={fpath}")
                    assert_eq(sd["owner"], "daemon")
                    await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/s/{sid}/api/fs/chown",
                        {"path": fpath, "owner": "root", "group": "root"},
                    )

                    # copy + rename + tar.gz archive
                    copied = str(fdir / "copied.sh")
                    st, _, _, _, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/s/{sid}/api/fs/copy",
                        {"src": fpath, "dst": copied},
                    )
                    assert_eq(st, 200)
                    moved = str(fdir / "moved.sh")
                    st, _, _, _, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/s/{sid}/api/fs/rename",
                        {"src": copied, "dst": moved},
                    )
                    assert_eq(st, 200)

                    async with sess.get(hub_url.rstrip("/") + f"/s/{sid}/api/fs/archive?path={fdir}") as resp:
                        assert_eq(resp.status, 200)
                        tgz_bytes = await resp.read()
                    with tarfile.open(fileobj=io.BytesIO(tgz_bytes), mode="r:gz") as tf:
                        names = tf.getnames()
                        assert_true(any(n.endswith("script.sh") for n in names), f"tar missing script.sh: {names}")
                        assert_true(any(n.endswith("moved.sh") for n in names), f"tar missing moved.sh: {names}")

                    # Rename destination & delete guards
                    st, _, _, _, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/s/{sid}/api/fs/rename",
                        {"src": moved, "dst": "/etc/passwd", "overwrite": True},
                    )
                    assert_eq(st, 403, "rename dst /etc/passwd must be 403")
                    st, _, _, _, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/s/{sid}/api/fs/rename",
                        {"src": moved, "dst": "/usr/bin/myservers-test-nope"},
                    )
                    assert_eq(st, 403, "rename dst /usr/bin/* must be 403")
                    st, _, _, _, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/s/{sid}/api/fs/delete",
                        {"paths": ["/etc"]},
                    )
                    assert_eq(st, 403, "delete /etc must be 403")

                    await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid}/api/fs/delete", {"paths": [str(fdir)]})
                    return "chmod/chown/copy/tar.gz/guards ok"

                async def check_sys_read_and_logs():
                    st, _, _, svc_d, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid}/api/sys/services")
                    assert_eq(st, 200)
                    svcs = svc_d["services"]
                    assert_true(any(u["type"] == "service" for u in svcs), "no services listed")
                    assert_true(any(u["type"] == "timer" for u in svcs), "no timers listed")
                    test_u = next((u for u in svcs if u["name"] == "myservers-test-svc.service"), None)
                    assert_true(test_u is not None and test_u["protected"], "myservers-test-svc not marked protected")

                    st, _, _, det, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid}/api/sys/services/myservers-test-svc.service")
                    assert_eq(st, 200)
                    assert_eq(det["protected"], True)

                    st, _, _, pd, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid}/api/sys/processes")
                    assert_eq(st, 200)
                    assert_true(len(pd["processes"]) > 5, "process list too short")

                    st, _, _, dd, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid}/api/sys/docker")
                    assert_eq(st, 200)
                    assert_eq(dd["available"], True)
                    prot_c = next((c for c in dd["containers"] if c["name"] == "myservers-test-prot"), None)
                    assert_true(prot_c is not None and prot_c["protected"], "myservers-test-prot not marked protected")

                    # Live log tail WS with secret redaction
                    log_file = scratch_dir / "secret.log"
                    log_file.write_text(
                        "2026-12-02 normal log line\n"
                        "Authorization: Bearer SECRET_BEARER_TOKEN_XYZ\n"
                        "password=SuperSecretPassword99\n"
                        "key=srvai_FakeSecretKey123456789\n",
                        encoding="utf-8",
                    )
                    ws_url = hub_url.rstrip("/") + f"/s/{sid}/api/sys/logs/ws?kind=file&target={log_file}&lines=20"
                    collected = []
                    async with sess.ws_connect(ws_url, headers={"Origin": hub_origin}) as ws:
                        ready = await ws.receive_json(timeout=8)
                        assert_eq(ready.get("op"), "ready")
                        deadline = time.monotonic() + 5
                        while time.monotonic() < deadline:
                            try:
                                m = await ws.receive(timeout=1.5)
                            except asyncio.TimeoutError:
                                break
                            if m.type == WSMsgType.TEXT:
                                j = json.loads(m.data)
                                if j.get("op") == "lines":
                                    collected.extend(j["lines"])
                                    if len(collected) >= 4:
                                        break
                    joined = "\n".join(collected)
                    assert_true("[hidden]" in joined, f"redaction marker missing: {joined!r}")
                    for secret in ("SECRET_BEARER_TOKEN_XYZ", "SuperSecretPassword99", "srvai_FakeSecretKey123456789"):
                        assert_true(secret not in joined, f"secret leaked in logs: {secret}")
                    return f"svcs={len(svcs)}, procs={pd['total_count']}, redacted"

                async def check_protected_resources():
                    # Transient unit confirmation gate
                    st, _, _, d1, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/s/{sid}/api/sys/services/myservers-test-svc.service/action",
                        {"action": "stop"},
                    )
                    assert_eq(st, 409, f"protected unit stop without confirm: {d1}")
                    assert_eq(d1.get("error"), "confirm_required")

                    # Protected test container confirmation + remove block
                    st, _, _, d2, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/s/{sid}/api/sys/docker/myservers-test-prot/action",
                        {"action": "stop"},
                    )
                    assert_eq(st, 409, f"protected container stop without confirm: {d2}")
                    st, _, _, _, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/s/{sid}/api/sys/docker/myservers-test-prot/action",
                        {"action": "remove"},
                    )
                    assert_eq(st, 403, "protected container remove must be 403")

                    # Signal PID inside protected test container without confirm -> 409
                    cpid_res = run_cmd(["docker", "inspect", "-f", "{{.State.Pid}}", "myservers-test-prot"])
                    cpid = int(cpid_res.stdout.strip())
                    st, _, _, d3, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/s/{sid}/api/sys/processes/{cpid}/signal",
                        {"signal": "TERM"},
                    )
                    assert_eq(st, 409, f"protected container pid signal: {d3}")
                    assert_eq(d3.get("target"), "myservers-test-prot")

                    # Signal PID 1 -> 403
                    st, _, _, _, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/s/{sid}/api/sys/processes/1/signal",
                        {"signal": "TERM"},
                    )
                    assert_eq(st, 403, "PID 1 signal must be 403")
                    return "unit/container/pid1 protected"

                async def check_health_snapshot():
                    st, _, _, ov, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid}/api/sys/health/overview")
                    assert_eq(st, 200)
                    assert_true("disks" in ov and "memory" in ov, "overview missing fields")
                    st, _, _, sm, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid}/api/sys/health/summary")
                    assert_eq(st, 200)
                    assert_true("disk_max_pct" in sm, "summary missing disk_max_pct")
                    st, _, _, sn, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid}/api/sys/health/snapshot")
                    assert_eq(st, 200)
                    assert_true(len(sn.get("report_text", "")) > 50, "snapshot report_text empty")
                    st, _, _, cp, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid}/api/sys/health/cleanup/preview")
                    assert_eq(st, 200)
                    st, _, _, sd, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid}/api/sys/health/ssl-dns")
                    assert_eq(st, 200)
                    st, _, _, sc, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid}/api/sys/health/security")
                    assert_eq(st, 200)
                    return f"snapshot {sn.get('duration_s')}s, disk={sm.get('disk_max_pct')}%"

                await hor.run_async("host.terminal_tmux_reattach", check_terminal_tmux)
                await hor.run_async("host.files_chunked_20mb", check_files_chunked_20mb)
                await hor.run_async("host.files_ops_guards", check_files_ops_guards)
                await hor.run_async("host.sys_read_and_logs", check_sys_read_and_logs)
                await hor.run_async("host.protected_resources", check_protected_resources)
                await hor.run_async("host.health_snapshot", check_health_snapshot)

            # =============================================================== PORTS SUITE (Phase 3)
            if "ports" in suites:
                pr = CheckRunner("ports", results_path)

                async def check_ports_list():
                    st, _, _, pd, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid}/api/sys/ports")
                    assert_eq(st, 200)
                    entry = next((p for p in pd["ports"] if p["port"] == app_port), None)
                    assert_true(entry is not None, f"test app port {app_port} not in ports list")
                    assert_eq(entry["denied"], False)
                    assert_eq(entry["scheme"], "http")
                    return f"{len(pd['ports'])} listeners, {app_port}=http"

                async def check_ports_deny_list():
                    for dp in (22, 8095, 8096, hub_port, 19998):
                        st, _, _, _, _ = await hub_req(
                            sess, hub_url, hub_origin, "POST", f"/api/servers/{sid}/ports/{dp}/open",
                        )
                        assert_eq(st, 403, f"port {dp} should be denied")
                    return "22,8095,8096,hub,19998 denied"

                async def check_ticket_onetime():
                    st, _, _, od, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/api/servers/{sid}/ports/{app_port}/open",
                    )
                    assert_eq(st, 200, f"open port: {od}")
                    enter_url = od["url"]
                    async with aiohttp.ClientSession(timeout=timeout) as ps:
                        async with ps.get(enter_url, allow_redirects=False) as r1:
                            assert_eq(r1.status, 302, "first ticket enter")
                            assert_true("ms_port=" in r1.headers.get("Set-Cookie", ""), "missing ms_port cookie")
                        async with ps.get(enter_url, allow_redirects=False) as r2:
                            assert_eq(r2.status, 401, "replayed one-time ticket must fail")
                    return "one-time ticket + ms_port"

                async def check_ticket_expiry():
                    st, _, _, od, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/api/servers/{sid}/ports/{app_port}/open",
                    )
                    assert_eq(st, 200)
                    await asyncio.sleep(61.5)
                    async with aiohttp.ClientSession(timeout=timeout) as ps:
                        async with ps.get(od["url"], allow_redirects=False) as r:
                            assert_eq(r.status, 401, "expired ticket after 61.5s must fail")
                    return "expired after 61.5s"

                async def _open_port_cookie():
                    st, _, _, od, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/api/servers/{sid}/ports/{app_port}/open",
                    )
                    assert_eq(st, 200)
                    pjar = aiohttp.CookieJar(unsafe=True)
                    ps = aiohttp.ClientSession(cookie_jar=pjar, timeout=timeout)
                    async with ps.get(od["url"], allow_redirects=False) as r:
                        assert_eq(r.status, 302)
                        sc = r.headers.get("Set-Cookie", "")
                        ms_val = sc.split("ms_port=", 1)[1].split(";", 1)[0]
                    return ps, ms_val

                async def check_proxy_get_post_ws_large():
                    ps, ms_val = await _open_port_cookie()
                    try:
                        cookies = {"ms_port": ms_val}
                        async with ps.get(f"{port_origin}/hello?x=1", cookies=cookies) as r:
                            assert_eq(r.status, 200)
                            d = await r.json()
                            assert_eq(d["path"], "/hello?x=1")

                        msg_txt = "hello-port-post-" + secrets.token_hex(8)
                        async with ps.post(f"{port_origin}/echo", data=msg_txt.encode(), cookies=cookies) as r:
                            assert_eq(r.status, 200)
                            d = await r.json()
                            assert_eq(d["text"], msg_txt)

                        # Large 8 MB download
                        sz = 8 * 1024 * 1024
                        expected_chunk = (b"MSPORTTEST012345" * 4096)[:65536]
                        exp_h = hashlib.sha256()
                        rem = sz
                        while rem > 0:
                            part = expected_chunk if rem >= len(expected_chunk) else expected_chunk[:rem]
                            exp_h.update(part)
                            rem -= len(part)
                        got_h = hashlib.sha256()
                        got_len = 0
                        async with ps.get(f"{port_origin}/large?size={sz}", cookies=cookies) as r:
                            assert_eq(r.status, 200)
                            async for c in r.content.iter_chunked(262144):
                                got_h.update(c)
                                got_len += len(c)
                        assert_eq(got_len, sz)
                        assert_eq(got_h.hexdigest(), exp_h.hexdigest(), "large download sha256")

                        # WebSocket echo
                        async with ps.ws_connect(f"{port_origin}/ws", headers={"Cookie": f"ms_port={ms_val}"}) as ws:
                            await ws.send_str("ping-ws")
                            assert_eq(await ws.receive_str(timeout=5), "echo:ping-ws")
                            await ws.send_bytes(b"\x01\x02\x03")
                            assert_eq(await ws.receive_bytes(timeout=5), b"bin:\x01\x02\x03")
                        return "GET/POST/WS/8MB ok"
                    finally:
                        await ps.close()

                async def check_cookie_header_location():
                    ps, ms_val = await _open_port_cookie()
                    try:
                        # Cookie & X-Hub-* stripping
                        async with ps.get(
                            f"{port_origin}/hello",
                            headers={
                                "Cookie": f"hub_session=LEAKED_HUB; ms_port={ms_val}; app_pref=ok123",
                                "X-Hub-Reauth": "1",
                                "X-Hub-User": "999",
                            },
                        ) as r:
                            assert_eq(r.status, 200)
                            d = await r.json()
                            assert_true("LEAKED_HUB" not in d["cookie"], "hub_session leaked to proxied app")
                            assert_true(ms_val not in d["cookie"], "ms_port leaked to proxied app")
                            assert_true("app_pref=ok123" in d["cookie"], "app cookie dropped unexpectedly")
                            assert_true("x-hub-reauth" not in d["headers"], "X-Hub-Reauth leaked")
                            assert_true("x-hub-user" not in d["headers"], "X-Hub-User leaked")

                        # Set-Cookie stripping of hub_session / ms_port
                        async with ps.get(f"{port_origin}/setcookie", cookies={"ms_port": ms_val}) as r:
                            assert_eq(r.status, 200)
                            sc_all = r.headers.getall("Set-Cookie", [])
                            joined = "\n".join(sc_all)
                            assert_true("hub_session=" not in joined, "backend Set-Cookie hub_session not stripped")
                            assert_true("ms_port=" not in joined, "backend Set-Cookie ms_port not stripped")
                            assert_true("app_sess=good_app_cookie" in joined, "app Set-Cookie missing")

                        # Location rewrite
                        async with ps.get(
                            f"{port_origin}/redirect", cookies={"ms_port": ms_val}, allow_redirects=False,
                        ) as r:
                            assert_eq(r.status, 302)
                            assert_eq(r.headers.get("Location"), f"{port_origin}/hello?from=redir")

                        # Exit clears port session
                        async with ps.get(f"{port_origin}/__ms/exit", cookies={"ms_port": ms_val}) as r:
                            assert_eq(r.status, 200)
                        async with ps.get(f"{port_origin}/hello", cookies={"ms_port": ms_val}) as r:
                            assert_eq(r.status, 401, "port session should be closed after __ms/exit")
                        return "cookies/headers/Location/__ms/exit ok"
                    finally:
                        await ps.close()

                await pr.run_async("ports.list", check_ports_list)
                await pr.run_async("ports.deny_list", check_ports_deny_list)
                await pr.run_async("ports.ticket_onetime", check_ticket_onetime)
                if args.quick:
                    pr.skip("ports.ticket_expiry", "--quick (61s)")
                else:
                    await pr.run_async("ports.ticket_expiry", check_ticket_expiry)
                await pr.run_async("ports.proxy_get_post_ws_large", check_proxy_get_post_ws_large)
                await pr.run_async("ports.cookie_header_location", check_cookie_header_location)

            # =============================================================== AI SUITE (Phase 4)
            if "ai" in suites:
                ar = CheckRunner("ai", results_path)
                keys = {}
                for mode in ("read", "ask", "full"):
                    st, _, _, kd, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", "/api/ai/keys",
                        {"name": f"kit-{mode}", "mode": mode},
                    )
                    assert_eq(st, 200, f"create {mode} key")
                    keys[mode] = kd["link"]

                def key_token(mode):
                    return keys[mode].rsplit("/mcp/", 1)[1]

                async def approve_matching(match_substring, decision="allow", expect_protected=None, timeout_s=8):
                    deadline = time.monotonic() + timeout_s
                    while time.monotonic() < deadline:
                        st, _, _, apps, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/approvals")
                        if st == 200 and apps:
                            for a in apps:
                                if match_substring in (a.get("summary") or "") or match_substring in (a.get("detail") or ""):
                                    if expect_protected is not None:
                                        assert_eq(bool(a["protected"]), expect_protected, f"protected flag for {a}")
                                    st2, _, _, ans, _ = await hub_req(
                                        sess, hub_url, hub_origin, "POST", f"/api/approvals/{a['id']}",
                                        {"decision": decision},
                                    )
                                    assert_eq(st2, 200, f"answer approval: {ans}")
                                    return a
                        await asyncio.sleep(0.15)
                    raise TimeoutError(f"Approval matching {match_substring!r} did not appear")

                async def check_mcp_init_tools():
                    st, d = await mcp_call(sess, keys["read"], "initialize", {"protocolVersion": "2025-06-18"})
                    assert_eq(st, 200)
                    assert_eq(d["result"]["serverInfo"]["name"], "my-servers")
                    st, d2 = await mcp_call(sess, keys["read"], "tools/list")
                    assert_eq(st, 200)
                    names = {t["name"] for t in d2["result"]["tools"]}
                    expected = {
                        "list_servers", "approval_status", "server_health", "server_snapshot",
                        "shell_open", "run_command", "command_status", "command_input", "command_kill",
                        "list_files", "read_file", "write_file", "manage_file",
                        "service_status", "service_logs", "service_control",
                        "docker_status", "docker_control", "list_ports", "list_processes", "signal_process",
                    }
                    missing = expected - names
                    assert_true(not missing, f"missing MCP tools: {missing}")

                    # Bearer header auth at /mcp
                    st, d3 = await mcp_call(
                        sess, hub_url.rstrip("/") + "/mcp", "ping",
                        headers={"Authorization": f"Bearer {key_token('read')}"},
                    )
                    assert_eq(st, 200)
                    assert_true("result" in d3, f"ping missing result: {d3}")
                    return f"{len(names)} tools"

                async def check_key_modes():
                    # read key: look works, change blocked
                    st, r1 = await mcp_call(sess, keys["read"], "tools/call", {"name": "server_health", "arguments": {"server": sid}})
                    assert_eq(r1["result"]["isError"], False)
                    st, r2 = await mcp_call(sess, keys["read"], "tools/call", {"name": "run_command", "arguments": {"server": sid, "command": "echo nope"}})
                    assert_eq(r2["result"]["isError"], True)

                    # ask key: waits for allow, then executes
                    call_task = asyncio.create_task(mcp_call(
                        sess, keys["ask"], "tools/call",
                        {"name": "run_command", "arguments": {"server": sid, "command": "echo __ASK_ALLOWED__"}},
                    ))
                    await approve_matching("__ASK_ALLOWED__", decision="allow", expect_protected=False)
                    _, r3 = await call_task
                    assert_eq(r3["result"]["isError"], False)
                    assert_true("__ASK_ALLOWED__" in r3["result"]["content"][0]["text"], f"unexpected ask output: {r3}")

                    # full key: executes immediately without approval
                    _, r4 = await mcp_call(
                        sess, keys["full"], "tools/call",
                        {"name": "run_command", "arguments": {"server": sid, "command": "echo __FULL_OK__"}},
                    )
                    assert_eq(r4["result"]["isError"], False)
                    assert_true("__FULL_OK__" in r4["result"]["content"][0]["text"], f"unexpected full output: {r4}")
                    return "read/ask/full modes ok"

                async def check_protected_always_ask():
                    # .env read blocked on read key
                    env_file = scratch_dir / ".env"
                    env_file.write_text("SECRET_TEST=1\n", encoding="utf-8")
                    _, r_read = await mcp_call(sess, keys["read"], "tools/call", {"name": "read_file", "arguments": {"server": sid, "path": str(env_file)}})
                    assert_eq(r_read["result"]["isError"], True)

                    # Protected write with full key STILL asks
                    prot_file = prot_dir / "guarded.txt"
                    t_write = asyncio.create_task(mcp_call(
                        sess, keys["full"], "tools/call",
                        {"name": "write_file", "arguments": {"server": sid, "path": str(prot_file), "content": "ok"}},
                    ))
                    await approve_matching(str(prot_file), decision="allow", expect_protected=True)
                    _, r_w = await t_write
                    assert_eq(r_w["result"]["isError"], False)

                    # Protected unit service_control with full key asks; deny it
                    t_svc = asyncio.create_task(mcp_call(
                        sess, keys["full"], "tools/call",
                        {"name": "service_control", "arguments": {"server": sid, "unit": "myservers-test-svc.service", "action": "stop"}},
                    ))
                    await approve_matching("myservers-test-svc.service", decision="deny", expect_protected=True)
                    _, r_svc = await t_svc
                    assert_eq(r_svc["result"]["isError"], True)
                    assert_true("denied" in r_svc["result"]["content"][0]["text"].lower(), f"expected denied message: {r_svc}")

                    # Protected container docker_control with full key asks; deny it
                    t_doc = asyncio.create_task(mcp_call(
                        sess, keys["full"], "tools/call",
                        {"name": "docker_control", "arguments": {"server": sid, "name": "myservers-test-prot", "action": "stop"}},
                    ))
                    await approve_matching("myservers-test-prot", decision="deny", expect_protected=True)
                    _, r_doc = await t_doc
                    assert_eq(r_doc["result"]["isError"], True)
                    return "protected path/unit/container always ask"

                def fake_offline_host():
                    # SAFETY: hard-block cases go to a fake Host server row that has NO agent
                    # connected. If a hard block ever regresses, the hub answers "offline"
                    # and nothing runs on the real machine (the test agent runs as root on
                    # the live server). Shell payloads also start with "false &&" so a
                    # shell would skip them even if one were executed.
                    fsid = "kitoff" + secrets.token_hex(4)
                    py = (
                        "import sqlite3, time; "
                        "con = sqlite3.connect('/data/hub.db'); "
                        f"u = con.execute('SELECT id FROM users WHERE email = ?', ({main_email!r},)).fetchone(); "
                        "con.execute(\"INSERT INTO servers(id, owner_id, name, secret, created, capabilities) "
                        "VALUES (?, ?, ?, 'x', ?, '[\\\"host\\\"]')\", "
                        f"({fsid!r}, u[0], 'kit-offline-host', time.time())); "
                        "con.commit()"
                    )
                    r = run_cmd(["docker", "exec", "-u", "hub", "myservers-test-hub", "python3", "-c", py], check=False)
                    assert_eq(r.returncode, 0, f"insert fake offline host failed: {r.stderr}")
                    return fsid

                async def check_hard_blocks():
                    off = fake_offline_host()
                    cases = [
                        ("run_command", {"server": off, "command": "false && rm -rf /"}),
                        ("run_command", {"server": off, "command": "false && kill -9 1"}),
                        ("run_command", {"server": off, "command": "false && systemctl stop myservers-host"}),
                        ("manage_file", {"server": off, "op": "delete", "path": "/etc/myservers/hub.json"}),
                        ("service_control", {"server": off, "unit": "myservers-host.service", "action": "stop"}),
                        ("signal_process", {"server": off, "pid": 1, "signal": "0"}),
                    ]
                    for tname, targs in cases:
                        _, res = await mcp_call(sess, keys["full"], "tools/call", {"name": tname, "arguments": targs})
                        assert_eq(res["result"]["isError"], True, f"hard block {tname} {targs}")
                        txt = res["result"]["content"][0]["text"].lower()
                        assert_true("hard-blocked" in txt or "refused" in txt, f"expected hard block message, got {txt}")
                    return f"{len(cases)} hard blocks enforced"

                async def check_approval_status_timeout():
                    # APPROVAL_WAIT=2 in myservers-test-hub
                    _, res = await mcp_call(
                        sess, keys["ask"], "tools/call",
                        {"name": "run_command", "arguments": {"server": sid, "command": "echo __DEFERRED_EXEC_OK__"}},
                    )
                    assert_eq(res["result"]["isError"], False)
                    payload = json.loads(res["result"]["content"][0]["text"])
                    assert_eq(payload["status"], "waiting_approval")
                    aid = payload["approval_id"]

                    # Pending check via approval_status
                    _, st1 = await mcp_call(sess, keys["ask"], "tools/call", {"name": "approval_status", "arguments": {"approval_id": aid}})
                    p1 = json.loads(st1["result"]["content"][0]["text"])
                    assert_eq(p1["status"], "pending")

                    # Now owner approves deferred request
                    st_a, _, _, ans_d, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/api/approvals/{aid}", {"decision": "allow"},
                    )
                    assert_eq(st_a, 200, f"deferred approve: {ans_d}")

                    async def _poll_executed():
                        _, st2 = await mcp_call(sess, keys["ask"], "tools/call", {"name": "approval_status", "arguments": {"approval_id": aid}})
                        txt = st2["result"]["content"][0]["text"]
                        if f"approval_id={aid} status=executed" in txt and "__DEFERRED_EXEC_OK__" in txt:
                            return txt
                        return None

                    out = await wait_for(_poll_executed, timeout_s=10, desc="deferred approval execution")
                    assert_true("__DEFERRED_EXEC_OK__" in out, f"unexpected deferred output: {out}")
                    return f"timeout->approve->executed ({aid})"

                async def check_shell_session():
                    _, o_res = await mcp_call(
                        sess, keys["full"], "tools/call",
                        {"name": "shell_open", "arguments": {"server": sid, "user": "root", "cwd": str(scratch_dir)}},
                    )
                    assert_eq(o_res["result"]["isError"], False)
                    sh_id = json.loads(o_res["result"]["content"][0]["text"])["session_id"]

                    _, c1 = await mcp_call(
                        sess, keys["full"], "tools/call",
                        {"name": "run_command", "arguments": {
                            "server": sid, "session_id": sh_id,
                            "command": "mkdir -p shsub && cd shsub && export KIT_ENV_VAR=persist_42",
                        }},
                    )
                    assert_eq(c1["result"]["isError"], False)

                    _, c2 = await mcp_call(
                        sess, keys["full"], "tools/call",
                        {"name": "run_command", "arguments": {
                            "server": sid, "session_id": sh_id,
                            "command": "pwd && printf '%s' \"$KIT_ENV_VAR\"",
                        }},
                    )
                    assert_eq(c2["result"]["isError"], False)
                    txt = c2["result"]["content"][0]["text"]
                    assert_true(f"{scratch_dir}/shsub" in txt, f"cwd did not persist: {txt}")
                    assert_true("persist_42" in txt, f"env did not persist: {txt}")
                    return f"session {sh_id} cwd+env ok"

                async def check_long_job():
                    cmd = (
                        "python3 -u -c 'import sys,time; print(\"JOB_READY\",flush=True); "
                        "ln=sys.stdin.readline().strip(); print(\"GOT:\"+ln,flush=True); time.sleep(30)'"
                    )
                    _, r1 = await mcp_call(
                        sess, keys["full"], "tools/call",
                        {"name": "run_command", "arguments": {"server": sid, "command": cmd, "wait_seconds": 1}},
                    )
                    assert_eq(r1["result"]["isError"], False)
                    j1 = json.loads(r1["result"]["content"][0]["text"])
                    assert_eq(j1["status"], "running")
                    jid = j1["job_id"]

                    async def _wait_ready():
                        _, sr = await mcp_call(
                            sess, keys["full"], "tools/call",
                            {"name": "command_status", "arguments": {"server": sid, "job_id": jid, "offset": 0}},
                        )
                        jd = json.loads(sr["result"]["content"][0]["text"])
                        if "JOB_READY" in jd.get("output", ""):
                            return jd
                        return None

                    jd = await wait_for(_wait_ready, timeout_s=10, desc="JOB_READY")
                    off = jd["next_offset"]

                    _, ir = await mcp_call(
                        sess, keys["full"], "tools/call",
                        {"name": "command_input", "arguments": {"server": sid, "job_id": jid, "text": "hello_stdin\n"}},
                    )
                    assert_eq(ir["result"]["isError"], False)

                    async def _wait_stdin():
                        _, sr = await mcp_call(
                            sess, keys["full"], "tools/call",
                            {"name": "command_status", "arguments": {"server": sid, "job_id": jid, "offset": off}},
                        )
                        jd2 = json.loads(sr["result"]["content"][0]["text"])
                        if "GOT:hello_stdin" in jd2.get("output", ""):
                            return jd2
                        return None

                    await wait_for(_wait_stdin, timeout_s=8, desc="GOT:hello_stdin")

                    _, kr = await mcp_call(
                        sess, keys["full"], "tools/call",
                        {"name": "command_kill", "arguments": {"server": sid, "job_id": jid, "signal": "TERM"}},
                    )
                    assert_eq(kr["result"]["isError"], False)

                    async def _wait_dead():
                        _, sr = await mcp_call(
                            sess, keys["full"], "tools/call",
                            {"name": "command_status", "arguments": {"server": sid, "job_id": jid, "offset": 0}},
                        )
                        jd3 = json.loads(sr["result"]["content"][0]["text"])
                        return jd3 if jd3.get("status") != "running" else None

                    jd3 = await wait_for(_wait_dead, timeout_s=8, desc="job termination")
                    return f"job {jid} -> {jd3['status']}"

                async def check_chunked_binary_rw():
                    raw = os.urandom(350_000)
                    exp_sha = hashlib.sha256(raw).hexdigest()
                    target = str(scratch_dir / "bin350k.dat")
                    c1 = base64.b64encode(raw[:200_000]).decode("ascii")
                    c2 = base64.b64encode(raw[200_000:]).decode("ascii")

                    _, w1 = await mcp_call(sess, keys["full"], "tools/call", {
                        "name": "write_file",
                        "arguments": {"server": sid, "path": target, "content": c1, "mode": "overwrite", "encoding": "base64"},
                    })
                    assert_eq(w1["result"]["isError"], False)
                    _, w2 = await mcp_call(sess, keys["full"], "tools/call", {
                        "name": "write_file",
                        "arguments": {"server": sid, "path": target, "content": c2, "mode": "chunk", "offset": 200_000, "encoding": "base64"},
                    })
                    assert_eq(w2["result"]["isError"], False)

                    _, rd1 = await mcp_call(sess, keys["read"], "tools/call", {
                        "name": "read_file",
                        "arguments": {"server": sid, "path": target, "offset": 0, "max_bytes": 200_000, "encoding": "base64"},
                    })
                    j1 = json.loads(rd1["result"]["content"][0]["text"])
                    assert_eq(j1["eof"], False)
                    assert_eq(j1["bytes_read"], 200_000)

                    _, rd2 = await mcp_call(sess, keys["read"], "tools/call", {
                        "name": "read_file",
                        "arguments": {"server": sid, "path": target, "offset": 200_000, "max_bytes": 200_000, "encoding": "base64"},
                    })
                    j2 = json.loads(rd2["result"]["content"][0]["text"])
                    assert_eq(j2["eof"], True)
                    got = base64.b64decode(j1["content"]) + base64.b64decode(j2["content"])
                    assert_eq(hashlib.sha256(got).hexdigest(), exp_sha, "chunked binary rw sha256")
                    return "350 KB base64 chunk rw ok"

                async def check_activity_entries():
                    st, _, _, act, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/activity")
                    assert_eq(st, 200)
                    tools_logged = {e["tool"] for e in act}
                    for req_t in ("run_command", "shell_open", "command_input", "command_kill", "write_file", "read_file"):
                        assert_true(req_t in tools_logged, f"missing activity for {req_t}")
                    return f"{len(act)} entries logged"

                async def check_web_push_mock():
                    if mock_push_log.exists():
                        mock_push_log.unlink()
                    st, _, _, vk, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/push/vapid-public-key")
                    assert_eq(st, 200)
                    assert_true(len(vk.get("publicKey", "")) > 40, "invalid VAPID publicKey")

                    # Generate valid P-256 ECDH public key inside myservers-test-hub (has cryptography)
                    gen_cmd = [
                        "docker", "exec", "myservers-test-hub", "python3", "-c",
                        (
                            "import base64, os; "
                            "from cryptography.hazmat.primitives.asymmetric import ec; "
                            "from cryptography.hazmat.primitives import serialization; "
                            "k = ec.generate_private_key(ec.SECP256R1()); "
                            "pub = k.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint); "
                            "print(base64.urlsafe_b64encode(pub).rstrip(b'=').decode()); "
                            "print(base64.urlsafe_b64encode(os.urandom(16)).rstrip(b'=').decode())"
                        ),
                    ]
                    gen = run_cmd(gen_cmd)
                    p256dh, auth_b64 = gen.stdout.strip().splitlines()

                    ep_ok = f"http://127.0.0.1:{mock_push_port}/push/ok"
                    ep_gone = f"http://127.0.0.1:{mock_push_port}/push/gone"
                    for ep in (ep_ok, ep_gone):
                        st, _, _, _, _ = await hub_req(
                            sess, hub_url, hub_origin, "POST", "/api/push/subscribe",
                            {"endpoint": ep, "keys": {"p256dh": p256dh, "auth": auth_b64}},
                        )
                        assert_eq(st, 200, f"subscribe {ep}")

                    st, _, _, res1, _ = await hub_req(sess, hub_url, hub_origin, "POST", "/api/push/test")
                    assert_eq(st, 200)
                    assert_eq(res1["sent"], 1, f"push test sent: {res1}")
                    assert_eq(res1["removed"], 1, f"410 gone should prune 1: {res1}")

                    # Second push test should only send to ep_ok (ep_gone was pruned)
                    st, _, _, res2, _ = await hub_req(sess, hub_url, hub_origin, "POST", "/api/push/test")
                    assert_eq(st, 200)
                    assert_eq(res2["sent"], 1)
                    assert_eq(res2["removed"], 0)

                    entries = [json.loads(ln) for ln in mock_push_log.read_text().splitlines() if ln.strip()]
                    assert_true(len(entries) >= 3, f"expected >=3 push posts, got {len(entries)}")
                    assert_true(all(e["has_auth"] and e["body_bytes"] > 0 for e in entries), "missing VAPID auth or encrypted payload")
                    return f"sent={len(entries)}, 410 pruned"

                async def check_revoke_key_expires_pending():
                    st, _, _, kd, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", "/api/ai/keys",
                        {"name": "kit-revoke-test", "mode": "ask"},
                    )
                    assert_eq(st, 200, f"create revoke key: {kd}")
                    rev_link = kd["link"]

                    st, _, _, klist, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/ai/keys")
                    assert_eq(st, 200)
                    kid = next((k["id"] for k in klist if k["name"] == "kit-revoke-test"), None)
                    assert_true(kid is not None, "created revoke key missing from /api/ai/keys")

                    m1 = scratch_dir / "revoke_should_not_exist_1.txt"
                    m2 = scratch_dir / "revoke_should_not_exist_2.txt"
                    m1.unlink(missing_ok=True)
                    m2.unlink(missing_ok=True)

                    # 1. Timed-out pending approval -> waiting_approval
                    _, r_to = await mcp_call(
                        sess, rev_link, "tools/call",
                        {"name": "run_command", "arguments": {"server": sid, "command": f"touch {m1}"}},
                    )
                    assert_eq(r_to["result"]["isError"], False)
                    aid1 = json.loads(r_to["result"]["content"][0]["text"])["approval_id"]

                    # 2. In-flight waiting approval
                    t_wait = asyncio.create_task(mcp_call(
                        sess, rev_link, "tools/call",
                        {"name": "run_command", "arguments": {"server": sid, "command": f"touch {m2}"}},
                    ))

                    async def _find_aid2():
                        st_a, _, _, apps, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/approvals")
                        if st_a != 200 or not apps:
                            return None
                        for a in apps:
                            if a["id"] != aid1 and "revoke_should_not_exist_2" in (a.get("summary") or ""):
                                return a["id"]
                        return None

                    aid2 = await wait_for(_find_aid2, timeout_s=8, desc="in-flight approval before revoke")

                    # Revoke key while aid1 is deferred-pending and aid2 is actively waiting
                    st, _, _, _, _ = await hub_req(sess, hub_url, hub_origin, "DELETE", f"/api/ai/keys/{kid}")
                    assert_eq(st, 200, "revoke key")

                    _, r_wait = await t_wait
                    assert_eq(r_wait["result"]["isError"], True, "in-flight call must fail on key revoke")

                    # Neither approval should remain pending
                    st, _, _, rem_apps, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/approvals")
                    assert_eq(st, 200)
                    rem_ids = {a["id"] for a in rem_apps}
                    assert_true(aid1 not in rem_ids and aid2 not in rem_ids, f"pending approvals leaked after revoke: {rem_ids}")

                    # Later Allow on aid1 must be refused (404 expired) and never execute
                    st_allow, _, _, ans_d, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/api/approvals/{aid1}", {"decision": "allow"},
                    )
                    assert_eq(st_allow, 404, f"allow after key revoke should be 404, got {ans_d}")

                    _, st_chk = await mcp_call(sess, keys["ask"], "tools/call", {"name": "approval_status", "arguments": {"approval_id": aid1}})
                    assert_eq(st_chk["result"]["isError"], True)
                    assert_eq(json.loads(st_chk["result"]["content"][0]["text"])["status"], "expired")

                    # Revoked key itself must be rejected with 401
                    st_mcp, _ = await mcp_call(sess, rev_link, "ping")
                    assert_eq(st_mcp, 401, "revoked key must return 401")

                    assert_true(not m1.exists() and not m2.exists(), "command executed despite key revocation")
                    return "pending expired + waiter denied"

                async def check_deferred_hard_block_refused():
                    # Inject a pending approval row for a hard-blocked action directly into hub.db
                    # inside myservers-test-hub to exercise _execute_deferred_approval's guard.
                    aid = "kit_hb_" + secrets.token_hex(6)
                    off = fake_offline_host()  # SAFETY: see fake_offline_host
                    args_json = json.dumps({"server": off, "command": "false && rm -rf /"})
                    inject_py = (
                        "import sqlite3, time; "
                        "con = sqlite3.connect('/data/hub.db'); "
                        "con.row_factory = sqlite3.Row; "
                        f"u = con.execute('SELECT id FROM users WHERE email = ?', ({main_email!r},)).fetchone(); "
                        "k = con.execute('SELECT id, name FROM ai_keys WHERE user_id = ? AND name = ? AND revoked = 0', (u['id'], 'kit-ask')).fetchone(); "
                        f"s = con.execute('SELECT name FROM servers WHERE id = ?', ({off!r},)).fetchone(); "
                        "t = time.time(); "
                        "con.execute("
                        "'INSERT INTO approvals(id, user_id, key_id, key_name, server_id, server_name, tool, args_json, summary, detail, protected, reason, status, created, expires_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)', "
                        f"({aid!r}, u['id'], k['id'], k['name'], {off!r}, s['name'], 'run_command', {args_json!r}, 'kit hard-block deferred test', 'false && rm -rf /', 'hard block test', 'pending', t, t + 3600)); "
                        "con.commit()"
                    )
                    res = run_cmd(["docker", "exec", "-u", "hub", "myservers-test-hub", "python3", "-c", inject_py], check=False)
                    assert_eq(res.returncode, 0, f"inject pending hard-block row failed: {res.stderr}")

                    st, _, _, ans, _ = await hub_req(
                        sess, hub_url, hub_origin, "POST", f"/api/approvals/{aid}", {"decision": "allow"},
                    )
                    assert_eq(st, 200, f"deferred hard-block allow response: {ans}")
                    assert_eq(ans.get("status"), "error", f"deferred hard-block should end in error, got {ans}")

                    _, st_res = await mcp_call(sess, keys["ask"], "tools/call", {"name": "approval_status", "arguments": {"approval_id": aid}})
                    assert_eq(st_res["result"]["isError"], True)
                    txt = st_res["result"]["content"][0]["text"].lower()
                    assert_true("hard-blocked" in txt or "refused" in txt, f"expected hard-block refusal text, got: {txt}")

                    st_act, _, _, act, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/activity")
                    assert_eq(st_act, 200)
                    matched = next((e for e in act if e.get("summary") == "kit hard-block deferred test"), None)
                    assert_true(matched is not None and "blocked" in (matched.get("status") or ""), f"missing blocked activity: {matched}")
                    return f"deferred hard-block refused ({aid})"

                await ar.run_async("ai.mcp_init_tools", check_mcp_init_tools)
                await ar.run_async("ai.key_modes_read_ask_full", check_key_modes)
                await ar.run_async("ai.protected_always_ask", check_protected_always_ask)
                await ar.run_async("ai.hard_blocks", check_hard_blocks)
                await ar.run_async("ai.approval_status_timeout", check_approval_status_timeout)
                await ar.run_async("ai.revoke_key_expires_pending", check_revoke_key_expires_pending)
                await ar.run_async("ai.deferred_hard_block_refused", check_deferred_hard_block_refused)
                await ar.run_async("ai.shell_session_cwd_env", check_shell_session)
                await ar.run_async("ai.long_job_status_input_kill", check_long_job)
                await ar.run_async("ai.chunked_binary_rw", check_chunked_binary_rw)
                await ar.run_async("ai.activity_entries", check_activity_entries)
                await ar.run_async("ai.web_push_mock", check_web_push_mock)

            # =============================================================== PHASE 6 SUITE (monitor, alerts, ledger, investigator, audit chain)
            if "p6" in suites:
                p6r = CheckRunner("p6", results_path)
                sid6 = await ensure_signed_up_and_host_online()
                p6keys = {}
                for mode in ("read", "ask", "full"):
                    st, _, _, kd, _ = await hub_req(sess, hub_url, hub_origin, "POST", "/api/ai/keys",
                                                    {"name": f"p6-{mode}", "mode": mode})
                    assert_eq(st, 200, f"create p6 {mode} key")
                    p6keys[mode] = kd["link"]

                def hub_db_py(code):
                    res = run_cmd(["docker", "exec", "-u", "hub", "myservers-test-hub", "python3", "-c", code], check=False)
                    assert_eq(res.returncode, 0, f"hub db script failed: {res.stderr}")
                    return res.stdout

                async def check_p6_metrics():
                    async def _pts():
                        st, _, _, d, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid6}/api/mon/metrics?range=1h")
                        return d if st == 200 and d.get("points") else None
                    d = await wait_for(_pts, timeout_s=20, desc="first metric points")
                    p = d["points"][-1]
                    assert_eq(len(p), len(d["fields"]))
                    assert_true(0 <= (p[1] or 0) <= 100 and 0 < (p[7] or 0) <= 100, f"bad point {p}")
                    st, _, _, bad, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid6}/api/mon/metrics?range=9y")
                    assert_eq(st, 400)
                    return f"{len(d['points'])} pts, cpu={p[1]} disk={p[7]}"

                async def check_p6_uptime_alert_cycle():
                    dead_port = pick_free_ports(1)[0]
                    cfg = {"checks": [{"name": "kit site", "url": f"http://127.0.0.1:{dead_port}/", "interval": 2, "timeout": 2}]}
                    st, _, _, d, _ = await hub_req(sess, hub_url, hub_origin, "PUT", f"/s/{sid6}/api/mon/config", cfg)
                    assert_eq(st, 200, f"config put: {d}")
                    cid = d["config"]["checks"][0]["id"]

                    async def _firing():
                        st2, _, _, a, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/alerts")
                        return next((x for x in a.get("active", []) if x["akey"] == f"check:{cid}" and x["server_id"] == sid6), None) if st2 == 200 else None
                    fired = await wait_for(_firing, timeout_s=25, desc="website-down alert at hub")
                    assert_eq(fired["severity"], "critical")
                    st, _, _, srvs, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/servers")
                    me_srv = next(s for s in srvs if s["id"] == sid6)
                    assert_true(me_srv.get("alerts", 0) >= 1, f"server card alert count missing: {me_srv}")
                    # point the same check at the hub itself (answers 200) -> resolved
                    cfg["checks"][0].update({"id": cid, "url": hub_url})
                    st, _, _, d, _ = await hub_req(sess, hub_url, hub_origin, "PUT", f"/s/{sid6}/api/mon/config", cfg)
                    assert_eq(st, 200)

                    async def _resolved():
                        st2, _, _, a, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/alerts")
                        if st2 != 200 or any(x["akey"] == f"check:{cid}" for x in a.get("active", [])):
                            return None
                        return next((x for x in a.get("recent", []) if x["akey"] == f"check:{cid}" and x["state"] == "resolved"), None)
                    await wait_for(_resolved, timeout_s=25, desc="website alert resolved")
                    st, _, _, ms, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid6}/api/mon/status")
                    chk = ms["checks"][0]
                    assert_eq(chk["state"], "up")
                    st, _, _, _, _ = await hub_req(sess, hub_url, hub_origin, "PUT", f"/s/{sid6}/api/mon/config", {"checks": []})
                    assert_eq(st, 200)
                    st, _, _, bad, _ = await hub_req(sess, hub_url, hub_origin, "PUT", f"/s/{sid6}/api/mon/config", {"checks": [{"url": "file:///etc/passwd"}]})
                    assert_eq(st, 400)
                    return f"down->alert->up->resolved (uptime {chk['uptime_24h']}%)"

                async def check_p6_test_alert_event():
                    st, _, _, d, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/mon/test-alert", {})
                    assert_eq(st, 200)

                    async def _ev():
                        st2, _, _, a, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/alerts")
                        return next((x for x in a.get("recent", []) if x["akey"] == "test" and x["state"] == "event"), None) if st2 == 200 else None
                    await wait_for(_ev, timeout_s=10, desc="test alert event at hub")
                    return "event stored at hub"

                async def check_p6_ledger_and_actor():
                    _, r = await mcp_call(sess, p6keys["full"], "tools/call", {"name": "run_command", "arguments": {"server": sid6, "command": "echo p6-ledger"}})
                    assert_true(not r["result"]["isError"], f"full key run_command failed: {r}")
                    st, _, _, led, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid6}/api/mon/ledger?limit=100")
                    assert_eq(st, 200)
                    actors = {e["actor"] for e in led["entries"]}
                    assert_true("owner" in actors, f"owner actor missing: {actors}")
                    assert_true("ai:p6-full" in actors, f"ai actor missing: {actors}")
                    st, _, _, ver, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid6}/api/mon/ledger/verify")
                    assert_true(ver.get("ok"), f"ledger verify: {ver}")
                    _, r = await mcp_call(sess, p6keys["read"], "tools/call", {"name": "recent_changes", "arguments": {"server": sid6}})
                    txt = r["result"]["content"][0]["text"]
                    assert_true("ai:p6-full" in txt, f"recent_changes text: {txt[:300]}")
                    return f"{len(led['entries'])} entries, chain ok ({ver.get('checked')})"

                async def check_p6_investigate():
                    st, _, _, rep, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/investigate", {"target": "", "window_minutes": 30})
                    assert_eq(st, 200, f"investigate: {rep}")
                    assert_true(rep["read_only"] and rep["status"] in ("healthy", "problem_found", "inconclusive"), str(rep.get("status")))
                    assert_true(rep["took_ms"] < 12000, f"too slow {rep['took_ms']} ms")
                    st, _, _, e1, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/investigate", {"target": "x; rm -rf /"})
                    assert_eq(st, 400)
                    st, _, _, e2, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/investigate", {"target": "no-such-unit-p6"})
                    assert_eq(st, 400)
                    st, _, _, t, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid6}/api/investigate/targets")
                    assert_eq(st, 200)
                    _, r = await mcp_call(sess, p6keys["read"], "tools/call", {"name": "investigate_problem", "arguments": {"server": sid6, "target": "ssh"}})
                    assert_true(not r["result"]["isError"], f"mcp investigate: {r}")
                    body = json.loads(r["result"]["content"][0]["text"])
                    assert_eq(body["target"]["kind"], "service")
                    _, r = await mcp_call(sess, p6keys["read"], "tools/call", {"name": "server_metrics", "arguments": {"server": sid6, "hours": 1}})
                    assert_true(not r["result"]["isError"] and "stats" in r["result"]["content"][0]["text"], "server_metrics")
                    return f"{rep['status']} in {rep['took_ms']} ms; ssh -> {body['status']}"

                async def check_p6_approval_bound_to_args():
                    _, r = await mcp_call(sess, p6keys["ask"], "tools/call", {"name": "run_command", "arguments": {"server": sid6, "command": "echo p6-hash-original"}})
                    payload = json.loads(r["result"]["content"][0]["text"])
                    assert_eq(payload.get("status"), "waiting_approval", f"expected waiting: {payload}")
                    aid = payload["approval_id"]
                    st, _, _, apps, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/approvals")
                    mine = next(a for a in apps if a["id"] == aid)
                    assert_true(len(mine.get("fingerprint", "")) == 12 and mine.get("tier_label"), f"fingerprint/tier missing: {mine}")
                    hub_db_py(
                        "import sqlite3, json; con = sqlite3.connect('/data/hub.db'); "
                        f"row = con.execute('SELECT args_json FROM approvals WHERE id = ?', ({aid!r},)).fetchone(); "
                        "a = json.loads(row[0]); a['command'] = 'echo p6-hash-TAMPERED'; "
                        f"con.execute('UPDATE approvals SET args_json = ? WHERE id = ?', (json.dumps(a), {aid!r})); con.commit()")
                    st, _, _, ans, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/api/approvals/{aid}", {"decision": "allow"})
                    assert_eq(ans.get("status"), "error", f"tampered approval must not run: {ans}")
                    _, s2 = await mcp_call(sess, p6keys["ask"], "tools/call", {"name": "approval_status", "arguments": {"approval_id": aid}})
                    txt = s2["result"]["content"][0]["text"].lower()
                    assert_true("no longer matches" in txt, f"refusal text: {txt}")
                    return "tampered args refused"

                async def check_p6_audit_chain():
                    st, _, _, v, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/audit/verify")
                    assert_true(v["audit_log"]["ok"] and v["activity"]["ok"], f"chains should verify: {v}")
                    hub_db_py(
                        "import sqlite3; con = sqlite3.connect('/data/hub.db'); "
                        "con.execute(\"UPDATE activity SET summary = 'tampered' WHERE id = (SELECT MIN(id) FROM activity WHERE row_hash IS NOT NULL)\"); con.commit()")
                    st, _, _, v2, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/audit/verify")
                    assert_true(not v2["activity"]["ok"], f"tamper must be detected: {v2}")
                    return f"ok ({v['activity']['checked']} activity rows) -> tamper detected"


                async def check_p6_guard_firewall_autorevert():
                    st, _, _, _, _ = await hub_req(sess, hub_url, hub_origin, "POST", "/api/reauth", {"password": main_pw})
                    assert_eq(st, 200)
                    rules = fake_dir / "ufw-rules/user.rules"
                    before = rules.read_text()
                    st, _, _, d, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/guard/firewall",
                                                   {"action": "allow", "port": "8081", "proto": "tcp"})
                    assert_eq(st, 200, f"apply: {d}")
                    gid = d["pending"]["id"]
                    assert_true("8081/tcp" in rules.read_text(), "rule not applied")
                    st, _, _, bad, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/guard/firewall",
                                                     {"action": "allow", "port": "22; rm -rf /"})
                    assert_eq(st, 400)
                    st, _, _, busy, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/guard/firewall",
                                                      {"action": "allow", "port": "8082", "proto": "tcp"})
                    assert_eq(st, 409, f"second change while one is pending must be refused: {busy}")
                    assert_true("8082/tcp" not in rules.read_text(), "refused change touched the rules")

                    async def _reverted():
                        st2, _, _, g, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid6}/api/guard")
                        return next((x for x in g.get("recent", []) if x["id"] == gid and x["status"] == "reverted"), None)
                    await wait_for(_reverted, timeout_s=12, desc="auto-revert of unconfirmed firewall change")
                    assert_eq(rules.read_text(), before, "rules file not restored byte-for-byte")
                    assert_true("reload" in (fake_dir / "ufw-calls.log").read_text(), "ufw reload not called on revert")
                    # confirmed change stays
                    st, _, _, d2, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/guard/firewall",
                                                    {"action": "deny", "port": "9090", "proto": "tcp", "from": "203.0.113.7"})
                    assert_eq(st, 200, f"apply2: {d2}")
                    st, _, _, c, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/guard/{d2['pending']['id']}/confirm", {})
                    assert_eq(st, 200, f"confirm: {c}")
                    await asyncio.sleep(5)
                    assert_true("203.0.113.7" in rules.read_text(), "confirmed rule was reverted")
                    rules.write_text(before)
                    return "unconfirmed -> reverted in time; confirmed -> kept"

                async def check_p6_guard_sshd():
                    cfg = fake_dir / "sshd_config"
                    orig = cfg.read_text()
                    st, _, _, pv, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/guard/preview",
                                                    {"kind": "sshd", "content": orig + "BADDIRECTIVE yes\n"})
                    assert_eq(st, 200)
                    assert_true(not pv["valid"] and "BADDIRECTIVE" in pv["validator"] and "+BADDIRECTIVE" in pv["diff"], f"preview: {pv}")
                    st, _, _, bad, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/guard/sshd",
                                                     {"content": orig + "BADDIRECTIVE yes\n"})
                    assert_eq(st, 400)
                    assert_eq(cfg.read_text(), orig, "bad config must not touch the live file")
                    st, _, _, ok, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/guard/sshd",
                                                    {"content": orig + "MaxAuthTries 4\n"})
                    assert_eq(st, 200, f"good apply: {ok}")
                    assert_true("MaxAuthTries 4" in cfg.read_text(), "new config not written")
                    gid = ok["pending"]["id"]
                    st, _, _, u, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/guard/{gid}/undo", {})
                    assert_eq(st, 200)
                    assert_eq(cfg.read_text(), orig, "undo did not restore sshd_config")
                    return "invalid refused before touching file; valid applied; undo restored"

                async def check_p6_backup_cycle():
                    src_dir = fake_dir / "site"
                    (src_dir / "sub").mkdir(parents=True, exist_ok=True)
                    (src_dir / "index.html").write_text("hello v1")
                    (src_dir / "sub/data.txt").write_text("keep me")
                    import sqlite3
                    dbp = fake_dir / "app.db"
                    con = sqlite3.connect(dbp)
                    con.execute("CREATE TABLE IF NOT EXISTS t (v TEXT)")
                    con.execute("INSERT INTO t VALUES ('row1')")
                    con.commit()
                    con.close()
                    job = {"name": "kit site", "paths": [str(src_dir)], "databases": [{"type": "sqlite", "path": str(dbp)}],
                           "schedule": "manual", "keep": 2}
                    st, _, _, bad, _ = await hub_req(sess, hub_url, hub_origin, "PUT", f"/s/{sid6}/api/backup",
                                                     {"jobs": [{"name": "x", "paths": ["/proc"]}]})
                    assert_eq(st, 400)
                    st, _, _, d, _ = await hub_req(sess, hub_url, hub_origin, "PUT", f"/s/{sid6}/api/backup", {"jobs": [job]})
                    assert_eq(st, 200, f"save: {d}")
                    jid = d["jobs"][0]["id"]
                    snaps = []
                    for _ in range(3):
                        st, _, _, r, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/backup/{jid}/run?wait=1", {})
                        assert_eq(st, 200, f"run: {r}")
                        snaps.append(r["snapshot"])
                        await asyncio.sleep(1.1)
                    s0 = snaps[-1]
                    assert_true(s0["verify_ok"] and s0["files"] >= 3 and any("sqlite-" in n for n in s0["databases"]), f"manifest: {s0}")
                    st, _, _, lst, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid6}/api/backup")
                    assert_eq(len(lst["jobs"][0]["snapshots"]), 2, "retention keep=2 not applied")
                    (src_dir / "index.html").write_text("BROKEN v2")
                    st, _, _, rs, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/backup/{jid}/{s0['id']}/restore", {"mode": "staging"})
                    assert_eq(st, 200, f"staging restore: {rs}")
                    dest = pathlib.Path(rs["dest"])
                    assert_eq((dest / str(src_dir).lstrip("/") / "index.html").read_text(), "hello v1")
                    dbs_found = list(dest.glob("__databases__/sqlite-*.db"))
                    assert_true(dbs_found, f"no db in restore; tree={[str(x.relative_to(dest)) for x in dest.rglob('*')][:15]} manifest={s0.get('databases')}")
                    dbcopy = dbs_found[0]
                    rows = sqlite3.connect(dbcopy).execute("SELECT v FROM t").fetchall()
                    assert_eq(rows, [("row1",)])
                    assert_eq((src_dir / "index.html").read_text(), "BROKEN v2", "staging restore must not touch live files")
                    st, _, _, nc, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/backup/{jid}/{s0['id']}/restore", {"mode": "in_place"})
                    assert_eq(st, 409)
                    st, _, _, ip, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/backup/{jid}/{s0['id']}/restore",
                                                    {"mode": "in_place", "confirm": "kit site", "path": str(src_dir)})
                    assert_eq(st, 200, f"in-place: {ip}")
                    assert_eq((src_dir / "index.html").read_text(), "hello v1")
                    assert_true(ip.get("safety_snapshot"), "no safety copy before in-place restore")
                    arch = fake_dir / "backups" / jid / f"{s0['id']}.tar.gz"
                    with open(arch, "r+b") as fh:
                        fh.seek(40)
                        fh.write(b"CORRUPT!")
                    st, _, _, v, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/backup/verify", {})
                    assert_true(len(v["damaged"]) == 1, f"corruption not detected: {v}")
                    st, _, _, dr, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/backup/{jid}/{s0['id']}/restore", {"mode": "staging"})
                    assert_eq(st, 409)
                    return f"3 runs keep 2; staging+sqlite ok; in-place w/ safety copy; corruption caught ({s0['bytes']} B)"

                async def check_p6_twofa_sessions():
                    import hmac as _hmac
                    import struct as _struct
                    import time as _time

                    def _totp(secret, step):
                        key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
                        dg = _hmac.new(key, _struct.pack(">Q", step), hashlib.sha1).digest()
                        o = dg[-1] & 15
                        return f"{(_struct.unpack('>I', dg[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"

                    email = f"kit2fa-{secrets.token_hex(3)}@example.com"
                    pw = "kit-2fa-" + secrets.token_hex(6)
                    jar_a = aiohttp.CookieJar(unsafe=True)
                    async with aiohttp.ClientSession(cookie_jar=jar_a, timeout=timeout) as a, \
                            aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True), timeout=timeout) as b:
                        st, _, _, _, _ = await hub_req(a, hub_url, hub_origin, "POST", "/api/signup", {"email": email, "password": pw})
                        assert_eq(st, 200)
                        st, _, _, su, _ = await hub_req(a, hub_url, hub_origin, "POST", "/api/2fa/setup", {"password": pw})
                        assert_eq(st, 200, f"setup: {su}")
                        secret = su["secret"].replace(" ", "")
                        assert_true(su["uri"].startswith("otpauth://totp/"), su["uri"])
                        step = int(_time.time() // 30)
                        st, _, _, en, _ = await hub_req(a, hub_url, hub_origin, "POST", "/api/2fa/enable", {"code": _totp(secret, step)})
                        assert_eq(st, 200, f"enable: {en}")
                        rc = en["recovery_codes"]
                        assert_eq(len(rc), 10)
                        st, _, _, me, _ = await hub_req(a, hub_url, hub_origin, "GET", "/api/me")
                        assert_true(me["twofa"] and me["recovery_left"] == 10, f"me: {me}")
                        # password alone is no longer enough
                        st, _, _, l1, _ = await hub_req(b, hub_url, hub_origin, "POST", "/api/login", {"email": email, "password": pw})
                        assert_eq((st, l1.get("error")), (401, "totp_required"))
                        # the code already used for enabling cannot be replayed
                        st, _, _, l2, _ = await hub_req(b, hub_url, hub_origin, "POST", "/api/login",
                                                        {"email": email, "password": pw, "code": _totp(secret, step)})
                        assert_eq((st, l2.get("error")), (401, "totp_invalid"), "replayed code accepted")
                        # a recovery code works exactly once
                        st, _, _, l3, _ = await hub_req(b, hub_url, hub_origin, "POST", "/api/login",
                                                        {"email": email, "password": pw, "code": rc[0]})
                        assert_eq(st, 200, f"recovery login: {l3}")
                        st, _, _, me2, _ = await hub_req(b, hub_url, hub_origin, "GET", "/api/me")
                        assert_eq(me2.get("recovery_left"), 9)
                        # sessions: a sees 2, revokes others, b is logged out
                        st, _, _, ss, _ = await hub_req(a, hub_url, hub_origin, "GET", "/api/sessions")
                        assert_eq(len(ss), 2, f"sessions: {ss}")
                        assert_eq(sum(1 for x in ss if x["current"]), 1)
                        assert_true(all(x["ip"] for x in ss), "session ip missing")
                        st, _, _, rv, _ = await hub_req(a, hub_url, hub_origin, "DELETE", "/api/sessions/others")
                        assert_eq(rv.get("revoked"), 1)
                        st, _, _, _, _ = await hub_req(b, hub_url, hub_origin, "GET", "/api/me")
                        assert_eq(st, 401, "revoked session still works")
                        st, _, _, _, _ = await hub_req(a, hub_url, hub_origin, "GET", "/api/me")
                        assert_eq(st, 200, "own session must survive")
                    return "enable -> pw-only refused -> replay refused -> recovery once -> revoke others"

                async def check_p6_app_launcher():
                    run_cmd(["docker", "rm", "-f", "mskit-kitweb", "mskit-kitweb-previous"], check=False)
                    base = f"/s/{sid6}/api/apps"
                    st, _, _, bad, _ = await hub_req(sess, hub_url, hub_origin, "POST", base, {"template": "static-site", "name": "Bad Name!"})
                    assert_eq(st, 400)
                    st, _, _, bad, _ = await hub_req(sess, hub_url, hub_origin, "POST", base, {"template": "custom", "name": "kitx", "image": "x; rm -rf /", "port": 80})
                    assert_eq(st, 400)
                    st, _, _, la, _ = await hub_req(sess, hub_url, hub_origin, "POST", base, {"template": "static-site", "name": "kitweb", "mem": 64})
                    assert_eq(st, 200, f"launch: {la}")
                    hp = la["host_port"]

                    async def _running():
                        st2, _, _, lst, _ = await hub_req(sess, hub_url, hub_origin, "GET", base)
                        pend = [x for x in lst.get("pending", []) if x["name"] == "kitweb"]
                        if pend and pend[0].get("step") == "failed":
                            raise AssertionError(f"launch failed: {pend[0].get('error')}")
                        return next((a for a in lst.get("apps", []) if a["name"] == "kitweb" and a["state"] == "running"), None)
                    await wait_for(_running, timeout_s=240, interval=2, desc="app running")
                    ins = json.loads(run_cmd(["docker", "inspect", "mskit-kitweb"]).stdout)[0]
                    binds = ins["HostConfig"]["PortBindings"]["80/tcp"]
                    assert_eq([b["HostIp"] for b in binds], ["127.0.0.1"], "app must bind to localhost only")
                    assert_eq(ins["HostConfig"]["Memory"], 64 * 1024 * 1024)
                    assert_true("no-new-privileges" in (ins["HostConfig"].get("SecurityOpt") or []), "no-new-privileges missing")
                    (fake_dir / "apps/kitweb/index.html").write_text("kit app ok")
                    async with sess.get(f"http://127.0.0.1:{hp}/") as r:
                        body = await r.text()
                    assert_eq(body.strip(), "kit app ok")
                    st, _, _, pb, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"{base}/kitweb/publish", {"domain": "kitweb.example.com"})
                    assert_eq(st, 200, f"publish: {pb}")
                    conf = (fake_dir / "nginx-sites/myservers-app-kitweb.conf").read_text()
                    assert_true(f"proxy_pass http://127.0.0.1:{hp};" in conf and "server_name kitweb.example.com;" in conf, conf)
                    st, _, _, pb2, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"{base}/kitweb/publish", {"domain": "bad domain;"})
                    assert_eq(st, 400)
                    st, _, _, up, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"{base}/kitweb/action", {"action": "update"})
                    assert_eq(st, 200, f"update: {up}")
                    st, _, _, lg, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"{base}/kitweb/logs?lines=20")
                    assert_eq(st, 200)
                    st, _, _, rm1, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"{base}/kitweb/action", {"action": "remove", "delete_data": True})
                    assert_eq(st, 409)
                    st, _, _, rm2, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"{base}/kitweb/action", {"action": "remove", "delete_data": True, "confirm": "kitweb"})
                    assert_eq(st, 200, f"remove: {rm2}")
                    gone = run_cmd(["docker", "inspect", "mskit-kitweb"], check=False).returncode != 0
                    assert_true(gone and not (fake_dir / "apps/kitweb").exists(), "container or data left behind")
                    assert_true(not (fake_dir / "nginx-sites/myservers-app-kitweb.conf").exists(), "nginx conf left behind")
                    return f"localhost-only :{hp}, 64 MB cap, served, published, updated, removed"

                async def check_p6_scheduled_tasks():
                    base = f"/s/{sid6}/api/cron"
                    st, _, _, pv, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"{base}/preview", {"schedule": "*/15 * * * *"})
                    assert_true(pv["ok"] and pv["describe"] == "every 15 minutes" and len(pv["next"]) == 5, f"preview: {pv}")
                    nx = pv["next"]
                    assert_true(all(b - a == 900 for a, b in zip(nx, nx[1:])), f"15-minute spacing: {nx}")
                    st, _, _, pv, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"{base}/preview", {"schedule": "30 3 * * 1-5"})
                    assert_eq(pv["describe"], "weekdays at 03:30")
                    st, _, _, pv, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"{base}/preview", {"schedule": "61 * * * *"})
                    assert_true(not pv["ok"] and "minute" in pv["error"], f"bad preview: {pv}")
                    st, _, _, e, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"{base}/jobs", {"name": "x", "schedule": "* * *", "command": "true"})
                    assert_eq(st, 400)
                    st, _, _, e, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"{base}/jobs",
                                                   {"name": "x", "schedule": "@daily", "command": "true", "user": "no-such-user-kit"})
                    assert_eq(st, 400)
                    st, _, _, ok, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"{base}/jobs",
                                                    {"name": "kit ok", "schedule": "30 3 * * *", "command": "echo hello-$MYSERVERS_TASK; echo % sign"})
                    assert_eq(st, 200, f"create: {ok}")
                    jid = ok["job"]["id"]
                    cronf = fake_dir / "cron.d/myservers-kit"
                    body = cronf.read_text()
                    assert_true("30 3 * * * root " in body and f"--cron-run {jid}" in body and "% sign" not in body, body)
                    assert_eq(oct(cronf.stat().st_mode & 0o777), "0o644")
                    st, _, _, rn, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"{base}/jobs/{jid}/run?wait=1", {})
                    assert_eq(st, 200, f"run: {rn}")
                    assert_true(rn["run"]["status"] == "ok" and "hello-kit ok" in rn["run"]["output"] and "% sign" in rn["run"]["output"], f"run: {rn}")
                    st, _, _, bad, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"{base}/jobs",
                                                     {"name": "kit fails", "schedule": "@hourly", "command": "echo boom >&2; exit 3"})
                    bid = bad["job"]["id"]
                    st, _, _, rb, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"{base}/jobs/{bid}/run?wait=1", {})
                    assert_true(rb["run"]["status"] == "failed" and rb["run"]["exit"] == 3 and "boom" in rb["run"]["output"], f"fail run: {rb}")

                    async def _alert():
                        st2, _, _, a, _ = await hub_req(sess, hub_url, hub_origin, "GET", "/api/alerts")
                        return next((x for x in a.get("recent", []) if x["akey"] == f"cron-{bid}"), None) if st2 == 200 else None
                    await wait_for(_alert, timeout_s=20, desc="failed-task alert at hub")
                    st, _, _, to, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"{base}/jobs",
                                                    {"name": "kit slow", "schedule": "@daily", "command": "sleep 60", "timeout": 5, "alert": False})
                    tid = to["job"]["id"]
                    st, _, _, rt, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"{base}/jobs/{tid}/run?wait=1", {})
                    assert_true(rt["run"]["status"] == "timeout" and rt["run"]["duration"] < 20, f"timeout run: {rt}")
                    st, _, _, upd, _ = await hub_req(sess, hub_url, hub_origin, "PUT", f"{base}/jobs/{jid}", {"enabled": False})
                    assert_eq(st, 200)
                    assert_true(f"--cron-run {jid}" not in cronf.read_text(), "disabled task still in cron file")
                    st, _, _, lst, _ = await hub_req(sess, hub_url, hub_origin, "GET", base)
                    assert_eq(st, 200, f"list: {lst}")
                    mine = {j["id"]: j for j in lst["jobs"]}
                    assert_true(mine[jid]["last"]["status"] == "ok" and not mine[jid]["next"], f"list job: {mine[jid]}")
                    assert_true(any("kit-system-line" in x["command"] and x["user"] == "www-data" for x in lst["system"]), f"system: {lst['system']}")
                    assert_true(any(pp["period"] == "daily" and "logrotate" in pp["scripts"] for pp in lst["periodic"]), lst["periodic"])
                    root_line = next(x for x in lst["crontab"] if "kit-root-line" in x["command"])
                    assert_true(root_line["enabled"], root_line)
                    st, _, _, tg, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"{base}/crontab", {"id": root_line["id"], "enabled": False})
                    assert_eq(st, 200, f"toggle: {tg}")
                    txt = (fake_dir / "crontab-root.txt").read_text()
                    assert_true("#[myservers-off] 0 4 * * * /usr/bin/true kit-root-line" in txt and 'MAILTO=""' in txt, txt)
                    assert_true(pathlib.Path(tg["backup"]).read_text().count("kit-root-line") == 1)
                    st, _, _, tg2, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"{base}/crontab", {"id": root_line["id"], "enabled": True})
                    assert_true("\n0 4 * * * /usr/bin/true kit-root-line" in (fake_dir / "crontab-root.txt").read_text())
                    for x in (jid, bid, tid):
                        st, _, _, _, _ = await hub_req(sess, hub_url, hub_origin, "DELETE", f"{base}/jobs/{x}")
                        assert_eq(st, 200)
                    assert_true(not cronf.exists(), "cron file should go when no tasks are left")
                    return "preview/next runs, cron.d line, ok/failed/timeout runs, failure alert, disable, crontab pause+resume with backup"

                async def check_p6_root_terminal_unlock_expiry():
                    # Nightly review M4: an open root terminal must not outlive the password unlock it was opened under.
                    st, _, _, _, _ = await hub_req(sess, hub_url, hub_origin, "POST", "/api/reauth", {"password": main_pw})
                    assert_eq(st, 200)
                    st, _, _, td, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/term/sessions",
                                                    {"user": "root", "cols": 80, "rows": 24, "name": "kit-unlock"})
                    assert_eq(st, 200, f"create root term: {td}")
                    tid = td["id"]
                    ws_url = hub_url.rstrip("/") + f"/s/{sid6}/api/term/{tid}/ws?cols=80&rows=24"
                    try:
                        async with sess.ws_connect(ws_url, headers={"Origin": hub_origin}) as ws:
                            first = await ws.receive_json(timeout=10)
                            assert_true(first.get("op") == "ready" and 800 <= first.get("unlock_left", 0) <= 900,
                                        f"hub must pass the unlock time left: {first}")
                        hub_db_py(
                            "import sqlite3, time; con = sqlite3.connect('/data/hub.db'); "
                            "con.execute('UPDATE sessions SET reauth_until = ? WHERE reauth_until > ?', (time.time() + 4, time.time())); "
                            "con.commit()")
                        t0 = time.monotonic()
                        ops, buf, close_code = [], b"", None
                        async with sess.ws_connect(ws_url, headers={"Origin": hub_origin}) as ws:
                            first = await ws.receive_json(timeout=10)
                            assert_true(first.get("op") == "ready" and 1 <= first.get("unlock_left", 0) <= 4, f"short unlock: {first}")
                            await ws.send_bytes(b"echo __KIT_UNLOCK_LIVE__\n")
                            while time.monotonic() - t0 < 20:
                                msg = await ws.receive(timeout=15)
                                if msg.type == WSMsgType.TEXT:
                                    ops.append(json.loads(msg.data).get("op"))
                                elif msg.type == WSMsgType.BINARY:
                                    buf += msg.data
                                else:
                                    close_code = ws.close_code
                                    break
                        elapsed = time.monotonic() - t0
                        assert_true(b"__KIT_UNLOCK_LIVE__" in buf, f"terminal should work while unlocked: {buf[-300:]!r}")
                        assert_true("unlock_expired" in ops, f"no unlock_expired notice: {ops}")
                        assert_true(close_code is not None and elapsed < 12, f"not closed at expiry (code={close_code}, {elapsed:.1f}s)")
                        await asyncio.sleep(1.5)  # the host rounds the time left down, so it may close up to 1 s early
                        st, _, _, sl, _ = await hub_req(sess, hub_url, hub_origin, "GET", f"/s/{sid6}/api/term/sessions")
                        assert_true(not sl.get("reauth_active"), "hub should report the unlock as expired")
                        assert_true(any(s["id"] == tid for s in sl["sessions"]), "tmux session must survive the lock")
                    finally:
                        await hub_req(sess, hub_url, hub_origin, "POST", "/api/reauth", {"password": main_pw})
                        await hub_req(sess, hub_url, hub_origin, "DELETE", f"/s/{sid6}/api/term/sessions/{tid}")
                    return f"unlock_left passed by hub; closed {elapsed:.1f}s after a 4 s unlock (code {close_code}); session kept"

                async def check_p6_ai_ops_and_prompts():
                    st, _, _, t, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/cron/jobs",
                                                   {"name": "kit ai broken", "schedule": "@daily", "command": "echo password=hunter2secret; exit 4"})
                    assert_eq(st, 200, f"create task: {t}")
                    tid = t["job"]["id"]
                    try:
                        st, _, _, rn, _ = await hub_req(sess, hub_url, hub_origin, "POST", f"/s/{sid6}/api/cron/jobs/{tid}/run?wait=1", {})
                        assert_eq(rn["run"]["status"], "failed")
                        _, r = await mcp_call(sess, p6keys["read"], "tools/call", {"name": "ops_overview", "arguments": {"server": sid6}})
                        assert_true(not r["result"].get("isError"), f"ops_overview error: {r}")
                        ops = json.loads(r["result"]["content"][0]["text"])
                        for section in ("active_alerts", "backups", "scheduled_tasks", "apps", "pending_safe_changes", "needs_attention"):
                            assert_true(section in ops, f"missing {section}: {list(ops)}")
                        task = next(x for x in ops["scheduled_tasks"] if x["name"] == "kit ai broken")
                        assert_true(task["failing_streak"] == 1 and task["last_run"]["exit"] == 4, f"task: {task}")
                        assert_true("hunter2secret" not in json.dumps(ops), "secret leaked through ops_overview")
                        assert_true(any("kit ai broken" in x for x in ops["needs_attention"]), ops["needs_attention"])
                    finally:
                        await hub_req(sess, hub_url, hub_origin, "DELETE", f"/s/{sid6}/api/cron/jobs/{tid}")
                    _, tl = await mcp_call(sess, p6keys["read"], "tools/list")
                    tools = {x["name"]: x for x in tl["result"]["tools"]}
                    assert_true(tools["read_file"]["annotations"]["readOnlyHint"] and tools["ops_overview"]["annotations"]["readOnlyHint"], "read-only hints")
                    assert_true(tools["run_command"]["annotations"]["destructiveHint"] and not tools["run_command"]["annotations"]["readOnlyHint"], "destructive hint")
                    _, ini = await mcp_call(sess, p6keys["read"], "initialize", {"protocolVersion": "2025-06-18"})
                    assert_true("prompts" in ini["result"]["capabilities"], ini["result"]["capabilities"])
                    _, pl = await mcp_call(sess, p6keys["read"], "prompts/list")
                    names = {x["name"] for x in pl["result"]["prompts"]}
                    assert_true({"daily_checkup", "diagnose_site", "safe_change", "fix_failed_task", "security_review"} <= names, names)
                    _, pg = await mcp_call(sess, p6keys["read"], "prompts/get", {"name": "diagnose_site", "arguments": {"server": "web1", "target": "shop.example.com", "symptom": "502"}})
                    txt = pg["result"]["messages"][0]["content"]["text"]
                    assert_true("shop.example.com" in txt and "investigate_problem" in txt, txt)
                    _, bad = await mcp_call(sess, p6keys["read"], "prompts/get", {"name": "diagnose_site", "arguments": {"server": "web1"}})
                    assert_eq(bad["error"]["code"], -32602)
                    return f"ops_overview sections ok, failing task flagged, secret redacted; annotations; {len(names)} prompts"

                async def check_p6_readonly_secret_paths():
                    refused = []
                    for path in ("/proc/self/environ", "/proc/1/environ", "/etc/ssh/ssh_host_ed25519_key", "/root/.pm2/dump.pm2"):
                        _, r = await mcp_call(sess, p6keys["read"], "tools/call", {"name": "read_file", "arguments": {"server": sid6, "path": path}})
                        txt = r["result"]["content"][0]["text"]
                        assert_true(r["result"]["isError"] or "approval" in txt.lower(), f"look-only key read {path}: {txt[:200]}")
                        assert_true("PATH=" not in txt and "PRIVATE KEY" not in txt, f"secret leaked for {path}")
                        refused.append(path)
                    _, r = await mcp_call(sess, p6keys["read"], "tools/call", {"name": "read_file", "arguments": {"server": sid6, "path": "/etc/hostname"}})
                    assert_true(not r["result"]["isError"], "normal file must stay readable")
                    return f"{len(refused)} secret paths refused; normal file readable"

                await p6r.run_async("p6.metrics_history", check_p6_metrics)
                await p6r.run_async("p6.uptime_alert_cycle", check_p6_uptime_alert_cycle)
                await p6r.run_async("p6.test_alert_event", check_p6_test_alert_event)
                await p6r.run_async("p6.ledger_actor_chain", check_p6_ledger_and_actor)
                await p6r.run_async("p6.investigate_read_only", check_p6_investigate)
                await p6r.run_async("p6.readonly_key_secret_paths", check_p6_readonly_secret_paths)
                await p6r.run_async("p6.approval_bound_to_args", check_p6_approval_bound_to_args)
                await p6r.run_async("p6.guard_firewall_autorevert", check_p6_guard_firewall_autorevert)
                await p6r.run_async("p6.guard_sshd_validate_undo", check_p6_guard_sshd)
                await p6r.run_async("p6.backup_restore_verify", check_p6_backup_cycle)
                await p6r.run_async("p6.twofa_and_sessions", check_p6_twofa_sessions)
                await p6r.run_async("p6.scheduled_tasks", check_p6_scheduled_tasks)
                await p6r.run_async("p6.ai_ops_overview_prompts", check_p6_ai_ops_and_prompts)
                await p6r.run_async("p6.root_terminal_unlock_expiry", check_p6_root_terminal_unlock_expiry)
                try:
                    await p6r.run_async("p6.app_launcher", check_p6_app_launcher)
                finally:
                    run_cmd(["docker", "rm", "-f", "mskit-kitweb", "mskit-kitweb-previous"], check=False)
                await p6r.run_async("p6.audit_chain_tamper", check_p6_audit_chain)


    finally:
        if target_runner is not None:
            await target_runner.cleanup()
        if not args.keep:
            if agent_proc is not None and agent_proc.poll() is None:
                agent_proc.terminate()
                try:
                    agent_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    agent_proc.kill()
            if suites & {"host", "ai"}:
                run_cmd(["systemctl", "stop", "myservers-test-svc.service"], check=False)
                run_cmd(["systemctl", "reset-failed", "myservers-test-svc.service"], check=False)
                run_cmd(["docker", "rm", "-f", "myservers-test-prot"], check=False)
                run_cmd(["tmux", "-L", "myservers-test", "kill-server"], check=False)
            run_cmd(["docker", "rm", "-f", "myservers-test-hub"], check=False)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--srcdir", required=True)
    p.add_argument("--workdir", required=True)
    p.add_argument("--results", required=True)
    p.add_argument("--suites", nargs="+", required=True)
    p.add_argument("--quick", action="store_true")
    p.add_argument("--keep", action="store_true")
    args = p.parse_args()
    asyncio.run(main_async(args))


if __name__ == "__main__":
    main()
