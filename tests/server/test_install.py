#!/usr/bin/env python3
"""Isolated Phase 5 installer, sha256 tamper, idempotency, self-update/rollback, and uninstall checks."""
import argparse
import asyncio
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import time
from pathlib import Path

import aiohttp

from common import (
    CheckRunner,
    assert_eq,
    assert_true,
    hub_req,
    pick_free_ports,
    wait_for,
    wait_http_ready,
)


def run_cmd(cmd, check=True):
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def docker_exec(container, cmd_str, env=None, check=True):
    cmd = ["docker", "exec"]
    for k, v in (env or {}).items():
        cmd.extend(["-e", f"{k}={v}"])
    cmd.extend([container, "sh", "-c", cmd_str])
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


async def main_async(args):
    results_path = Path(args.results)
    work_dir = Path(args.workdir)
    src_dir = Path(args.srcdir)
    runner = CheckRunner("install", results_path)

    hub_port, port_fwd_port = pick_free_ports(2)
    hub_local_url = f"http://127.0.0.1:{hub_port}/"
    hub_net_url = f"http://myservers-test-hub-inst:{hub_port}/"
    hub_net_origin = f"http://myservers-test-hub-inst:{hub_port}"
    port_net_origin = f"http://myservers-test-hub-inst:{port_fwd_port}"

    inst_hub_data = work_dir / "inst-hub-data"
    inst_dl_dir = work_dir / "inst-dl"
    inst_hub_data.mkdir(parents=True, exist_ok=True)
    inst_dl_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(inst_hub_data, 0o777)

    # Extract built host-agent bundle from workspace-hub:kit-test into writable inst_dl_dir.
    run_cmd(["docker", "rm", "-f", "myservers-test-dl-tmp"], check=False)
    run_cmd(["docker", "create", "--name", "myservers-test-dl-tmp", "workspace-hub:kit-test"])
    try:
        run_cmd(["docker", "cp", "myservers-test-dl-tmp:/opt/hub/dl/host-agent.json", str(inst_dl_dir / "host-agent.json")])
        run_cmd(["docker", "cp", "myservers-test-dl-tmp:/opt/hub/dl/host-agent.tar.gz", str(inst_dl_dir / "host-agent.tar.gz")])
    finally:
        run_cmd(["docker", "rm", "-f", "myservers-test-dl-tmp"], check=False)

    orig_tgz = (inst_dl_dir / "host-agent.tar.gz").read_bytes()
    orig_meta = json.loads((inst_dl_dir / "host-agent.json").read_text())

    # Create isolated bridge network + pull ubuntu:24.04 if needed.
    run_cmd(["docker", "network", "rm", "myservers-test-net"], check=False)
    run_cmd(["docker", "network", "create", "myservers-test-net"])

    u_chk = run_cmd(["docker", "image", "inspect", "ubuntu:24.04"], check=False)
    if u_chk.returncode != 0:
        run_cmd(["docker", "pull", "-q", "ubuntu:24.04"])

    run_cmd(["docker", "rm", "-f", "myservers-test-hub-inst", "myservers-test-install"], check=False)
    run_cmd([
        "docker", "run", "-d", "--name", "myservers-test-hub-inst",
        "--network", "myservers-test-net",
        "--cpus=0.5", "--memory=256m", "--pids-limit=128",
        "-p", f"127.0.0.1:{hub_port}:{hub_port}",
        "-v", f"{inst_hub_data}:/data",
        "-v", f"{inst_dl_dir}:/opt/hub/dl",
        "-e", f"PORT={hub_port}",
        "-e", "DB=/data/hub.db",
        "-e", f"PUBLIC_URL={hub_net_url}",
        "-e", f"PORT_LISTEN=0.0.0.0:{port_fwd_port}",
        "-e", f"PORT_PUBLIC_URL={port_net_origin}",
        "workspace-hub:kit-test",
    ])
    run_cmd([
        "docker", "run", "-d", "--name", "myservers-test-install",
        "--network", "myservers-test-net",
        "--cpus=1.0", "--memory=512m", "--pids-limit=256",
        "ubuntu:24.04", "sleep", "900",
    ])

    await wait_http_ready(hub_local_url, timeout_s=25)

    jar = aiohttp.CookieJar(unsafe=True)
    timeout = aiohttp.ClientTimeout(total=120)
    email = f"inst-{secrets.token_hex(4)}@example.com"
    pw = "InstPass!2345"

    try:
        async with aiohttp.ClientSession(cookie_jar=jar, timeout=timeout) as sess:
            st, _, _, d, _ = await hub_req(
                sess, hub_local_url, hub_net_origin, "POST", "/api/signup",
                {"email": email, "password": pw},
            )
            assert_eq(st, 200, f"inst hub signup: {d}")

            rendered_install = (src_dir / "hub/static/install.sh").read_text(encoding="utf-8").replace("__HUB_URL__", hub_net_url)
            inst_script_local = work_dir / "install-rendered.sh"
            inst_script_local.write_text(rendered_install, encoding="utf-8")
            run_cmd(["docker", "cp", str(inst_script_local), "myservers-test-install:/tmp/install.sh"])

            sid = None

            async def check_sha256_tamper():
                # Tamper bundle bytes while leaving host-agent.json untouched
                (inst_dl_dir / "host-agent.tar.gz").write_bytes(b"TAMPERED-BYTES-NOT-GZIP")
                try:
                    res = docker_exec(
                        "myservers-test-install",
                        "MYSERVERS_TEST_NO_SYSTEMD=1 sh /tmp/install.sh ABC-234",
                        check=False,
                    )
                    assert_true(res.returncode != 0, "tampered bundle must fail install.sh")
                    combined = res.stdout + res.stderr
                    assert_true("checksum did not match" in combined.lower(), f"unexpected error: {combined}")
                    chk = docker_exec("myservers-test-install", "test ! -e /opt/myservers/host_agent.py", check=False)
                    assert_eq(chk.returncode, 0, "/opt/myservers should not exist after tamper refusal")
                finally:
                    (inst_dl_dir / "host-agent.tar.gz").write_bytes(orig_tgz)
                return "tampered sha256 refused"

            async def check_fresh_no_systemd():
                nonlocal sid
                st, _, _, cd, _ = await hub_req(sess, hub_local_url, hub_net_origin, "POST", "/api/codes")
                assert_eq(st, 200)
                code = cd["code"]
                t0 = time.monotonic()
                res = docker_exec(
                    "myservers-test-install",
                    f"MYSERVERS_TEST_NO_SYSTEMD=1 UPDATE_ROLLBACK_TIMEOUT=6 sh -c 'curl -fsSL {hub_net_url}install.sh | sh -s -- {code}'",
                    check=False,
                )
                assert_eq(res.returncode, 0, f"fresh install failed: {res.stdout}\n{res.stderr}")
                assert_true("is installed, linked, and online" in res.stdout, f"missing online message: {res.stdout}")

                perm = docker_exec("myservers-test-install", "stat -c '%a' /etc/myservers/hub.json")
                assert_eq(perm.stdout.strip(), "600", "hub.json mode must be 600")

                st, _, _, srvs, _ = await hub_req(sess, hub_local_url, hub_net_origin, "GET", "/api/servers")
                assert_eq(st, 200)
                srv = next((s for s in srvs if s["online"]), None)
                assert_true(srv is not None, "installed server not online on hub")
                sid = srv["id"]
                return f"online sid={sid} ({time.monotonic() - t0:.1f}s)"

            async def check_idempotent_rerun():
                before_id = docker_exec("myservers-test-install", "python3 -c \"import json; print(json.load(open('/etc/myservers/hub.json'))['server_id'])\"").stdout.strip()
                res = docker_exec(
                    "myservers-test-install",
                    f"MYSERVERS_TEST_NO_SYSTEMD=1 UPDATE_ROLLBACK_TIMEOUT=6 sh -c 'curl -fsSL {hub_net_url}install.sh | sh'",
                    check=False,
                )
                assert_eq(res.returncode, 0, f"idempotent rerun failed: {res.stdout}\n{res.stderr}")
                after_id = docker_exec("myservers-test-install", "python3 -c \"import json; print(json.load(open('/etc/myservers/hub.json'))['server_id'])\"").stdout.strip()
                assert_eq(after_id, before_id, "idempotent rerun changed server_id")

                async def _back_online():
                    _, _, _, srvs, _ = await hub_req(sess, hub_local_url, hub_net_origin, "GET", "/api/servers")
                    return any(s["id"] == sid and s["online"] for s in srvs)

                await wait_for(_back_online, timeout_s=15, desc="agent back online after rerun")
                return f"idempotent sid={before_id}"

            async def check_self_update_and_rollback():
                # Build an updated bundle with VERSION bumped
                upd_ver = orig_meta["version"] + "-upd"
                stage = work_dir / "upd-stage"
                shutil.rmtree(stage, ignore_errors=True)
                stage.mkdir(parents=True)
                run_cmd(["tar", "-xzf", str(inst_dl_dir / "host-agent.tar.gz"), "-C", str(stage)])
                ha_txt = (stage / "host_agent.py").read_text(encoding="utf-8")
                ha_txt_upd = ha_txt.replace(f'VERSION = "{orig_meta["version"]}"', f'VERSION = "{upd_ver}"', 1)
                (stage / "host_agent.py").write_text(ha_txt_upd, encoding="utf-8")
                upd_tgz = work_dir / "upd.tar.gz"
                run_cmd(["tar", "-czf", str(upd_tgz), "-C", str(stage), "."])
                upd_bytes = upd_tgz.read_bytes()
                (inst_dl_dir / "host-agent.tar.gz").write_bytes(upd_bytes)
                (inst_dl_dir / "host-agent.json").write_text(json.dumps({
                    "version": upd_ver,
                    "sha256": hashlib.sha256(upd_bytes).hexdigest(),
                    "size": len(upd_bytes),
                }))

                st, _, _, _, _ = await hub_req(sess, hub_local_url, hub_net_origin, "POST", "/api/reauth", {"password": pw})
                assert_eq(st, 200)
                st, _, _, ures, _ = await hub_req(sess, hub_local_url, hub_net_origin, "POST", f"/api/servers/{sid}/update")
                assert_eq(st, 200, f"update apply: {ures}")
                assert_eq(ures.get("to_version"), upd_ver)

                async def _updated_online():
                    _, _, _, srvs, _ = await hub_req(sess, hub_local_url, hub_net_origin, "GET", "/api/servers")
                    s = next((x for x in srvs if x["id"] == sid), None)
                    return s if (s and s["online"] and s["version"] == upd_ver) else None

                await wait_for(_updated_online, timeout_s=20, desc="updated agent online")

                # Now push a broken agent that exits immediately -> watchdog rolls back after ~6s
                bad_ver = orig_meta["version"] + "-bad"
                (stage / "host_agent.py").write_text(
                    f'#!/usr/bin/env python3\nVERSION = "{bad_ver}"\nimport sys\nsys.exit(1)\n',
                    encoding="utf-8",
                )
                bad_tgz = work_dir / "bad.tar.gz"
                run_cmd(["tar", "-czf", str(bad_tgz), "-C", str(stage), "."])
                bad_bytes = bad_tgz.read_bytes()
                (inst_dl_dir / "host-agent.tar.gz").write_bytes(bad_bytes)
                (inst_dl_dir / "host-agent.json").write_text(json.dumps({
                    "version": bad_ver,
                    "sha256": hashlib.sha256(bad_bytes).hexdigest(),
                    "size": len(bad_bytes),
                }))

                st, _, _, ures2, _ = await hub_req(sess, hub_local_url, hub_net_origin, "POST", f"/api/servers/{sid}/update")
                assert_eq(st, 200, f"bad update apply: {ures2}")

                async def _rolled_back_online():
                    _, _, _, srvs, _ = await hub_req(sess, hub_local_url, hub_net_origin, "GET", "/api/servers")
                    s = next((x for x in srvs if x["id"] == sid), None)
                    return s if (s and s["online"] and s["version"] == upd_ver) else None

                def _rollback_file_created():
                    return docker_exec(
                        "myservers-test-install",
                        "test -f /var/lib/myservers/last-rollback.json",
                        check=False,
                    ).returncode == 0

                await wait_for(_rollback_file_created, timeout_s=25, desc="last-rollback.json created")
                await wait_for(_rolled_back_online, timeout_s=20, desc="watchdog rollback online")
                return f"update->{upd_ver}, rollback->{upd_ver}"

            async def check_rerun_bad_bundle_rolls_back():
                # Re-running install.sh with a bundle whose agent never comes online must put the
                # working agent back (nightly review H2), not leave the server unreachable.
                ver_cmd = "grep -m1 -o '^VERSION = \"[^\"]*\"' /opt/myservers/host_agent.py | cut -d'\"' -f2"
                before_ver = docker_exec("myservers-test-install", ver_cmd).stdout.strip()
                assert_true(before_ver, "could not read installed VERSION")
                stage = work_dir / "rerun-bad-stage"
                shutil.rmtree(stage, ignore_errors=True)
                stage.mkdir(parents=True)
                (work_dir / "orig.tar.gz").write_bytes(orig_tgz)
                run_cmd(["tar", "-xzf", str(work_dir / "orig.tar.gz"), "-C", str(stage)])
                (stage / "host_agent.py").write_text('#!/usr/bin/env python3\nVERSION = "broken"\nimport sys\nsys.exit(1)\n', encoding="utf-8")
                bad_tgz = work_dir / "rerun-bad.tar.gz"
                run_cmd(["tar", "-czf", str(bad_tgz), "-C", str(stage), "."])
                bad_bytes = bad_tgz.read_bytes()
                (inst_dl_dir / "host-agent.tar.gz").write_bytes(bad_bytes)
                (inst_dl_dir / "host-agent.json").write_text(json.dumps({
                    "version": "broken", "sha256": hashlib.sha256(bad_bytes).hexdigest(), "size": len(bad_bytes)}))
                try:
                    res = docker_exec(
                        "myservers-test-install",
                        f"MYSERVERS_TEST_NO_SYSTEMD=1 sh -c 'curl -fsSL {hub_net_url}install.sh | sh'",
                        check=False,
                    )
                    assert_true(res.returncode != 0, "broken bundle must not report success")
                    assert_true("previous version was restored" in (res.stdout + res.stderr), f"no rollback message: {res.stdout}\n{res.stderr}")
                    after_ver = docker_exec("myservers-test-install", ver_cmd).stdout.strip()
                    assert_eq(after_ver, before_ver, "previous agent not restored on disk")

                    async def _online_again():
                        _, _, _, srvs, _ = await hub_req(sess, hub_local_url, hub_net_origin, "GET", "/api/servers")
                        s = next((x for x in srvs if x["id"] == sid), None)
                        return s if (s and s["online"] and s["version"] == before_ver) else None
                    await wait_for(_online_again, timeout_s=25, desc="restored agent online")
                finally:
                    (inst_dl_dir / "host-agent.tar.gz").write_bytes(orig_tgz)
                    (inst_dl_dir / "host-agent.json").write_text(json.dumps(orig_meta))
                return f"broken bundle refused, {before_ver} restored and online"

            async def check_uninstall():
                res = docker_exec(
                    "myservers-test-install",
                    "MYSERVERS_TEST_NO_SYSTEMD=1 sh /tmp/install.sh --uninstall",
                    check=False,
                )
                assert_eq(res.returncode, 0, f"uninstall failed: {res.stdout}\n{res.stderr}")
                chk = docker_exec(
                    "myservers-test-install",
                    "test ! -e /opt/myservers && test ! -e /var/lib/myservers && test ! -e /run/myservers && test ! -e /etc/myservers",
                    check=False,
                )
                assert_eq(chk.returncode, 0, "install directories remained after --uninstall")
                return "all dirs removed"

            await runner.run_async("install.sha256_tamper_refusal", check_sha256_tamper)
            await runner.run_async("install.fresh_no_systemd", check_fresh_no_systemd)
            await runner.run_async("install.idempotent_rerun", check_idempotent_rerun)
            if args.quick:
                runner.skip("install.self_update_and_rollback", "--quick")
            else:
                await runner.run_async("install.self_update_and_rollback", check_self_update_and_rollback)
            if sid:
                await runner.run_async("install.rerun_bad_bundle_rolls_back", check_rerun_bad_bundle_rolls_back)
            await runner.run_async("install.uninstall", check_uninstall)

    finally:
        if not args.keep:
            run_cmd(["docker", "rm", "-f", "myservers-test-install", "myservers-test-hub-inst"], check=False)
            run_cmd(["docker", "network", "rm", "myservers-test-net"], check=False)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--srcdir", required=True)
    p.add_argument("--workdir", required=True)
    p.add_argument("--results", required=True)
    p.add_argument("--quick", action="store_true")
    p.add_argument("--keep", action="store_true")
    args = p.parse_args()
    asyncio.run(main_async(args))


if __name__ == "__main__":
    main()
