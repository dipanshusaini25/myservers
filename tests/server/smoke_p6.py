#!/usr/bin/env python3
"""Fast smoke checks for Phase 6 host modules (ledger, monitor, investigator).

Imports host_agent.py as a module with DATA_DIR pointed at a scratch folder, so it never
touches /var/lib/myservers. Everything it runs is read-only on the host.
Usage: DATA_DIR=/tmp/x python3 smoke_p6.py /path/to/host_agent.py
"""
import asyncio
import importlib.util
import json
import os
import sys
import time

path = sys.argv[1]
spec = importlib.util.spec_from_file_location("host_agent_p6", path)
ha = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ha)

results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond), detail))
    print(("PASS " if cond else "FAIL ") + name + (f" — {detail}" if detail else ""), flush=True)


async def main():
    # ledger: append, chain verifies, tampering detected
    for i in range(5):
        ha._ledger_add("post /api/sys/services/x/action", "", f"step {i} password=hunter2", actor="owner")
    v = ha._ledger_verify()
    check("ledger.chain_ok", v["ok"] and v["checked"] == 5, json.dumps(v))
    entries = ha._ledger_read(10)
    check("ledger.redacts", all("hunter2" not in e["detail"] for e in entries), entries[0]["detail"])
    lines = ha.LEDGER_FILE.read_text().splitlines()
    tampered = json.loads(lines[2])
    tampered["detail"] = "edited"
    lines[2] = json.dumps(tampered)
    ha.LEDGER_FILE.write_text("\n".join(lines) + "\n")
    v2 = ha._ledger_verify()
    check("ledger.tamper_detected", not v2["ok"] and v2.get("seq") == 3, json.dumps(v2))
    ha.LEDGER_FILE.unlink()
    ha._ledger_state.update({"prev": None, "seq": None})

    # monitor sampling and ranges
    ha._mon_take_sample()
    await asyncio.sleep(1.2)
    pt = ha._mon_take_sample()
    check("monitor.sample", pt is not None and len(pt) == len(ha.MONITOR_FIELDS) and 0 <= pt[1] <= 100, str(pt))
    t0 = time.perf_counter()
    for _ in range(200):
        ha._mon_take_sample()
    cost_ms = (time.perf_counter() - t0) * 1000 / 200
    check("monitor.sample_cost", cost_ms < 5, f"{cost_ms:.2f} ms per sample")
    now = int(time.time())
    for i in range(1500):
        p = list(pt)
        p[0] = now - (1500 - i) * 60
        p[1] = 50 + (i % 10)
        ha._mon_add_point(p)
    check("monitor.ring_bounded", len(ha._mon["fine"]) == ha.MONITOR_FINE_POINTS, str(len(ha._mon["fine"])))
    for rng in ("1h", "6h", "24h", "7d"):
        pts = ha._mon_points(rng, 360)
        check(f"monitor.range_{rng}", 0 < len(pts) <= 360, str(len(pts)))
    ha._mon_save()
    saved = json.loads(ha.MONITOR_HISTORY_FILE.read_text())
    check("monitor.persist", len(saved["fine"]) == ha.MONITOR_FINE_POINTS, f"{ha.MONITOR_HISTORY_FILE.stat().st_size} bytes")

    # alert state machine (no hub link: events queue in pending)
    ha._mon["config"] = ha._mon_validate_config({"cpu_pct": 50, "cpu_minutes": 1})
    ha._mon["fine"].clear()
    for i in range(3):
        p = list(pt)
        p[0] = now + i
        p[1] = 99.0
        p[7] = 10.0
        ha._mon["fine"].append(p)
    await ha._mon_eval_thresholds()
    check("alerts.cpu_fires", "cpu" in ha._mon["active"], str(list(ha._mon["active"])))
    p = list(pt)
    p[0] = now + 10
    p[1] = 5.0
    p[7] = 10.0
    ha._mon["fine"].append(p)
    await ha._mon_eval_thresholds()
    states = [e["state"] for e in ha._mon["pending"] if e["key"] == "cpu"]
    check("alerts.cpu_resolves", "cpu" not in ha._mon["active"] and states == ["firing", "resolved"], str(states))

    try:
        ha._mon_validate_config({"checks": [{"url": "ftp://x"}]})
        check("config.rejects_bad_url", False)
    except ValueError as err:
        check("config.rejects_bad_url", True, str(err))

    # uptime probe against nothing listening
    ha._mon["config"] = ha._mon_validate_config({})
    import aiohttp
    async with aiohttp.ClientSession() as s:
        ok, status, ms, err = await ha._mon_probe(s, {"url": "http://127.0.0.1:1/", "timeout": 3, "keyword": ""})
    check("uptime.refused", not ok and "refused" in err.lower(), err)

    # investigator: whole server, a service, a domain, invalid input
    for target in ("", "nginx", "ssh.service"):
        t0 = time.perf_counter()
        rep = await ha.investigate(target, "", 60)
        took = time.perf_counter() - t0
        check(f"investigate[{target or 'server'}]", rep["read_only"] and rep["status"] in ("healthy", "problem_found", "inconclusive")
              and took < 12, f"{rep['status']} · {len(rep['evidence'])} facts · {len(rep['hypotheses'])} hyps · {took:.1f}s · {rep['summary']}")
    sites = ha._parse_nginx_sites()
    if sites:
        dom = sites[0]["domain"]
        rep = await ha.investigate(dom, "site slow", 30)
        check(f"investigate[{dom}]", rep["target"]["kind"] == "website", f"{rep['status']} · ports={rep['target']['ports']} units={rep['target']['units']} pm2={rep['target']['pm2']} · {rep['took_ms']} ms · {rep['summary']}")
        blob = json.dumps(rep)
        check("investigate.no_secrets", "PRIVATE KEY-----\n" not in blob and "srvai_" not in blob)
    try:
        await ha.investigate("x; rm -rf /", "", 30)
        check("investigate.rejects_injection", False)
    except ValueError:
        check("investigate.rejects_injection", True)

    # redaction samples
    samples = {
        "postgres://app:S3cretPw@db:5432/x": "S3cretPw",
        "Cookie: hub_session=abcdef123456": "abcdef123456",
        "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U": "dozjgNryP4J3",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----": "MIIEowIBAAKCAQEA",
        "DB_PASSWORD=hunter2": "hunter2",
    }
    leaked = [s for s, secret in samples.items() if secret in ha.redact_secrets(s)]
    check("redact.samples", not leaked, str(leaked))

    failed = [r for r in results if not r[1]]
    print(f"SUMMARY {len(results) - len(failed)}/{len(results)} passed")
    return 1 if failed else 0


sys.exit(asyncio.run(main()))
