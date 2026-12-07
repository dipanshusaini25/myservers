#!/usr/bin/env python3
"""Shared helpers for the My Servers isolated regression test kit."""
import asyncio
import json
import os
import re
import socket
import subprocess
import time
from pathlib import Path

import aiohttp

FORBIDDEN_PORTS = {8090, 8095, 8096, 8443}


def used_tcp_udp_ports():
    """Return all currently listening TCP and UDP ports reported by ss."""
    used = set(FORBIDDEN_PORTS)
    for flag in ("-tlnH", "-ulnH"):
        res = subprocess.run(["ss", flag], capture_output=True, text=True, check=False)
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            local = parts[3]
            if ":" not in local:
                continue
            pstr = local.rsplit(":", 1)[1]
            if pstr.isdigit():
                used.add(int(pstr))
    return used


def pick_free_ports(count, lo=21000, hi=49000):
    """Pick `count` free 127.0.0.1 ports not in ss output or FORBIDDEN_PORTS."""
    used = used_tcp_udp_ports()
    chosen = []
    for port in range(lo, hi):
        if len(chosen) >= count:
            break
        if port in used:
            continue
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(("127.0.0.1", port))
            chosen.append(port)
            used.add(port)
        except OSError:
            continue
        finally:
            sock.close()
    if len(chosen) < count:
        raise RuntimeError(f"Could only allocate {len(chosen)}/{count} free ports")
    return chosen


class CheckRunner:
    """Runs named checks, captures PASS/FAIL/SKIP + key metric, and appends JSONL."""

    def __init__(self, suite, results_path):
        self.suite = suite
        self.results_path = Path(results_path)
        self.results = []

    def record(self, name, status, metric="", detail="", duration_s=0.0):
        entry = {
            "suite": self.suite,
            "name": name,
            "status": status,
            "metric": str(metric),
            "detail": str(detail),
            "duration_s": round(duration_s, 2),
        }
        self.results.append(entry)
        self.results_path.parent.mkdir(parents=True, exist_ok=True)
        with self.results_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
        tag = status
        extra = f" ({metric})" if metric else ""
        if detail and status != "PASS":
            extra += f" - {detail}"
        print(f"[{tag}] {name}{extra}", flush=True)

    def skip(self, name, reason="--quick"):
        self.record(name, "SKIP", metric=reason, detail=reason, duration_s=0.0)

    def run_sync(self, name, fn):
        t0 = time.monotonic()
        try:
            metric = fn()
            self.record(name, "PASS", metric=metric or "", duration_s=time.monotonic() - t0)
            return True
        except Exception as exc:  # noqa: BLE001
            self.record(
                name,
                "FAIL",
                metric=f"{time.monotonic() - t0:.2f}s",
                detail=f"{type(exc).__name__}: {exc}",
                duration_s=time.monotonic() - t0,
            )
            return False

    async def run_async(self, name, coro_fn):
        t0 = time.monotonic()
        try:
            metric = await coro_fn()
            self.record(name, "PASS", metric=metric or "", duration_s=time.monotonic() - t0)
            return True
        except Exception as exc:  # noqa: BLE001
            self.record(
                name,
                "FAIL",
                metric=f"{time.monotonic() - t0:.2f}s",
                detail=f"{type(exc).__name__}: {exc}",
                duration_s=time.monotonic() - t0,
            )
            return False


async def wait_http_ready(url, timeout_s=30):
    deadline = time.monotonic() + timeout_s
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=3)) as sess:
        while time.monotonic() < deadline:
            try:
                async with sess.get(url) as resp:
                    if resp.status < 500:
                        return
            except Exception:  # noqa: BLE001
                pass
            await asyncio.sleep(0.25)
    raise RuntimeError(f"Timed out waiting for HTTP ready at {url}")


async def wait_for(predicate, timeout_s=20, interval=0.2, desc="condition"):
    deadline = time.monotonic() + timeout_s
    last_err = None
    while time.monotonic() < deadline:
        try:
            val = predicate()
            if asyncio.iscoroutine(val):
                val = await val
            if val:
                return val
        except Exception as exc:  # noqa: BLE001
            last_err = exc
        await asyncio.sleep(interval)
    raise TimeoutError(f"Timed out waiting for {desc}" + (f" (last error: {last_err})" if last_err else ""))


def assert_true(cond, msg="assertion failed"):
    if not cond:
        raise AssertionError(msg)


def assert_eq(actual, expected, msg=""):
    if actual != expected:
        prefix = f"{msg}: " if msg else ""
        raise AssertionError(f"{prefix}expected {expected!r}, got {actual!r}")


async def hub_req(session, base_url, origin, method, path, json_body=None, headers=None, cookies=None):
    hdrs = dict(headers or {})
    if method.upper() in ("POST", "PUT", "PATCH", "DELETE") and "Origin" not in hdrs and "Referer" not in hdrs:
        hdrs["Origin"] = origin
    async with session.request(
        method,
        base_url.rstrip("/") + path,
        json=json_body,
        headers=hdrs,
        cookies=cookies,
        allow_redirects=False,
    ) as resp:
        raw = await resp.read()
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception:  # noqa: BLE001
            parsed = None
        return resp.status, dict(resp.headers), resp.cookies, parsed, raw


async def mcp_call(session, mcp_url, method, params=None, headers=None, rpc_id=1):
    payload = {"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params or {}}
    async with session.post(mcp_url, json=payload, headers=headers or {}) as resp:
        data = await resp.json(content_type=None)
        return resp.status, data
