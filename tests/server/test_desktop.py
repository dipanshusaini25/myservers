#!/usr/bin/env python3
"""Isolated desktop streaming regression checks (patches, covers, scroll, video fallback, idle CPU, keyframe fix)."""
import argparse
import asyncio
import json
import secrets
import struct
import subprocess
import time
import zlib
from pathlib import Path

import aiohttp
from aiohttp import WSMsgType

from common import (
    CheckRunner,
    assert_eq,
    assert_true,
    pick_free_ports,
    wait_http_ready,
)

HEADER = struct.Struct("!BBdIHI")       # 20 bytes: type(1), flags, send_ms, seq, server_ms, covers
PATCH_HEADER = struct.Struct("!BIdIHH")  # 21 bytes: type(2), id, capture_ms, seq, server_ms, nrects
PATCH_RECT = struct.Struct("!HHHHI")     # 12 bytes: x, y, w, h, len


def run_cmd(cmd, check=True):
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def draw_rect_in_container(x, y, w, h, color_rgb):
    """Draw a filled rectangle directly on DISPLAY=:1 inside myservers-test-desk via python3-xlib."""
    py = (
        "from Xlib import display, X; "
        "d = display.Display(':1'); "
        "r = d.screen().root; "
        f"gc = r.create_gc(foreground=0x{color_rgb:06x}, subwindow_mode=X.IncludeInferiors); "
        f"r.fill_rectangle(gc, {x}, {y}, {w}, {h}); "
        "d.sync()"
    )
    res = subprocess.run(
        ["docker", "exec", "myservers-test-desk", "python3", "-c", py],
        capture_output=True, text=True, check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"X11 draw failed: {res.stderr.strip()}")


def read_cgroup_cpu_usec():
    res = subprocess.run(
        ["docker", "exec", "myservers-test-desk", "cat", "/sys/fs/cgroup/cpu.stat"],
        capture_output=True, text=True, check=True,
    )
    for line in res.stdout.splitlines():
        if line.startswith("usage_usec "):
            return int(line.split()[1])
    raise RuntimeError("usage_usec not found in /sys/fs/cgroup/cpu.stat")


def parse_packet(data: bytes):
    ptype = data[0]
    if ptype == 1:
        _, flags, send_ms, seq, srv_ms, covers = HEADER.unpack_from(data, 0)
        return {
            "type": 1,
            "keyframe": bool(flags & 1),
            "send_ms": send_ms,
            "seq": seq,
            "srv_ms": srv_ms,
            "covers": covers,
            "payload_len": len(data) - HEADER.size,
        }
    if ptype == 2:
        _, pid, cap_ms, seq, srv_ms, nrects = PATCH_HEADER.unpack_from(data, 0)
        off = PATCH_HEADER.size
        rects = []
        for _ in range(nrects):
            rx, ry, rw, rh, clen = PATCH_RECT.unpack_from(data, off)
            off += PATCH_RECT.size
            comp = data[off:off + clen]
            off += clen
            raw = zlib.decompress(comp)
            assert_eq(len(raw), rw * rh * 4, f"patch rect {rw}x{rh} BGRx len")
            rects.append((rx, ry, rw, rh, clen))
        return {
            "type": 2,
            "id": pid,
            "cap_ms": cap_ms,
            "seq": seq,
            "srv_ms": srv_ms,
            "rects": rects,
        }
    return {"type": ptype}


async def main_async(args):
    results_path = Path(args.results)
    src_dir = Path(args.srcdir)
    runner = CheckRunner("desktop", results_path)

    # Always run fast client.js keyframe-fix Node test (both full and --quick).
    def check_keyframe_fix():
        js_test = Path(__file__).with_name("test_keyframe_client.js")
        client_js = src_dir / "agent/static/client.js"
        res = run_cmd(["node", str(js_test), str(client_js)], check=False)
        assert_eq(res.returncode, 0, f"node keyframe test failed: {res.stdout} {res.stderr}")
        return "focus ok, kf <=1/500ms"

    runner.run_sync("desktop.keyframe_fix_client_js", check_keyframe_fix)

    if args.quick:
        for name in (
            "desktop.build_image",
            "desktop.hello_and_patch_cap",
            "desktop.small_change_patches_vs_video",
            "desktop.covers_id_and_clear",
            "desktop.scroll_stays_video",
            "desktop.video_path_no_patches",
            "desktop.idle_cpu_near_zero",
        ):
            runner.skip(name, "--quick")
        return

    desk_port = pick_free_ports(1)[0]
    desk_token = secrets.token_urlsafe(16)
    desk_url = f"http://127.0.0.1:{desk_port}/"
    desk_origin = f"http://127.0.0.1:{desk_port}"

    def build_desktop_image():
        t0 = time.monotonic()
        res = run_cmd(["nice", "-n", "15", "docker", "build", "-q", "-t", "workspace-proto:kit-test", str(src_dir)], check=False)
        assert_eq(res.returncode, 0, f"docker build failed: {res.stderr}")
        return f"built ({time.monotonic() - t0:.1f}s)"

    if not runner.run_sync("desktop.build_image", build_desktop_image):
        return

    run_cmd(["docker", "rm", "-f", "myservers-test-desk"], check=False)
    run_cmd([
        "docker", "run", "-d", "--name", "myservers-test-desk",
        "--cpus=1.0", "--memory=1g", "--memory-swap=1g", "--pids-limit=256", "--shm-size=256m",
        "-p", f"127.0.0.1:{desk_port}:8090",
        "-e", f"TOKEN={desk_token}",
        "-e", "CAPTURE=event",
        "-e", "SETTLE_MS=4",
        "-e", "ENCODE_FPS=24",
        "-e", "BITRATE_KBPS=2000",
        "-e", "PATCHES=1",
        "-e", "PUBLIC_IPS=",
        "workspace-proto:kit-test",
    ])

    try:
        await wait_http_ready(desk_url, timeout_s=30)
        # Wait until X11 + XDamage inside container is ready (agent ready log) and XFCE finishes initial map
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            logs = run_cmd(["docker", "logs", "myservers-test-desk"], check=False)
            if "agent ready" in (logs.stdout + logs.stderr):
                break
            await asyncio.sleep(0.5)
        await asyncio.sleep(2.0)

        jar = aiohttp.CookieJar(unsafe=True)
        async with aiohttp.ClientSession(cookie_jar=jar, timeout=aiohttp.ClientTimeout(total=30)) as sess:
            async with sess.post(desk_url + "auth", json={"key": desk_token}) as resp:
                assert_eq(resp.status, 200, "desktop auth failed")

            async def _open_ws(patches: bool):
                ws = await sess.ws_connect(
                    desk_url + "ws",
                    headers={"Origin": desk_origin},
                    max_msg_size=8 * 1024 * 1024,
                )
                hello = await ws.receive_json(timeout=8)
                assert_eq(hello.get("t"), "hello")
                await ws.send_json({"t": "hello", "patches": patches})
                return ws, hello

            async def _recv_packets(ws, duration_s, stop_pred=None):
                pkts = []
                end = time.monotonic() + duration_s
                while time.monotonic() < end:
                    rem = max(0.05, end - time.monotonic())
                    try:
                        msg = await ws.receive(timeout=min(rem, 0.5))
                    except asyncio.TimeoutError:
                        continue
                    if msg.type == WSMsgType.BINARY:
                        pkt = parse_packet(msg.data)
                        pkts.append(pkt)
                        if stop_pred and stop_pred(pkts):
                            break
                return pkts

            last_patch_id = 0

            async def check_hello_and_patch_cap():
                ws, hello = await _open_ws(True)
                try:
                    pkts = await _recv_packets(
                        ws, 5.0, stop_pred=lambda ps: any(p["type"] == 1 and p["keyframe"] for p in ps),
                    )
                    kf = next((p for p in pkts if p["type"] == 1 and p["keyframe"]), None)
                    assert_true(kf is not None, "initial keyframe did not arrive")
                    return f"{hello['w']}x{hello['h']} kf={kf['payload_len']}B"
                finally:
                    await ws.close()

            async def check_small_change_and_covers():
                nonlocal last_patch_id
                ws, _ = await _open_ws(True)
                try:
                    # Wait for initial keyframe
                    init_pkts = await _recv_packets(ws, 5.0, stop_pred=lambda ps: any(p["type"] == 1 and p["keyframe"] for p in ps))
                    assert_true(any(p["type"] == 1 and p["keyframe"] for p in init_pkts), "initial keyframe did not arrive")
                    # Allow PATCH_QUIET_S (0.3s) to pass
                    await asyncio.sleep(0.45)

                    # Draw 2 tiny 24x24 rects (far below 4% screen area)
                    draw_rect_in_container(60, 60, 24, 24, 0xFF2200)
                    p1 = await _recv_packets(ws, 2.5, stop_pred=lambda ps: any(p["type"] == 2 for p in ps))
                    patches1 = [p for p in p1 if p["type"] == 2]
                    assert_true(len(patches1) >= 1, f"expected patch packet for 24x24 draw, got {p1}")
                    pid1 = patches1[-1]["id"]

                    await asyncio.sleep(0.2)
                    draw_rect_in_container(100, 60, 24, 24, 0x00FF22)
                    p2 = await _recv_packets(ws, 2.5, stop_pred=lambda ps: any(p["type"] == 2 and p["id"] > pid1 for p in ps))
                    patches2 = [p for p in p2 if p["type"] == 2 and p["id"] > pid1]
                    assert_true(len(patches2) >= 1, f"expected second patch packet (after {pid1}), got {p2}")

                    pid2 = patches2[-1]["id"]
                    assert_true(pid2 > pid1, f"patch id should increase: {pid1} -> {pid2}")
                    last_patch_id = pid2
                    return f"patches id {pid1}->{pid2}, {len(patches2[-1]['rects'])} rect(s)"
                finally:
                    await ws.close()

            async def check_covers_id_and_clear():
                ws, _ = await _open_ws(True)
                try:
                    await _recv_packets(ws, 5.0, stop_pred=lambda ps: any(p["type"] == 1 and p["keyframe"] for p in ps))
                    await asyncio.sleep(0.45)
                    draw_rect_in_container(140, 60, 24, 24, 0x2288FF)
                    pkts = await _recv_packets(ws, 2.0, stop_pred=lambda ps: any(p["type"] == 2 for p in ps))
                    patch_ids = [p["id"] for p in pkts if p["type"] == 2]
                    assert_true(patch_ids, "no patch received before video check")
                    max_pid = max(patch_ids)

                    # Trigger a large redraw (>4% area) so a full video frame encodes and covers >= max_pid
                    await asyncio.sleep(0.05)
                    draw_rect_in_container(200, 100, 600, 400, 0x334455)
                    v_pkts = await _recv_packets(
                        ws, 3.0, stop_pred=lambda ps: any(p["type"] == 1 and p["covers"] >= max_pid for p in ps),
                    )
                    v_cov = [p["covers"] for p in v_pkts if p["type"] == 1]
                    assert_true(any(c >= max_pid for c in v_cov), f"covers did not reach {max_pid}: {v_cov}")
                    return f"patch={max_pid} -> covers={max(v_cov)}"
                finally:
                    await ws.close()

            async def check_scroll_stays_video():
                ws, _ = await _open_ws(True)
                try:
                    await _recv_packets(ws, 5.0, stop_pred=lambda ps: any(p["type"] == 1 and p["keyframe"] for p in ps))
                    await asyncio.sleep(0.4)
                    # Draw large rects (> 4% of 1280x720 = 36864 px; 700x500 = 350000 px)
                    draw_rect_in_container(50, 50, 700, 500, 0x112233)
                    await asyncio.sleep(0.08)
                    draw_rect_in_container(50, 50, 700, 500, 0x445566)
                    # Also draw a small rect inside PATCH_QUIET_S (0.3s) — must still stay video
                    await asyncio.sleep(0.05)
                    draw_rect_in_container(60, 60, 24, 24, 0xFF00FF)
                    pkts = await _recv_packets(ws, 1.2)
                    vid_cnt = sum(1 for p in pkts if p["type"] == 1)
                    # Ignore unrelated desktop panel/clock ticks outside (40,40)-(760,560)
                    # after PATCH_QUIET_S, while catching any patch over the drawn region.
                    scroll_patches = [
                        p for p in pkts if p["type"] == 2
                        and any(
                            rx < 760 and rx + rw > 40 and ry < 560 and ry + rh > 40
                            for rx, ry, rw, rh, _ in p["rects"]
                        )
                    ]
                    assert_true(vid_cnt >= 1, "large change did not produce video frame")
                    assert_eq(len(scroll_patches), 0, f"large change/quiet-window sent patches: {scroll_patches}")
                    return f"video={vid_cnt}, patches=0"
                finally:
                    await ws.close()

            async def check_video_path_no_patches():
                ws, _ = await _open_ws(False)
                try:
                    await _recv_packets(ws, 5.0, stop_pred=lambda ps: any(p["type"] == 1 and p["keyframe"] for p in ps))
                    await asyncio.sleep(0.45)
                    draw_rect_in_container(60, 60, 24, 24, 0xAABBCC)
                    pkts = await _recv_packets(ws, 1.2)
                    patch_cnt = sum(1 for p in pkts if p["type"] == 2)
                    assert_eq(patch_cnt, 0, f"<video> path (patches=false) must receive 0 patches, got {patch_cnt}")
                    return "0 patches sent"
                finally:
                    await ws.close()

            async def check_idle_cpu():
                ws, _ = await _open_ws(True)
                try:
                    await _recv_packets(ws, 5.0, stop_pred=lambda ps: any(p["type"] == 1 and p["keyframe"] for p in ps))
                    # Let sharpen re-sends finish (~0.6s)
                    await asyncio.sleep(1.0)
                    u1 = read_cgroup_cpu_usec()
                    t1 = time.monotonic()
                    await _recv_packets(ws, 3.0)
                    u2 = read_cgroup_cpu_usec()
                    dt = time.monotonic() - t1
                    cpu_pct = ((u2 - u1) / (dt * 1_000_000.0)) * 100.0
                    assert_true(cpu_pct < 8.0, f"idle CPU too high: {cpu_pct:.2f}%")
                    return f"{cpu_pct:.2f}% CPU"
                finally:
                    await ws.close()

            await runner.run_async("desktop.hello_and_patch_cap", check_hello_and_patch_cap)
            await runner.run_async("desktop.small_change_patches_vs_video", check_small_change_and_covers)
            await runner.run_async("desktop.covers_id_and_clear", check_covers_id_and_clear)
            await runner.run_async("desktop.scroll_stays_video", check_scroll_stays_video)
            await runner.run_async("desktop.video_path_no_patches", check_video_path_no_patches)
            await runner.run_async("desktop.idle_cpu_near_zero", check_idle_cpu)

    finally:
        if not args.keep:
            run_cmd(["docker", "rm", "-f", "myservers-test-desk"], check=False)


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
