"""Links this workspace to its owner's account on the hub and keeps it reachable.

First run: trades the one-time code from the app (CLAIM_CODE) for this server's own ID and
secret, saved in STATE. After that it keeps one outgoing WebSocket to the hub, so the
server needs no open ports, address or domain. For each request the hub forwards, it opens
a fresh outgoing stream and replays the request against the local agent.
"""
import asyncio
import json
import os
from pathlib import Path

import aiohttp
from aiohttp import WSMsgType

HUB = os.environ.get("HUB_URL", "").rstrip("/") + "/"
LOCAL = f"http://127.0.0.1:{os.environ.get('PORT', '8090')}"
TOKEN = os.environ.get("TOKEN", "")
STATE = Path(os.environ.get("HUB_STATE", "/home/ws/.config/workspace-hub.json"))
CHUNK = 64 * 1024
MAX_MSG = 8 * 1024 * 1024
DROP = {"host", "content-length", "transfer-encoding", "connection", "upgrade"}


def log(message):
    print(f"hub: {message}", flush=True)


async def claim(session, code):
    """Returns the saved link, or None if the code is refused."""
    for attempt in range(10):
        try:
            async with session.post(HUB + "agent/claim", json={"code": code}) as response:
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
    STATE.parent.mkdir(parents=True, exist_ok=True)
    temp = STATE.with_suffix(".tmp")
    temp.write_text(json.dumps(data))
    os.chmod(temp, 0o600)
    temp.replace(STATE)
    log(f"linked to your account as \"{data['name']}\" ({data['server_id']})")
    return data


async def body_from(hub):
    while True:
        msg = await hub.receive()
        if msg.type != WSMsgType.BINARY:
            return
        yield msg.data


async def serve_http(session, hub, head, headers):
    method = head["method"]
    data = body_from(hub) if method in ("POST", "PUT", "PATCH") else None
    async with session.request(method, LOCAL + head["path"], headers=headers, data=data,
                               allow_redirects=False) as response:
        await hub.send_json({"status": response.status,
                             "headers": list(response.headers.items())})
        async for chunk in response.content.iter_chunked(CHUNK):
            await hub.send_bytes(chunk)


async def serve_websocket(session, hub, path, headers):
    async with session.ws_connect(LOCAL + path, headers=headers, max_msg_size=MAX_MSG) as local:
        async def pipe(source, target):
            async for msg in source:
                if msg.type == WSMsgType.TEXT:
                    await target.send_str(msg.data)
                elif msg.type == WSMsgType.BINARY:
                    await target.send_bytes(msg.data)

        tasks = [asyncio.ensure_future(pipe(hub, local)), asyncio.ensure_future(pipe(local, hub))]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in tasks:
            task.cancel()


async def serve(session, auth, rid):
    try:
        async with session.ws_connect(HUB + f"agent/stream/{rid}", headers=auth,
                                      heartbeat=30, max_msg_size=MAX_MSG) as hub:
            head = await hub.receive_json()
            headers = {k: v for k, v in head["headers"].items() if k.lower() not in DROP}
            headers["Cookie"] = f"ws_token={TOKEN}"  # the hub already checked who this is
            if head.get("host"):
                headers["Host"] = head["host"]  # the agent checks the page's origin against it
            if head["ws"]:
                await serve_websocket(session, hub, head["path"], headers)
            else:
                await serve_http(session, hub, head, headers)
    except Exception as error:  # noqa: BLE001 - one failed request must not stop the link
        # Status only: the full error would print the request headers, key included.
        status = getattr(error, "status", "")
        log(f"request failed ({type(error).__name__} {status})")


async def stay_connected(session, link):
    auth = {"Authorization": f"Bearer {link['server_id']}.{link['secret']}"}
    delay = 1
    while True:
        try:
            async with session.ws_connect(HUB + "agent/control", headers=auth,
                                          heartbeat=25) as control:
                log("online")
                delay = 1
                async for msg in control:
                    if msg.type != WSMsgType.TEXT:
                        continue
                    message = json.loads(msg.data)
                    if message.get("op") == "open":
                        asyncio.ensure_future(serve(session, auth, message["id"]))
                    elif message.get("op") == "unlinked":
                        STATE.unlink(missing_ok=True)
                        log("removed from its account in the app; no longer reachable")
                        return
            log("connection to hub closed; reconnecting")
        except aiohttp.WSServerHandshakeError as error:
            if error.status == 401:
                STATE.unlink(missing_ok=True)
                log("the hub no longer knows this server; add it again with a new code")
                return
            log(f"hub refused ({error.status}); retrying")
        except (aiohttp.ClientError, OSError, asyncio.TimeoutError) as error:
            log(f"hub unreachable ({error!r}); retrying in {delay} s")
        await asyncio.sleep(delay)
        delay = min(delay * 2, 30)


async def main():
    if not HUB.startswith("http") or not TOKEN:
        log("HUB_URL or TOKEN not set; not linking")
        return
    timeout = aiohttp.ClientTimeout(total=None, sock_connect=15)
    async with aiohttp.ClientSession(timeout=timeout, auto_decompress=False) as session:
        link = json.loads(STATE.read_text()) if STATE.exists() else None
        if link is None:
            code = os.environ.get("CLAIM_CODE", "")
            if not code:
                log("not linked and no code given")
                return
            link = await claim(session, code)
            if link is None:
                return
        await stay_connected(session, link)


if __name__ == "__main__":
    asyncio.run(main())
