#!/usr/bin/env python3
"""Minimal local mock Web Push receiver run inside myservers-test-hub container.

Logs every incoming POST to a JSONL file and returns:
  - 410 Gone for paths containing 'gone'
  - 201 Created otherwise
"""
import json
import sys
from pathlib import Path

from aiohttp import web


def main():
    port = int(sys.argv[1])
    log_path = Path(sys.argv[2])

    async def handle_push(request):
        body = await request.read()
        entry = {
            "method": request.method,
            "path": request.path,
            "has_auth": bool(request.headers.get("Authorization")),
            "auth_prefix": (request.headers.get("Authorization") or "")[:20],
            "ttl": request.headers.get("TTL"),
            "content_encoding": request.headers.get("Content-Encoding"),
            "body_bytes": len(body),
        }
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
        if "gone" in request.path:
            return web.Response(status=410, text="Gone")
        return web.Response(status=201, text="Created")

    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handle_push)
    web.run_app(app, host="127.0.0.1", port=port, print=None, access_log=None)


if __name__ == "__main__":
    main()
