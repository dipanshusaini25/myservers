# MyServers: control a Linux server like an app

Managing a Linux server usually means SSH and the command line. MyServers lets a non-technical person install it once on a server and then use that server from a phone or PC browser: its desktop, files, apps, ports, scheduled tasks and security alerts. AI assistants can also connect to it through MCP, with human approval for anything risky.

It runs live on my own Ubuntu VPS.

## What it does

- **Remote desktop in the browser:** a Linux desktop runs in a Docker container and streams to the browser at 30 fps. Small screen changes, such as text appearing in a terminal, are sent as compressed patches instead of video frames. This cut CPU use from 4.2% to 0.4% during terminal output.
- **Server control without SSH:** terminal, file manager, services, Docker containers, open ports, processes, health checks, backups and scheduled (cron) tasks, all from the web app.
- **Port forwarding:** open a private app running on the server through short-lived tickets on a separate origin, without exposing the port to the internet.
- **AI access through MCP:** a Model Context Protocol endpoint (`/hub/mcp`) exposes 25+ tools (server health, logs, files, services, Docker, commands, screenshots) to AI assistants. Each AI key has a mode, risky actions always wait for the owner's approval, some actions are blocked completely, and revoking a key cancels its pending approvals.
- **Safe updates:** update bundles are signed with ed25519 and verified by the installer and the agent. If a new version does not come online, the installer restores the previous one.

## Architecture

```
 Phone / PC browser                       AI assistant (MCP client)
        │  HTTPS + WebSocket                     │  HTTPS
        ▼                                        ▼
 ┌──────────────────────────── hub (hub/) ─────────────────────────────┐
 │ aiohttp web app + SQLite: accounts, servers, sessions, MCP endpoint, │
 │ approvals, web push, port-forward tickets                            │
 └──────────────▲──────────────────────────────────▲────────────────────┘
                │ outbound WebSocket               │ outbound WebSocket
 ┌──────────────┴───────────────┐   ┌──────────────┴───────────────────┐
 │ host agent (host/)            │   │ desktop agent (agent/)            │
 │ runs on the server (systemd): │   │ Docker container: Xorg desktop,   │
 │ terminal, files, services,    │   │ GStreamer video, patch stream     │
 │ Docker, ports, cron, health   │   │                                   │
 └───────────────────────────────┘   └───────────────────────────────────┘
```

Both agents connect **out** to the hub, so the server needs no extra inbound ports. The host agent runs with its own CPU and memory limits, and starts terminals and AI jobs in separate systemd slices so they survive agent restarts (see `host/SLICES.md`).

## Tech

Python (asyncio, aiohttp), JavaScript, WebSockets, GStreamer, Docker, nginx, systemd, SQLite, Bash.

## Folder layout

| Folder | What it holds |
|---|---|
| `hub/` | Central web app, MCP endpoint, web UI (`static/app.html`) and the installer script (`static/install.sh`) |
| `host/` | Host agent that runs on each server, with its web UI tabs (`static/`) |
| `agent/` | Desktop container agent and browser viewer |
| `tools/` | Bundle signing tool (pure-Python ed25519) |
| `tests/` | Regression suite (48 checks) |

## Install on a server

On Ubuntu 20.04–24.04 or Debian 12, with the hub running:

```sh
curl -fsSL https://<your-hub>/hub/install.sh | sudo sh -s -- <CLAIM-CODE>
```

The claim code comes from the web app. `--uninstall` removes the agent and keeps config backups.

## Deploy and test

The deploy scripts read your server from environment variables:

```sh
SERVER=myserver ./host-deploy.sh                          # host agent
SERVER=myserver PUBLIC_DOMAIN=example.com ./hub-deploy.sh # hub
SERVER=myserver bash tests/run.sh                         # 48 checks, about 2.5 minutes
```

`SERVER` is an SSH host name from your `~/.ssh/config`. The test suite builds the code in a sandbox on the server, runs static, hub, host, ports, AI, install and desktop checks, then cleans up. It never touches live services (see `tests/README.md`).

## Configuration

| Variable | Used by | Purpose |
|---|---|---|
| `PUBLIC_URL` | hub | Public address of the hub, e.g. `https://example.com/hub/` |
| `PORT_PUBLIC_URL` | hub | Separate origin for port forwarding |
| `VAPID_SUBJECT` | hub | Contact for web push notifications |
| `PROTECTED_PUBLIC_DOMAINS` | host agent | Domains the agent must never break |
| `EXTRA_PROTECTED_UNITS` | host agent | Extra systemd services the AI may never stop |
| `EXTRA_PROTECTED_PM2` | host agent | Extra PM2 apps the AI may never stop |

## Built with

Designed by me and built with AI coding agents (Claude Code and Antigravity), with every change reviewed and tested on a live server.
