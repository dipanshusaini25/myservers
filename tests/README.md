# My Servers — Isolated Regression Test Kit

Single-command pre-deploy regression suite covering the current local code in `hub/`, `host/`, `agent/`, `Dockerfile`, and `start.sh` inside a completely isolated sandbox on the VPS (`/root/myservers-test/`).

## Quick start

Run from the repository root in Git Bash:

```bash
# Full regression suite (rebuilds hub + desktop images, runs all checks)
bash tests/run.sh

# Fast pre-flight (~2 minutes; skips desktop image build and slow wait checks)
bash tests/run.sh --quick

# Run only specific suite(s)
bash tests/run.sh --only hub,ai
bash tests/run.sh --only desktop

# Keep sandbox resources on failure/completion for debugging
bash tests/run.sh --keep
```

## Suites and coverage

| Suite | Checks | Notes |
|---|---|---|
| `static` | `static.python_syntax`, `static.js_syntax`, `static.shell_syntax` | `ast.parse` on all `.py`, `node --check` on `.js` + inline `<script>` blocks, `sh -n`/`bash -n` (+ `shellcheck` if installed in a test image). |
| `hub` | `hub.build_image`, `hub.signup_login_logout`, `hub.cookie_flags`, `hub.csrf_origin_referer`, `hub.rate_limits`, `hub.pairing_list_rename`, `hub.reauth_gate`, `hub.activity_approvals_audit` | Builds `workspace-hub:kit-test` from local `hub/` + `host/`. Tests CSRF Origin/Referer on POST & WS, cookie flags (`HttpOnly; SameSite=Strict; Secure; Path=/hub/`), login/claim rate limits, re-auth 15m gate. |
| `host` | `host.terminal_tmux_reattach`, `host.files_chunked_20mb`, `host.files_ops_guards`, `host.sys_read_and_logs`, `host.protected_resources`, `host.health_snapshot` | Runs `host_agent.py` in `/root/myservers-test/work/host-sandbox` with `TMUX_SOCKET=myservers-test`, `JOB_SLICE=myservers-test-jobs.slice`, `TERM_SLICE=myservers-test-term.slice`, and `EXTRA_PROTECTED_*` pointing only at test resources (`myservers-test-svc.service`, `myservers-test-prot`, sandbox dir). |
| `ports` | `ports.list`, `ports.deny_list`, `ports.ticket_onetime`, `ports.ticket_expiry`, `ports.proxy_get_post_ws_large`, `ports.cookie_header_location` | Tests Phase 3 port-origin proxy against an ephemeral `127.0.0.1` HTTP+WS server: 8 MB download sha256, WS echo, cookie/header stripping, `Location` rewrite, `/__ms/exit`, deny list, one-time ticket, and 61.5 s ticket expiry (skipped in `--quick`). |
| `ai` | `ai.mcp_init_tools`, `ai.key_modes_read_ask_full`, `ai.protected_always_ask`, `ai.hard_blocks`, `ai.approval_status_timeout`, `ai.revoke_key_expires_pending`, `ai.deferred_hard_block_refused`, `ai.shell_session_cwd_env`, `ai.long_job_status_input_kill`, `ai.chunked_binary_rw`, `ai.activity_entries`, `ai.web_push_mock` | Tests Phase 4 MCP tools, `read`/`ask`/`full` keys, protected resources always asking, hard blocks, deferred approvals + `approval_status`, key revocation expiring pending approvals & denying waiters, deferred hard-block refusal, persistent shell cwd/env, long job `status`/`input`/`kill`, 350 KB base64 chunked RW, activity log, and Web Push + `410 Gone` pruning against local `mock_push.py`. |
| `install` | `install.sha256_tamper_refusal`, `install.fresh_no_systemd`, `install.idempotent_rerun`, `install.self_update_and_rollback`, `install.uninstall` | Runs `hub/static/install.sh` inside a throwaway `ubuntu:24.04` container (`MYSERVERS_TEST_NO_SYSTEMD=1`) talking to `myservers-test-hub-inst` on `myservers-test-net`. Tests sha256 mismatch refusal, fresh install, idempotent re-run, self-update + watchdog auto-rollback (skipped in `--quick`), and `--uninstall`. |
| `desktop` | `desktop.keyframe_fix_client_js`, `desktop.build_image`, `desktop.hello_and_patch_cap`, `desktop.small_change_patches_vs_video`, `desktop.covers_id_and_clear`, `desktop.scroll_stays_video`, `desktop.video_path_no_patches`, `desktop.idle_cpu_near_zero` | Runs Node VM test on real `agent/static/client.js` (`waitingKey` / `kf` 500 ms throttle). In full mode, builds `workspace-proto:kit-test` and runs `myservers-test-desk` (TCP only) to verify Option B lossless patches, `covers` clearing, large-change video path, `<video>` client receiving 0 patches, and idle cgroup CPU. |

## Expected runtimes

- **Full mode** (`bash tests/run.sh`): ~4–6 minutes (includes `workspace-hub:kit-test` and `workspace-proto:kit-test` builds, 20 MB chunked upload/download, `ubuntu:24.04` package install + self-update rollback, and 61.5 s port ticket expiry).
- **Quick mode** (`bash tests/run.sh --quick`): ~1.5–2.5 minutes (skips desktop image build/container tests, 61.5 s ticket expiry, and self-update/rollback).

## What it creates and removes

All temporary files and resources use the `myservers-test*` or `kit-test` namespace and are removed automatically via `trap` (even on failure or Ctrl-C, unless `--keep` is passed):
- `/root/myservers-test/` directory (source copy, test scripts, sandbox hub DB, host sandbox, scratch files)
- Containers: `myservers-test-hub`, `myservers-test-hub-inst`, `myservers-test-install`, `myservers-test-prot`, `myservers-test-desk`
- Network: `myservers-test-net`
- Images: `workspace-hub:kit-test`, `workspace-proto:kit-test` (and `ubuntu:24.04` if it was pulled by the run)
- Systemd transient unit & slices: `myservers-test-svc.service`, `myservers-test-jobs.slice`, `myservers-test-term.slice`
- tmux socket: `myservers-test`
- Ephemeral `127.0.0.1` ports chosen via `ss` (never `8090`, `8095`, `8096`, `8443`, or any port in use)

## What it never touches

- Live services (`myservers-host`, `nginx`, `docker`, `ssh`, `pm2-root`, plus anything listed in `EXTRA_PROTECTED_UNITS`)
- Live containers (`workspace-hub`, `workspace-proto`, `workspace-1`) or their images/volumes
- Live hub DB, `/opt/myservers`, `/etc/myservers`, `/etc/systemd/system`, `/etc/nginx`, `/etc/ufw`
- Live tmux socket (`myservers`)
- Docker build cache or volumes (never runs `docker builder prune`, `docker system prune`, or `docker volume prune`)
