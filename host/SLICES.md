# Host Agent Systemd Slices

`myservers-host.service` runs under its own cgroup limits (`Nice=5`, `CPUQuota=50%`, `MemoryMax=256M`, `KillMode=process`) so the idle daemon cannot starve live host workloads.

To keep human terminals and AI-launched jobs out of that `256M` / `50%` cap—and to allow them to survive `myservers-host` restarts—`host/host_agent.py` spawns them into separate transient systemd slices via `systemd-run` (no static `.slice` unit files in `/etc/systemd/system` are required on systemd 255 / Ubuntu 24.04):

1. **`myservers-jobs.slice`** (overridable via `JOB_SLICE` env):
   - Used by AI `POST /api/ai/exec` jobs (`systemd-run --unit=myservers-job-<id> --slice=myservers-jobs.slice --property=Nice=5 --collect ...`).
   - Runs outside `myservers-host.service` (no `256M` memory cap), survives agent restarts, and logs output to `/var/lib/myservers/jobs/<id>.log` (capped at 50 MB with tail-preserving truncation).

2. **`myservers-term.slice`** (overridable via `TERM_SLICE` env):
   - Used when starting a **new** `tmux -L <socket>` server for the human terminal (`systemd-run --scope --slice=myservers-term.slice --property=Nice=5 ...`).
   - If a `tmux` server is already running for that user/socket, `host_agent.py` attaches to the existing server directly without interrupting live sessions.
