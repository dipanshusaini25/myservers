#!/bin/bash
# Reusable, isolated regression test kit entry point (runs from laptop Git Bash).
# Copies current local hub/, host/, agent/, and tests/ to /root/myservers-test/ on the server,
# runs everything there under nice -n 15, prints a PASS/FAIL table, and always cleans up.
set -euo pipefail

SERVER="${SERVER:?set SERVER to your ssh host, e.g. SERVER=myserver}"
SSH_OPTS="-o BatchMode=yes"

cd "$(dirname "$0")/.."

KEEP=0
QUICK=0
ONLY_ARGS=()

usage() {
    cat <<EOF
Usage: bash tests/run.sh [--only suite[,suite...]] [--quick] [--keep]

Suites: static, hub, host, ports, ai, p6, install, desktop (default: all)
Options:
  --only <suites>  Run only selected suite(s); repeatable or comma-separated.
  --quick          Skip desktop image build and slow tests (61s ticket expiry, self-update/rollback).
  --keep           Skip sandbox cleanup on the server for debugging.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --only)
            shift
            [ "$#" -gt 0 ] || { echo "--only requires a value" >&2; exit 2; }
            ONLY_ARGS+=(--only "$1")
            ;;
        --only=*)
            ONLY_ARGS+=("$1")
            ;;
        --quick)
            QUICK=1
            ;;
        --keep)
            KEEP=1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

REMOTE_FLAGS=()
[ "$QUICK" -eq 1 ] && REMOTE_FLAGS+=(--quick)
[ "$KEEP" -eq 1 ] && REMOTE_FLAGS+=(--keep)
if [ "${#ONLY_ARGS[@]}" -gt 0 ]; then
    REMOTE_FLAGS+=("${ONLY_ARGS[@]}")
fi

REMOTE_DONE=0
fallback_cleanup() {
    local rc=$?
    if [ "$REMOTE_DONE" -eq 0 ] && [ "$KEEP" -eq 0 ]; then
        ssh $SSH_OPTS "$SERVER" bash -s <<'CLEAN' >/dev/null 2>&1 || true
pkill -f '/root/myservers-test/src/host/host_agent.py' 2>/dev/null || true
systemctl stop myservers-test-svc.service myservers-test-jobs.slice myservers-test-term.slice myservers-test.slice 2>/dev/null || true
systemctl reset-failed myservers-test-svc.service 2>/dev/null || true
tmux -L myservers-test kill-server 2>/dev/null || true
cids="$(docker ps -aq --filter 'name=^/myservers-test-' 2>/dev/null || true)"
[ -n "$cids" ] && docker rm -f $cids >/dev/null 2>&1 || true
docker network rm myservers-test-net >/dev/null 2>&1 || true
docker rmi -f workspace-hub:kit-test workspace-proto:kit-test >/dev/null 2>&1 || true
rm -rf /root/myservers-test
CLEAN
    fi
    exit "$rc"
}
trap fallback_cleanup INT TERM EXIT

# Quick local syntax check before uploading (if py launcher or python3 is available).
if command -v py >/dev/null 2>&1; then
    py -3 -c "import ast, pathlib; [ast.parse(p.read_text(encoding='utf-8'), filename=str(p)) for pat in ('hub/*.py','host/*.py','agent/*.py','tests/**/*.py') for p in pathlib.Path('.').glob(pat)]"
elif command -v python3 >/dev/null 2>&1; then
    python3 -c "import ast, pathlib; [ast.parse(p.read_text(encoding='utf-8'), filename=str(p)) for pat in ('hub/*.py','host/*.py','agent/*.py','tests/**/*.py') for p in pathlib.Path('.').glob(pat)]"
fi

echo "Uploading current local code and test kit to $SERVER:/root/myservers-test/ ..."
tar --exclude='__pycache__' --exclude='*.pyc' --exclude='hub/_host' \
    -czf - hub host agent Dockerfile start.sh xorg-dummy.conf tests \
    | ssh $SSH_OPTS "$SERVER" "rm -rf /root/myservers-test && mkdir -p /root/myservers-test/src && tar xzf - -C /root/myservers-test/src && mv /root/myservers-test/src/tests /root/myservers-test/tests && chmod +x /root/myservers-test/tests/run.sh /root/myservers-test/tests/server/remote_run.sh"

set +e
ssh $SSH_OPTS "$SERVER" "nice -n 15 bash /root/myservers-test/tests/server/remote_run.sh ${REMOTE_FLAGS[*]-}"
RC=$?
set -e
REMOTE_DONE=1
exit "$RC"
