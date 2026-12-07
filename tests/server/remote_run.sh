#!/bin/bash
# Runs inside /root/myservers-test on the server (invoked by tests/run.sh).
set -uo pipefail

BASE_DIR="/root/myservers-test"
SRC_DIR="$BASE_DIR/src"
TESTS_DIR="$BASE_DIR/tests"
WORK_DIR="$BASE_DIR/work"
RESULTS="$WORK_DIR/results.jsonl"

QUICK=0
KEEP=0
ONLY_LIST=()

while [ "$#" -gt 0 ]; do
    case "$1" in
        --quick) QUICK=1 ;;
        --keep) KEEP=1 ;;
        --only)
            shift
            [ "$#" -gt 0 ] || { echo "--only requires a suite name" >&2; exit 2; }
            IFS=',' read -ra _parts <<< "$1"
            for _p in "${_parts[@]}"; do
                [ -n "$_p" ] && ONLY_LIST+=("$_p")
            done
            ;;
        --only=*)
            _val="${1#--only=}"
            IFS=',' read -ra _parts <<< "$_val"
            for _p in "${_parts[@]}"; do
                [ -n "$_p" ] && ONLY_LIST+=("$_p")
            done
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
    shift
done

if [ "${#ONLY_LIST[@]}" -eq 0 ]; then
    SUITES=(static hub host ports ai p6 install desktop)
else
    SUITES=("${ONLY_LIST[@]}")
fi

has_suite() {
    local target="$1"
    for s in "${SUITES[@]}"; do
        [ "$s" = "$target" ] && return 0
    done
    return 1
}

HAD_UBUNTU=0
if docker image inspect ubuntu:24.04 >/dev/null 2>&1; then
    HAD_UBUNTU=1
fi

CLEANED=0
cleanup() {
    local rc=$?
    if [ "$CLEANED" -eq 1 ]; then
        return
    fi
    CLEANED=1

    if [ "$KEEP" -eq 1 ]; then
        echo ""
        echo "[--keep] Skipping cleanup. Sandbox preserved at $BASE_DIR"
        echo "To clean up manually later:"
        echo "  pkill -f '$SRC_DIR/host/host_agent.py' || true"
        echo "  systemctl stop myservers-test-svc.service myservers-test-jobs.slice myservers-test-term.slice 2>/dev/null || true"
        echo "  tmux -L myservers-test kill-server 2>/dev/null || true"
        echo "  docker rm -f \$(docker ps -aq --filter 'name=^/myservers-test-') 2>/dev/null || true"
        echo "  docker network rm myservers-test-net 2>/dev/null || true"
        echo "  docker rmi -f workspace-hub:kit-test workspace-proto:kit-test 2>/dev/null || true"
        echo "  rm -rf $BASE_DIR"
        exit "$rc"
    fi

    # 1. Stop any sandboxed host_agent or tracked pids
    if [ -d "$WORK_DIR/pids" ]; then
        for pf in "$WORK_DIR/pids"/*.pid; do
            [ -f "$pf" ] || continue
            pid="$(cat "$pf" 2>/dev/null || true)"
            if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
                kill "$pid" 2>/dev/null || true
                sleep 0.3
                kill -9 "$pid" 2>/dev/null || true
            fi
        done
    fi
    pkill -f "$SRC_DIR/host/host_agent.py" 2>/dev/null || true

    # 2. Stop transient test systemd units/slices and sandbox tmux server
    systemctl stop myservers-test-svc.service 2>/dev/null || true
    systemctl reset-failed myservers-test-svc.service 2>/dev/null || true
    for u in $(systemctl list-units --all --no-legend 'myservers-test-*' 2>/dev/null | awk '{print $1}'); do
        systemctl stop "$u" 2>/dev/null || true
        systemctl reset-failed "$u" 2>/dev/null || true
    done
    systemctl stop myservers-test-jobs.slice myservers-test-term.slice myservers-test.slice 2>/dev/null || true
    tmux -L myservers-test kill-server 2>/dev/null || true

    # 3. Remove all test containers, test network, and test images (never prune build cache/volumes)
    local cids
    cids="$(docker ps -aq --filter 'name=^/myservers-test-' 2>/dev/null || true)"
    if [ -n "$cids" ]; then
        docker rm -f $cids >/dev/null 2>&1 || true
    fi
    docker network rm myservers-test-net >/dev/null 2>&1 || true
    docker rmi -f workspace-hub:kit-test workspace-proto:kit-test >/dev/null 2>&1 || true
    if [ "$HAD_UBUNTU" -eq 0 ] && docker image inspect ubuntu:24.04 >/dev/null 2>&1; then
        docker rmi -f ubuntu:24.04 >/dev/null 2>&1 || true
    fi

    # 4. Remove sandbox directory
    rm -rf "$BASE_DIR"
    exit "$rc"
}
trap cleanup EXIT INT TERM

mkdir -p "$WORK_DIR"
rm -f "$RESULTS"

# Normalize CRLF inside the copied server sandbox (never touches local files).
for f in \
    "$SRC_DIR/hub/hub.py" \
    "$SRC_DIR/hub/static/install.sh" \
    "$SRC_DIR/host/host_agent.py" \
    "$SRC_DIR/host/myservers-host.service" \
    "$SRC_DIR/start.sh" \
    "$SRC_DIR/agent/server.py" \
    "$TESTS_DIR/run.sh" \
    "$TESTS_DIR/server/remote_run.sh" \
    "$TESTS_DIR/server/"*.py \
    "$TESTS_DIR/server/"*.js; do
    [ -f "$f" ] && sed -i 's/\r$//' "$f"
done

# Stage hub/_host from host/ inside the sandbox (matches hub-deploy.sh).
rm -rf "$SRC_DIR/hub/_host"
mkdir -p "$SRC_DIR/hub/_host"
cp "$SRC_DIR/host/host_agent.py" "$SRC_DIR/host/myservers-host.service" "$SRC_DIR/hub/_host/"
cp -r "$SRC_DIR/host/static" "$SRC_DIR/hub/_host/static"
rm -rf "$SRC_DIR/hub/_host/static/__pycache__"
for f in "$SRC_DIR/host/"*.slice "$SRC_DIR/host/"*.sh; do
    [ -f "$f" ] && cp "$f" "$SRC_DIR/hub/_host/"
done

RUN_T0=$(date +%s)

# 1. Static checks
if has_suite static; then
    echo "=== Running static checks ==="
    nice -n 15 python3 -u "$TESTS_DIR/server/test_static.py" "$SRC_DIR" "$TESTS_DIR/server" "$RESULTS" || true
fi

# 2. Build test hub image if any hub-dependent suite is enabled
NEED_HUB=0
HUB_SUITES=()
for s in hub host ports ai p6; do
    if has_suite "$s"; then
        NEED_HUB=1
        HUB_SUITES+=("$s")
    fi
done
if has_suite install; then
    NEED_HUB=1
fi

HUB_BUILD_OK=1
if [ "$NEED_HUB" -eq 1 ]; then
    echo "=== Building workspace-hub:kit-test ==="
    B_T0=$(date +%s)
    if nice -n 15 docker build -q -t workspace-hub:kit-test "$SRC_DIR/hub" >/dev/null; then
        B_DT=$(( $(date +%s) - B_T0 ))
        python3 - "$RESULTS" "$B_DT" <<'PY'
import json, sys
from pathlib import Path
with Path(sys.argv[1]).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({
        "suite": "hub",
        "name": "hub.build_image",
        "status": "PASS",
        "metric": f"{sys.argv[2]}s",
        "detail": "",
        "duration_s": float(sys.argv[2]),
    }) + "\n")
PY
        echo "[PASS] hub.build_image (${B_DT}s)"
    else
        HUB_BUILD_OK=0
        B_DT=$(( $(date +%s) - B_T0 ))
        python3 - "$RESULTS" "$B_DT" <<'PY'
import json, sys
from pathlib import Path
with Path(sys.argv[1]).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({
        "suite": "hub",
        "name": "hub.build_image",
        "status": "FAIL",
        "metric": f"{sys.argv[2]}s",
        "detail": "docker build workspace-hub:kit-test failed",
        "duration_s": float(sys.argv[2]),
    }) + "\n")
PY
        echo "[FAIL] hub.build_image (${B_DT}s)"
    fi
fi

# 3. Hub + Host + Ports + AI suite
if [ "${#HUB_SUITES[@]}" -gt 0 ] && [ "$HUB_BUILD_OK" -eq 1 ]; then
    echo "=== Running suites: ${HUB_SUITES[*]} ==="
    EXTRA_FLAGS=()
    [ "$QUICK" -eq 1 ] && EXTRA_FLAGS+=(--quick)
    [ "$KEEP" -eq 1 ] && EXTRA_FLAGS+=(--keep)
    nice -n 15 python3 -u "$TESTS_DIR/server/test_hub_host_ports_ai.py" \
        --srcdir "$SRC_DIR" \
        --workdir "$WORK_DIR" \
        --results "$RESULTS" \
        --suites "${HUB_SUITES[@]}" \
        "${EXTRA_FLAGS[@]}" || true
fi

# 4. Install suite (Phase 5)
if has_suite install && [ "$HUB_BUILD_OK" -eq 1 ]; then
    echo "=== Running install suite ==="
    EXTRA_FLAGS=()
    [ "$QUICK" -eq 1 ] && EXTRA_FLAGS+=(--quick)
    [ "$KEEP" -eq 1 ] && EXTRA_FLAGS+=(--keep)
    nice -n 15 python3 -u "$TESTS_DIR/server/test_install.py" \
        --srcdir "$SRC_DIR" \
        --workdir "$WORK_DIR" \
        --results "$RESULTS" \
        "${EXTRA_FLAGS[@]}" || true
fi

# 5. Desktop streaming suite
if has_suite desktop; then
    echo "=== Running desktop suite ==="
    EXTRA_FLAGS=()
    [ "$QUICK" -eq 1 ] && EXTRA_FLAGS+=(--quick)
    [ "$KEEP" -eq 1 ] && EXTRA_FLAGS+=(--keep)
    nice -n 15 python3 -u "$TESTS_DIR/server/test_desktop.py" \
        --srcdir "$SRC_DIR" \
        --workdir "$WORK_DIR" \
        --results "$RESULTS" \
        "${EXTRA_FLAGS[@]}" || true
fi

TOTAL_DT=$(( $(date +%s) - RUN_T0 ))

# Print formatted PASS/FAIL table + summary and exit non-zero on any failure.
python3 - "$RESULTS" "$TOTAL_DT" <<'PY'
import json
import sys
from pathlib import Path

rpath = Path(sys.argv[1])
total_dt = int(sys.argv[2])
rows = []
if rpath.is_file():
    for line in rpath.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))

if not rows:
    print("ERROR: no check results recorded.", file=sys.stderr)
    sys.exit(1)

w_suite = max(5, max(len(r["suite"]) for r in rows))
w_name = max(5, max(len(r["name"]) for r in rows))
w_stat = 6
w_met = max(6, min(32, max(len(r.get("metric", "")) for r in rows)))

print("")
hdr = f"{'SUITE':<{w_suite}}  {'CHECK':<{w_name}}  {'STATUS':<{w_stat}}  {'METRIC':<{w_met}}  {'TIME':>6}  DETAIL"
print(hdr)
print("-" * len(hdr))
passed = failed = skipped = 0
for r in rows:
    st = r["status"]
    if st == "PASS":
        passed += 1
    elif st == "FAIL":
        failed += 1
    else:
        skipped += 1
    met = (r.get("metric") or "")[:32]
    det = r.get("detail") or ""
    if st == "PASS":
        det = ""
    dur = f"{float(r.get('duration_s', 0.0)):.2f}s"
    print(f"{r['suite']:<{w_suite}}  {r['name']:<{w_name}}  {st:<{w_stat}}  {met:<{w_met}}  {dur:>6}  {det}")

print("-" * len(hdr))
print(f"SUMMARY: {passed} passed, {failed} failed, {skipped} skipped (total {total_dt}s)")
sys.exit(0 if failed == 0 else 1)
PY
