#!/bin/sh
# My Servers installer.
#   Host agent (default): curl -fsSL __HUB_URL__install.sh | sudo sh -s -- ABC-123
#   Uninstall host agent: curl -fsSL __HUB_URL__install.sh | sudo sh -s -- --uninstall
#   Desktop container:    curl -fsSL __HUB_URL__install.sh | sudo sh -s -- --desktop-container ABC-123
set -eu

MODE="host"
CODE=""
PUBKEY_ARG=""
PUBKEY_FILE="/etc/myservers/update.pub"
HUB="__HUB_URL__"
IMAGE="workspace-proto"
DEST="/opt/myservers"
MIN_AIOHTTP="3.6.2"
PINNED_AIOHTTP="3.9.5"

say() { printf '%s\n' "$*"; }
fail() {
    say ""
    say "✗ $*" >&2
    exit 1
}

usage() {
    cat <<EOF
My Servers installer

Usage:
  sh install.sh [CODE]                    Install or update the host agent (default)
  sh install.sh --uninstall               Remove the host agent and its data
  sh install.sh --desktop-container CODE  Install a desktop container (legacy setup)
  sh install.sh --pubkey KEY [CODE]       Pin your update signing key; only bundles signed with it
                                          are installed from then on (also by self-update)
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --host) MODE="host" ;;
        --desktop-container) MODE="container" ;;
        --uninstall) MODE="uninstall" ;;
        --pubkey)
            shift
            [ "$#" -gt 0 ] || fail "--pubkey needs the update public key (printed by tools/sign_bundle.py --genkey)."
            PUBKEY_ARG="$1"
            ;;
        -h|--help) usage; exit 0 ;;
        -*) fail "Unknown option: $1. Run with --help to see valid options." ;;
        *)
            if [ -n "$CODE" ]; then
                fail "Unexpected extra argument: $1. Pass only one pairing code."
            fi
            CODE="$1"
            ;;
    esac
    shift
done

[ "$(id -u)" = 0 ] || fail "Run this command as root (put 'sudo' in front, or log in as root)."

# ------------------------------------------------------------------ uninstall
if [ "$MODE" = "uninstall" ]; then
    say "Warning: uninstalling My Servers host agent."
    say "  - Any running My Servers terminal sessions (tmux -L myservers) and AI jobs will end."
    say "  - /opt/myservers, /var/lib/myservers, /run/myservers, and /etc/myservers will be removed."
    say "  - Saved config backups are moved to /root/; your backups and app data are kept."
    say "  - System packages (python3, tmux, curl) and other services (Docker, nginx, ufw) are not touched."

    if [ "${MYSERVERS_TEST_NO_SYSTEMD:-0}" = "1" ]; then
        if [ -f /run/myservers/agent.pid ]; then
            PID="$(cat /run/myservers/agent.pid 2>/dev/null || true)"
            if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
                kill "$PID" 2>/dev/null || true
                i=0
                while [ "$i" -lt 20 ] && kill -0 "$PID" 2>/dev/null; do
                    sleep 0.1
                    i=$((i + 1))
                done
                kill -9 "$PID" 2>/dev/null || true
            fi
        fi
    elif command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl stop myservers-host.service >/dev/null 2>&1 || true
        systemctl disable myservers-host.service >/dev/null 2>&1 || true
        systemctl stop myservers-jobs.slice >/dev/null 2>&1 || true
        systemctl stop myservers-term.slice >/dev/null 2>&1 || true
        rm -f /etc/systemd/system/myservers-host.service /etc/systemd/system/myservers-*.slice
        systemctl daemon-reload >/dev/null 2>&1 || true
    else
        rm -f /etc/systemd/system/myservers-host.service /etc/systemd/system/myservers-*.slice
    fi

    if command -v tmux >/dev/null 2>&1; then
        tmux -L myservers kill-server >/dev/null 2>&1 || true
        for sock in /tmp/tmux-*/myservers; do
            if [ -S "$sock" ]; then
                tmux -S "$sock" kill-server >/dev/null 2>&1 || true
            fi
        done
    fi

    # Scheduled tasks run the agent from cron; without the agent they would only fail.
    rm -f /etc/cron.d/myservers

    KEPT=""
    if [ -d /var/lib/myservers/config-backups ] && [ -n "$(ls -A /var/lib/myservers/config-backups 2>/dev/null)" ]; then
        KEPT="/root/myservers-config-backups-$(date +%Y%m%d-%H%M%S)"
        mv /var/lib/myservers/config-backups "$KEPT" 2>/dev/null || KEPT=""
    fi
    rm -rf /opt/myservers /var/lib/myservers /run/myservers /etc/myservers
    say ""
    say "✓ My Servers host agent has been uninstalled."
    [ -n "$KEPT" ] && say "  Your saved config backups were kept in $KEPT"
    [ -d /var/backups/myservers ] && say "  Your backups were kept in /var/backups/myservers (delete it yourself if you do not need them)."
    [ -d /srv/myservers-apps ] && say "  Apps you launched keep running; their data stays in /srv/myservers-apps."
    exit 0
fi

# ------------------------------------------------------ legacy container mode
if [ "$MODE" = "container" ]; then
    [ -n "$CODE" ] || fail "Missing the code. Copy the whole line from the app (Add server)."
    command -v docker >/dev/null 2>&1 || fail "Docker is not installed on this server (needed by this prototype)."
    docker image inspect "$IMAGE" >/dev/null 2>&1 || fail "The workspace image is not on this server (this prototype only works on the test server)."

    # Each workspace gets its own 5 UDP ports for the fast screen stream: 40005-40009, 40010-...
    NAME=""
    for n in 1 2 3; do
        if ! docker inspect "workspace-$n" >/dev/null 2>&1; then NAME="workspace-$n"; break; fi
    done
    [ -n "$NAME" ] || fail "All 3 test workspaces are in use. Remove one first."
    LO=$((40000 + 5 * n)); HI=$((LO + 4))

    # Public addresses, so phones can reach the screen stream directly.
    IPS=$(ip -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 |
          grep -Ev '^(10\.|127\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|f[cd]|fe80)' | paste -sd, -)
    TOKEN=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')

    say "Adding this server to your account..."
    docker run -d --name "$NAME" --restart unless-stopped \
        --cpus=1.5 --cpu-shares=256 --memory=2g --memory-swap=2g --pids-limit=512 --shm-size=256m \
        -p "$LO-$HI:$LO-$HI/udp" -v "$NAME-home:/home/ws" \
        -e TOKEN="$TOKEN" -e HUB_URL="$HUB" -e CLAIM_CODE="$CODE" \
        -e RTC_PORT_MIN="$LO" -e RTC_PORT_MAX="$HI" -e PUBLIC_IPS="$IPS" \
        -e CAPTURE=event -e SETTLE_MS=4 -e ENCODE_FPS=24 -e BITRATE_KBPS=2000 \
        -e CONVERT_THREADS=1 -e ENCODE_THREADS=1 -e KEEPALIVE_S=1.5 \
        "$IMAGE" >/dev/null

    for _ in $(seq 1 60); do
        if docker logs "$NAME" 2>&1 | grep -q "hub: online"; then
            say ""
            say "✓ Done. $(docker logs "$NAME" 2>&1 | grep -m1 'linked to your account' | sed 's/^hub: //')"
            say "  Open the app: your server is in the list."
            exit 0
        fi
        if docker logs "$NAME" 2>&1 | grep -q "could not link"; then
            reason=$(docker logs "$NAME" 2>&1 | grep -m1 "could not link" | sed 's/^hub: could not link: //')
            docker rm -f "$NAME" >/dev/null 2>&1 || true
            docker volume rm "$NAME-home" >/dev/null 2>&1 || true
            fail "$reason"
        fi
        sleep 1
    done
    fail "The server did not come online within a minute. Check: docker logs $NAME"
fi

# ------------------------------------------------------------------ host mode
# 1. Check OS (Ubuntu 20.04/22.04/24.04, Debian 11/12)
[ -r /etc/os-release ] || fail "Cannot read /etc/os-release. Supported systems: Ubuntu 20.04/22.04/24.04 or Debian 11/12."
OS_ID=""
OS_VER=""
OS_NAME=""
while IFS='=' read -r k v; do
    v="${v%\"}"
    v="${v#\"}"
    case "$k" in
        ID) OS_ID="$v" ;;
        VERSION_ID) OS_VER="$v" ;;
        PRETTY_NAME) OS_NAME="$v" ;;
    esac
done < /etc/os-release

OS_OK=0
case "$OS_ID:$OS_VER" in
    ubuntu:20.04|ubuntu:22.04|ubuntu:24.04|debian:11|debian:12) OS_OK=1 ;;
esac
[ "$OS_OK" = 1 ] || fail "Unsupported OS (${OS_NAME:-$OS_ID $OS_VER}). My Servers supports Ubuntu 20.04/22.04/24.04 and Debian 11/12."

# 2. Check CPU architecture
ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64|aarch64|arm64) ;;
    *) fail "Unsupported CPU architecture: $ARCH. Use an x86_64 (amd64) or aarch64 (arm64) Linux server." ;;
esac

# 3. Check systemd (unless test-only no-systemd switch is explicitly set)
if [ "${MYSERVERS_TEST_NO_SYSTEMD:-0}" != "1" ]; then
    command -v systemctl >/dev/null 2>&1 || fail "systemd (systemctl) was not found. Use a standard Ubuntu or Debian server with systemd."
    [ -d /run/systemd/system ] || fail "systemd is not running as PID 1 on this server. Check 'ps -p 1 -o comm=' or use a standard VPS."
fi

# 4. Require pairing code if not already linked
if [ -z "$CODE" ] && [ ! -f /etc/myservers/hub.json ]; then
    fail "Missing pairing code. Open the My Servers app, tap Add server, and paste the full command."
fi

# 5. Install required system packages via apt (never touches Docker/nginx/firewall)
NEED_APT=0
for bin in python3 tmux curl; do
    command -v "$bin" >/dev/null 2>&1 || NEED_APT=1
done
[ -f /etc/ssl/certs/ca-certificates.crt ] || NEED_APT=1
if [ "$NEED_APT" = 0 ]; then
    python3 -c "import aiohttp" >/dev/null 2>&1 || NEED_APT=1
fi

if [ "$NEED_APT" = 1 ]; then
    command -v apt-get >/dev/null 2>&1 || fail "apt-get was not found on this server."
    say "Installing required packages (python3, python3-aiohttp, tmux, ca-certificates, curl)..."
    NEEDRESTART_SUSPEND=1 DEBIAN_FRONTEND=noninteractive apt-get update -qq \
        || fail "apt-get update failed. Check your server's internet connection and apt sources, then try again."
    NEEDRESTART_SUSPEND=1 DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        python3 python3-aiohttp tmux ca-certificates curl >/dev/null \
        || fail "Could not install required packages with apt-get. Run 'apt-get update' and check for package errors."
fi

# 6. Verify aiohttp >= 3.6.2 (minimum version needed for ClientTimeout, DummyCookieJar,
#    UnixConnector, UnixSite, auto_decompress, and ws_connect max_msg_size).
#    Fall back to /opt/myservers/venv with pinned aiohttp if distro package is too old.
PY_BIN="$(command -v python3)"
USE_VENV=0
if [ "${MYSERVERS_FORCE_VENV:-0}" = "1" ]; then
    USE_VENV=1
elif ! "$PY_BIN" -c "import aiohttp, sys
req = tuple(int(x) for x in '$MIN_AIOHTTP'.split('.'))
cur = tuple(int(x) for x in aiohttp.__version__.split('.')[:3])
sys.exit(0 if cur >= req else 1)" >/dev/null 2>&1; then
    USE_VENV=1
fi

if [ "$USE_VENV" = 1 ]; then
    VENV_PY="$DEST/venv/bin/python3"
    if [ ! -x "$VENV_PY" ] || ! "$VENV_PY" -c "import aiohttp, sys
req = tuple(int(x) for x in '$MIN_AIOHTTP'.split('.'))
cur = tuple(int(x) for x in aiohttp.__version__.split('.')[:3])
sys.exit(0 if cur >= req else 1)" >/dev/null 2>&1; then
        say "System aiohttp is older than $MIN_AIOHTTP; creating Python venv in $DEST/venv..."
        if ! "$PY_BIN" -c "import ensurepip" >/dev/null 2>&1; then
            NEEDRESTART_SUSPEND=1 DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
            NEEDRESTART_SUSPEND=1 DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3-venv >/dev/null \
                || fail "Could not install python3-venv. Install python3-venv manually and re-run."
        fi
        mkdir -p "$DEST"
        if ! "$PY_BIN" -m venv "$DEST/venv"; then
            rm -rf "$DEST/venv"
            fail "Failed to create Python virtual environment at $DEST/venv."
        fi
        "$DEST/venv/bin/pip" install --no-cache-dir "aiohttp==$PINNED_AIOHTTP" >/dev/null \
            || fail "Failed to install aiohttp==$PINNED_AIOHTTP into $DEST/venv."
    fi
    PY_BIN="$VENV_PY"
fi

# 7. Download host-agent.json + host-agent.tar.gz and verify sha256
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

say "Downloading My Servers host agent..."
curl -fsSL "${HUB}dl/host-agent.json" -o "$TMPDIR/host-agent.json" \
    || fail "Could not download bundle info from ${HUB}dl/host-agent.json. Check internet/DNS and try again."

META_PARSED="$("$PY_BIN" -c "
import json, re, sys
d = json.load(open('$TMPDIR/host-agent.json'))
ver = str(d.get('version') or '')
sha = str(d.get('sha256') or '').lower()
size = int(d.get('size') or 0)
if not ver or not re.fullmatch(r'[0-9a-f]{64}', sha):
    sys.exit(1)
print(ver)
print(sha)
print(size)
" 2>/dev/null)" || fail "Invalid metadata in host-agent.json from the hub."

BUNDLE_VER="$(printf '%s\n' "$META_PARSED" | sed -n '1p')"
EXPECTED_SHA="$(printf '%s\n' "$META_PARSED" | sed -n '2p')"
EXPECTED_SIZE="$(printf '%s\n' "$META_PARSED" | sed -n '3p')"

curl -fsSL "${HUB}dl/host-agent.tar.gz" -o "$TMPDIR/host-agent.tar.gz" \
    || fail "Could not download host agent bundle from ${HUB}dl/host-agent.tar.gz. Check internet access and try again."

ACTUAL_SHA="$(sha256sum "$TMPDIR/host-agent.tar.gz" | awk '{print $1}')"
[ "$ACTUAL_SHA" = "$EXPECTED_SHA" ] \
    || fail "Downloaded bundle checksum did not match (expected $EXPECTED_SHA, got $ACTUAL_SHA). Re-run the install command."

if [ "$EXPECTED_SIZE" -gt 0 ] 2>/dev/null; then
    ACTUAL_SIZE="$(wc -c < "$TMPDIR/host-agent.tar.gz" | tr -d ' ')"
    [ "$ACTUAL_SIZE" = "$EXPECTED_SIZE" ] \
        || fail "Downloaded bundle size did not match ($ACTUAL_SIZE vs $EXPECTED_SIZE bytes). Re-run the install command."
fi

# 7b. Signed bundle (nightly review M2). If an update key is pinned (or given with --pubkey), the bundle
#     must carry a valid ed25519 signature from it over version/sha256/size; otherwise nothing is installed.
PIN_KEY="$PUBKEY_ARG"
if [ -z "$PIN_KEY" ] && [ -f "$PUBKEY_FILE" ]; then
    PIN_KEY="$(cat "$PUBKEY_FILE")"
fi
if [ -n "$PIN_KEY" ]; then
    cat > "$TMPDIR/verify_sig.py" <<'PYVERIFY'
import base64, hashlib, json, sys
P = 2 ** 255 - 19
D = -121665 * pow(121666, P - 2, P) % P
Q = 2 ** 252 + 27742317777372353535851937790883648493
def add(a, b):
    x = (a[1] - a[0]) * (b[1] - b[0]) % P
    y = (a[1] + a[0]) * (b[1] + b[0]) % P
    c = 2 * a[3] * b[3] * D % P
    dd = 2 * a[2] * b[2] % P
    e, f, g, h = y - x, dd - c, dd + c, y + x
    return (e * f, g * h, f * g, e * h)
def mul(s, pt):
    acc = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            acc = add(acc, pt)
        pt = add(pt, pt)
        s >>= 1
    return acc
def dec(raw):
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return None if sign else (0, y, 1, 0)
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    if (x * x - x2) % P:
        return None
    if (x & 1) != sign:
        x = P - x
    return (x, y, 1, x * y % P)
def verify(pub, msg, sig):
    if len(pub) != 32 or len(sig) != 64:
        return False
    a, r = dec(pub), dec(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if a is None or r is None or s >= Q:
        return False
    g = dec(int.to_bytes(4 * pow(5, P - 2, P) % P, 32, "little"))
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % Q
    left, right = mul(s, g), add(r, mul(h, a))
    return (left[0] * right[2] - right[0] * left[2]) % P == 0 and (left[1] * right[2] - right[1] * left[2]) % P == 0
pub = None
for tok in sys.argv[2].split():
    try:
        raw = base64.b64decode(tok, validate=True)
    except ValueError:
        continue
    if len(raw) == 32:
        pub = raw
        break
if pub is None:
    print("the pinned update key is not a valid ed25519 public key")
    sys.exit(3)
kid = hashlib.sha256(pub).hexdigest()[:16]
d = json.load(open(sys.argv[1]))
if not d.get("sig"):
    print("the bundle is not signed, but key " + kid + " is pinned")
    sys.exit(1)
try:
    sig = base64.b64decode(str(d["sig"]), validate=True)
except ValueError:
    sig = b""
msg = b"myservers-host-agent v1\n" + ("%s\n%s\n%d\n" % (d.get("version"), str(d.get("sha256") or "").lower(), int(d.get("size") or 0))).encode()
if d.get("sig_alg", "ed25519") != "ed25519" or not verify(pub, msg, sig):
    print("the bundle signature does not match pinned key " + kid)
    sys.exit(1)
print(kid)
PYVERIFY
    SIG_OUT="$("$PY_BIN" "$TMPDIR/verify_sig.py" "$TMPDIR/host-agent.json" "$PIN_KEY" 2>&1)" \
        || fail "Refusing to install: $SIG_OUT. The hub may be serving a tampered or unsigned bundle; nothing was changed."
    say "✓ Bundle signature verified (update key $SIG_OUT)"
    if [ -n "$PUBKEY_ARG" ]; then
        mkdir -p /etc/myservers
        chmod 700 /etc/myservers
        printf '%s\n' "$PUBKEY_ARG" > "$PUBKEY_FILE.tmp"
        chmod 644 "$PUBKEY_FILE.tmp"
        mv -f "$PUBKEY_FILE.tmp" "$PUBKEY_FILE"
        say "✓ Update key pinned in $PUBKEY_FILE - updates must be signed with it from now on."
    fi
else
    say "  (No update signing key pinned - bundle checked by sha256 only.)"
fi

# 8. Unpack to staging directory and install atomically to /opt/myservers
mkdir -p "$TMPDIR/stage"
tar -xzf "$TMPDIR/host-agent.tar.gz" -C "$TMPDIR/stage" \
    || fail "Could not extract host agent bundle. Re-run the install command."
if [ ! -f "$TMPDIR/stage/host_agent.py" ] || [ ! -f "$TMPDIR/stage/myservers-host.service" ]; then
    fail "Downloaded bundle is incomplete (missing host_agent.py or myservers-host.service)."
fi

mkdir -p "$DEST" /etc/myservers /var/lib/myservers /run/myservers
chmod 700 /etc/myservers /var/lib/myservers /run/myservers

# 8a. Link first, using the STAGED copy, so a bad or expired code changes nothing on disk.
if [ -n "$CODE" ]; then
    say "Linking server to your account (version $BUNDLE_VER)..."
    HUB_URL="$HUB" CLAIM_CODE="$CODE" HUB_STATE="/etc/myservers/hub.json" \
        "$PY_BIN" "$TMPDIR/stage/host_agent.py" --claim-only \
        || fail "Could not link with code '$CODE'. Check that the code is not expired or already used, then get a new code in the app."
else
    say "Updating host agent to version $BUNDLE_VER (keeping existing server link)..."
fi

# 8b. Keep the working version so we can put it back if the new one does not come online.
HAVE_PREVIOUS=0
if [ -f "$DEST/host_agent.py" ]; then
    rm -rf "$DEST/.previous.tmp"
    mkdir -p "$DEST/.previous.tmp"
    for item in host_agent.py myservers-host.service static "$DEST"/*.slice "$DEST"/*.sh; do
        item="$(basename "$item")"
        [ -e "$DEST/$item" ] && cp -a "$DEST/$item" "$DEST/.previous.tmp/" 2>/dev/null || true
    done
    rm -rf "$DEST/previous"
    mv "$DEST/.previous.tmp" "$DEST/previous"
    HAVE_PREVIOUS=1
fi

restore_previous() {
    [ "$HAVE_PREVIOUS" = "1" ] && [ -f "$DEST/previous/host_agent.py" ] || return 1
    say "The new version did not come online. Putting the previous version back..."
    for f in "$DEST/previous/"*; do
        bn="$(basename "$f")"
        if [ -d "$f" ]; then
            rm -rf "$DEST/.$bn.rb"; cp -a "$f" "$DEST/.$bn.rb"
            rm -rf "$DEST/$bn"; mv "$DEST/.$bn.rb" "$DEST/$bn"
        else
            cp -a "$f" "$DEST/.$bn.rb" && mv -f "$DEST/.$bn.rb" "$DEST/$bn"
        fi
    done
    return 0
}

cp "$TMPDIR/stage/host_agent.py" "$DEST/.host_agent.py.new"
chmod 755 "$DEST/.host_agent.py.new"
mv -f "$DEST/.host_agent.py.new" "$DEST/host_agent.py"

cp "$TMPDIR/stage/myservers-host.service" "$DEST/.myservers-host.service.new"
chmod 644 "$DEST/.myservers-host.service.new"
mv -f "$DEST/.myservers-host.service.new" "$DEST/myservers-host.service"

for f in "$TMPDIR/stage/"*.slice "$TMPDIR/stage/"*.sh; do
    if [ -f "$f" ]; then
        bn="$(basename "$f")"
        cp "$f" "$DEST/.$bn.new"
        case "$bn" in
            *.sh) chmod 755 "$DEST/.$bn.new" ;;
            *) chmod 644 "$DEST/.$bn.new" ;;
        esac
        mv -f "$DEST/.$bn.new" "$DEST/$bn"
    fi
done

if [ -d "$TMPDIR/stage/static" ]; then
    rm -rf "$DEST/.static.new" "$DEST/.static.old"
    cp -r "$TMPDIR/stage/static" "$DEST/.static.new"
    if [ -d "$DEST/static" ]; then
        mv "$DEST/static" "$DEST/.static.old"
    fi
    mv "$DEST/.static.new" "$DEST/static"
    rm -rf "$DEST/.static.old"
fi

# 10. Install and start service, then wait for "hub: online"
if [ "${MYSERVERS_TEST_NO_SYSTEMD:-0}" = "1" ]; then
    # Test-only path for throwaway containers without systemd (never used on real servers).
    if [ -f /run/myservers/agent.pid ]; then
        OLD_PID="$(cat /run/myservers/agent.pid 2>/dev/null || true)"
        if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
            kill "$OLD_PID" 2>/dev/null || true
            i=0
            while [ "$i" -lt 20 ] && kill -0 "$OLD_PID" 2>/dev/null; do
                sleep 0.1
                i=$((i + 1))
            done
            kill -9 "$OLD_PID" 2>/dev/null || true
        fi
    fi
    LOG_FILE="/var/lib/myservers/agent.log"
    START_LINE=0
    if [ -f "$LOG_FILE" ]; then
        START_LINE="$(wc -l < "$LOG_FILE" | tr -d ' ')"
    fi
    INSTALL_DIR="$DEST" HUB_STATE="/etc/myservers/hub.json" SOCK_PATH="/run/myservers/agent.sock" \
        DATA_DIR="/var/lib/myservers" MYSERVERS_TEST_NO_SYSTEMD=1 \
        nohup "$PY_BIN" -u "$DEST/host_agent.py" >> "$LOG_FILE" 2>&1 </dev/null &
    printf '%s\n' "$!" > /run/myservers/agent.pid

    i=0
    while [ "$i" -lt 30 ]; do
        if [ -f "$LOG_FILE" ] && tail -n +"$((START_LINE + 1))" "$LOG_FILE" 2>/dev/null | grep -q "hub: online"; then
            say ""
            say "✓ Done! Host agent ($BUNDLE_VER) is installed, linked, and online."
            say "  Open the app: your server is ready in your server list."
            exit 0
        fi
        sleep 1
        i=$((i + 1))
    done
    if restore_previous; then
        kill "$(cat /run/myservers/agent.pid 2>/dev/null)" 2>/dev/null || true
        INSTALL_DIR="$DEST" HUB_STATE="/etc/myservers/hub.json" SOCK_PATH="/run/myservers/agent.sock" \
            DATA_DIR="/var/lib/myservers" MYSERVERS_TEST_NO_SYSTEMD=1 \
            nohup "$PY_BIN" -u "$DEST/host_agent.py" >> "$LOG_FILE" 2>&1 </dev/null &
        printf '%s\n' "$!" > /run/myservers/agent.pid
        fail "Host agent $BUNDLE_VER did not come online within 30s, so the previous version was restored. Check $LOG_FILE."
    fi
    fail "Host agent did not come online within 30s. Check $LOG_FILE for details."
fi

UNIT_TMP="$TMPDIR/myservers-host.service"
if [ "$PY_BIN" = "/usr/bin/python3" ]; then
    cp "$DEST/myservers-host.service" "$UNIT_TMP"
else
    "$PY_BIN" -c "
from pathlib import Path
txt = Path('$DEST/myservers-host.service').read_text()
Path('$UNIT_TMP').write_text(txt.replace('/usr/bin/python3', '$PY_BIN'))
"
fi
chmod 644 "$UNIT_TMP"
mv -f "$UNIT_TMP" /etc/systemd/system/myservers-host.service

for f in "$DEST/"*.slice; do
    if [ -f "$f" ]; then
        cp "$f" "/etc/systemd/system/$(basename "$f")"
        chmod 644 "/etc/systemd/system/$(basename "$f")"
    fi
done

START_TS="$(date +%s)"
systemctl daemon-reload
systemctl enable myservers-host >/dev/null 2>&1
systemctl restart myservers-host

i=0
while [ "$i" -lt 30 ]; do
    if journalctl -u myservers-host --since "@$START_TS" --no-pager 2>/dev/null | grep -q "hub: online"; then
        say ""
        say "✓ Done! Host agent ($BUNDLE_VER) is installed, linked, and online."
        say "  Open the app: your server is ready in your server list."
        exit 0
    fi
    sleep 1
    i=$((i + 1))
done
if restore_previous; then
    if [ -f "$DEST/myservers-host.service" ]; then
        cp "$DEST/myservers-host.service" /etc/systemd/system/myservers-host.service.rb \
            && mv -f /etc/systemd/system/myservers-host.service.rb /etc/systemd/system/myservers-host.service
    fi
    systemctl daemon-reload
    systemctl restart myservers-host
    fail "Host agent $BUNDLE_VER did not come online within 30s, so the previous version was restored. Check: journalctl -u myservers-host -n 40"
fi
fail "Host agent did not come online within 30s. Check: journalctl -u myservers-host -n 40"
