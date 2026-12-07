#!/bin/bash
# Copies the hub to the VPS, rebuilds its container and restarts it. Accounts and the server
# list live in the workspace-hub-data volume, so they survive this.
set -euo pipefail
SERVER="${SERVER:?set SERVER to your ssh host, e.g. SERVER=myserver}"
SSH_OPTS="-o BatchMode=yes"
cd "$(dirname "$0")"
cleanup() { rm -rf hub/_host; }
trap cleanup EXIT
sed -i 's/\r$//' hub/hub.py hub/static/install.sh host/host_agent.py host/myservers-host.service
py -3 -c "import ast; ast.parse(open('hub/hub.py', encoding='utf-8').read()); ast.parse(open('host/host_agent.py', encoding='utf-8').read())"
rm -rf hub/_host
mkdir -p hub/_host
cp host/host_agent.py host/myservers-host.service hub/_host/
cp -r host/static hub/_host/static
rm -rf hub/_host/static/__pycache__
for f in host/*.slice host/*.sh; do
    [ -f "$f" ] && cp "$f" hub/_host/
done
# Signed host-agent bundle (nightly review M2): ship dist/signed/ only if it matches host/ exactly.
# Hosts with a pinned update key refuse unsigned or stale bundles, so a mismatch stops the deploy.
if [ -f dist/signed/host-agent.json ]; then
    if py -3 tools/sign_bundle.py --check-fresh dist/signed; then
        mkdir -p hub/_host/_signed
        cp dist/signed/host-agent.tar.gz dist/signed/host-agent.json hub/_host/_signed/
    elif [ "${ALLOW_UNSIGNED:-0}" = "1" ]; then
        echo "WARNING: dist/signed is stale; deploying an UNSIGNED bundle (ALLOW_UNSIGNED=1)."
    else
        echo "dist/signed is stale. Re-sign: py -3 tools/sign_bundle.py --key ~/.myservers/update.key" >&2
        echo "(or set ALLOW_UNSIGNED=1 to deploy unsigned; servers with a pinned key will refuse that update)" >&2
        exit 1
    fi
else
    echo "Note: no signed bundle in dist/signed - the host agent bundle will be unsigned."
fi
tar czf - hub | ssh $SSH_OPTS "$SERVER" "cat > /tmp/workspace-hub.tgz"
ssh $SSH_OPTS "$SERVER" bash -s <<'REMOTE'
set -euo pipefail
mkdir -p /root/workspace-hub && cd /root/workspace-hub
rm -rf hub && tar xzf /tmp/workspace-hub.tgz && rm -f /tmp/workspace-hub.tgz
nice -n 15 docker build -q -t workspace-hub hub >/dev/null
docker rm -f workspace-hub >/dev/null 2>&1 || true
docker run -d --name workspace-hub --restart unless-stopped \
    --cpus=0.5 --memory=256m --pids-limit=128 \
    -p 127.0.0.1:8095:8095 -p 127.0.0.1:8096:8096 -v workspace-hub-data:/data \
    -e PUBLIC_URL=https://${PUBLIC_DOMAIN:?set PUBLIC_DOMAIN}/hub/ -e PORT_LISTEN=0.0.0.0:8096 -e PORT_PUBLIC_URL=https://${PUBLIC_DOMAIN}:8443 workspace-hub >/dev/null
docker image prune -f >/dev/null
sleep 2
docker logs workspace-hub 2>&1 | tail -3
REMOTE
