#!/bin/bash
# Copies the agent to the VPS, rebuilds the container and restarts it.
# Usage: ./deploy.sh [KEY=VALUE ...]   e.g. ./deploy.sh FPS=60 ENCODE_FPS=30
set -euo pipefail
SERVER="${SERVER:?set SERVER to your ssh host, e.g. SERVER=myserver}"
# Connect over the server's native IPv6: on IPv6-only mobile networks (e.g. Jio) the IPv4
# address goes through the carrier's NAT64 gateway, which is ~2x slower and drops sessions.
SSH_OPTS="-o BatchMode=yes"
cd "$(dirname "$0")"
sed -i 's/\r$//' start.sh agent/server.py
py -3 -c "import ast; ast.parse(open('agent/server.py').read())"

tar czf - agent Dockerfile start.sh xorg-dummy.conf | ssh $SSH_OPTS "$SERVER" "cat > /tmp/workspace-proto.tgz"
ssh $SSH_OPTS "$SERVER" "SETTINGS='$*' bash -s" <<'REMOTE'
set -euo pipefail
cd /root/workspace-proto
rm -rf agent
tar xzf /tmp/workspace-proto.tgz && rm -f /tmp/workspace-proto.tgz
for pair in $SETTINGS; do
    key=${pair%%=*}
    sed -i "/^$key=/d" .env
    echo "$pair" >> .env
done
nice -n 15 docker build -q -t workspace-proto . >/dev/null
docker rm -f workspace-proto >/dev/null 2>&1 || true
docker run -d --name workspace-proto --restart unless-stopped --env-file .env \
    --cpus=1.5 --cpu-shares=256 --memory=2g --memory-swap=2g --pids-limit=512 --shm-size=256m \
    -p 127.0.0.1:8090:8090 -p 40000-40004:40000-40004/udp \
    -v workspace-home:/home/ws workspace-proto >/dev/null
docker image prune -f >/dev/null
# Keep the build cache: without it every deploy re-downloads all packages (~1.5 GB).
sleep 8
docker logs workspace-proto 2>&1 | grep -m1 "agent ready"
REMOTE
