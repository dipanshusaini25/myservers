#!/bin/bash
# Copies the native host agent to /opt/myservers/ on the VPS and installs its systemd unit.
# Does NOT touch workspace-proto, workspace-1, or workspace-hub.
set -euo pipefail
SERVER="${SERVER:?set SERVER to your ssh host, e.g. SERVER=myserver}"
SSH_OPTS="-o BatchMode=yes"
cd "$(dirname "$0")"
sed -i 's/\r$//' host/host_agent.py host/myservers-host.service
py -3 -c "import ast; ast.parse(open('host/host_agent.py', encoding='utf-8').read())"

tar czf - -C host host_agent.py myservers-host.service static | \
    ssh $SSH_OPTS "$SERVER" "cat > /tmp/myservers-host.tgz"

ssh $SSH_OPTS "$SERVER" bash -s <<'REMOTE'
set -euo pipefail
mkdir -p /opt/myservers /etc/myservers /var/lib/myservers /run/myservers
chmod 700 /etc/myservers /var/lib/myservers /run/myservers
rm -rf /opt/myservers/static
tar xzf /tmp/myservers-host.tgz -C /opt/myservers
rm -f /tmp/myservers-host.tgz
chmod 755 /opt/myservers/host_agent.py
if [ -x /opt/myservers/venv/bin/python3 ]; then
    sed 's|/usr/bin/python3|/opt/myservers/venv/bin/python3|g' /opt/myservers/myservers-host.service > /etc/systemd/system/myservers-host.service
else
    cp /opt/myservers/myservers-host.service /etc/systemd/system/myservers-host.service
fi
chmod 644 /etc/systemd/system/myservers-host.service
systemctl daemon-reload
if systemctl is-enabled --quiet myservers-host 2>/dev/null || systemctl is-active --quiet myservers-host 2>/dev/null; then
    systemctl restart myservers-host
    sleep 2
    systemctl status --no-pager -n 5 myservers-host
else
    echo "Files staged in /opt/myservers/. Pair with: install.sh CODE (or systemctl enable --now myservers-host after claiming)."
fi
REMOTE
