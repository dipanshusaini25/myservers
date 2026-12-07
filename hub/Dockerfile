# The hub ("meeting point"): accounts, server list, and the link to each server.
# Build context expects _host/ staged from ../host/ (handled automatically by hub-deploy.sh).
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-aiohttp python3-pip ca-certificates \
    && pip3 install --no-cache-dir --break-system-packages pywebpush==2.5.0 \
    && apt-get clean && rm -rf /var/lib/apt/lists/*
RUN useradd -m hub && mkdir -p /data /opt/hub/dl && chown hub /data
COPY hub.py /opt/hub/hub.py
COPY static /opt/hub/static
COPY _host /tmp/_host
# A bundle signed offline (tools/sign_bundle.py, staged by hub-deploy.sh into _host/_signed/) is served
# as-is; without one the bundle is built here unsigned, as before.
RUN if [ -f /tmp/_host/_signed/host-agent.tar.gz ] && [ -f /tmp/_host/_signed/host-agent.json ]; then \
        cp /tmp/_host/_signed/host-agent.tar.gz /tmp/_host/_signed/host-agent.json /opt/hub/dl/; \
    else \
        chmod 755 /tmp/_host/host_agent.py \
        && chmod 644 /tmp/_host/myservers-host.service \
        && tar -czf /opt/hub/dl/host-agent.tar.gz -C /tmp/_host --owner=0 --group=0 --exclude='__pycache__' --exclude='*.pyc' --exclude='./_signed' . \
        && python3 -c "import hashlib, json, pathlib, re; ver = re.search(r'^VERSION\s*=\s*[\x27\"]([^\x27\"]+)[\x27\"]', pathlib.Path('/tmp/_host/host_agent.py').read_text(), re.M).group(1); raw = pathlib.Path('/opt/hub/dl/host-agent.tar.gz').read_bytes(); pathlib.Path('/opt/hub/dl/host-agent.json').write_text(json.dumps({'version': ver, 'sha256': hashlib.sha256(raw).hexdigest(), 'size': len(raw)}, indent=2) + '\n')"; \
    fi \
    && chmod 644 /opt/hub/dl/host-agent.tar.gz /opt/hub/dl/host-agent.json \
    && rm -rf /tmp/_host
USER hub
CMD ["python3", "-u", "/opt/hub/hub.py"]
