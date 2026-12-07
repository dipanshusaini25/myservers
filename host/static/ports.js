// Host Ports tab: discover localhost TCP listeners and open forwarded apps on the isolated port origin.
'use strict';

(() => {
  let visible = false;
  let portsCache = [];

  function serverIdFromBase() {
    const m = App.BASE.match(/\/s\/([^/]+)\/$/);
    return m ? decodeURIComponent(m[1]) : '';
  }

  function renderPorts() {
    const body = $('portsBody');
    if (!portsCache.length) {
      body.innerHTML = '<div class="muted" style="padding:12px">No localhost TCP listeners detected right now. Enter a port above to pre-open one.</div>';
      return;
    }
    body.innerHTML = portsCache.map((p) => {
      const addrs = Array.isArray(p.addresses) && p.addresses.length ? p.addresses.join(', ') : (p.address || '127.0.0.1');
      const procText = p.process ? `${p.process}${p.pid ? ` (pid ${p.pid})` : ''}` : (p.pid ? `pid ${p.pid}` : 'unknown process');
      const schemeBadge = p.denied
        ? '<span class="pill bad">blocked</span>'
        : (p.scheme
          ? `<span class="pill ok">${App.esc(p.scheme)}</span>`
          : '<span class="pill">tcp</span>');
      return `
        <div class="port-card" data-port="${p.port}">
          <div class="port-info">
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
              <span class="port-num">:${p.port}</span>
              ${schemeBadge}
              <span class="sys-mono">${App.esc(addrs)}</span>
            </div>
            <div class="sys-sub">${App.esc(procText)}${p.denied && p.deny_reason ? ' · ' + App.esc(p.deny_reason) : ''}</div>
          </div>
          <button type="button" class="${p.denied ? '' : 'primary'}" data-open-port="${p.port}" ${p.denied ? 'disabled' : ''}>Open</button>
        </div>`;
    }).join('');
  }

  async function loadPorts(silent = false) {
    if (!visible) return;
    if (!silent) $('portsBody').innerHTML = '<div class="muted" style="padding:12px">Scanning listening ports…</div>';
    try {
      const data = await App.authedApi('api/sys/ports');
      portsCache = data.ports || [];
      renderPorts();
    } catch (e) {
      if (!e.cancelled) $('portsBody').innerHTML = `<div class="error" style="padding:12px">${App.esc(e.message)}</div>`;
    }
  }

  function showOpenFallbackSheet(port, url) {
    const s = App.sheet(`
      <h2>Open port ${port}</h2>
      <p class="muted">Tap below to open the forwarded app on its separate secure address:</p>
      <div class="row">
        <button type="button" id="poCancel">Close</button>
        <a href="${App.esc(url)}" target="_blank" rel="noopener" id="poGo" style="flex:1;text-align:center;text-decoration:none;background:var(--accent);color:#fff;padding:10px 14px;border-radius:8px;font-weight:600">Open :${port} ↗</a>
      </div>`);
    s.querySelector('#poCancel').onclick = () => s.close();
    s.querySelector('#poGo').onclick = () => setTimeout(() => s.close(), 150);
  }

  async function openPort(portNum) {
    const port = parseInt(portNum, 10);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      App.toast('Enter a port between 1 and 65535.');
      return;
    }
    const sid = serverIdFromBase();
    if (!sid) {
      App.toast('Missing server ID in URL.');
      return;
    }
    try {
      const res = await App.authedApi(
        `${App.HUB_BASE}api/servers/${encodeURIComponent(sid)}/ports/${port}/open`,
        { method: 'POST' },
      );
      const win = window.open(res.url, '_blank', 'noopener');
      if (!win) {
        showOpenFallbackSheet(port, res.url);
      }
    } catch (e) {
      if (!e.cancelled) App.toast(e.message);
    }
  }

  $('portsBody').onclick = (ev) => {
    const btn = ev.target.closest('[data-open-port]');
    if (btn && !btn.disabled) openPort(btn.dataset.openPort);
  };

  $('portOpenForm').onsubmit = (ev) => {
    ev.preventDefault();
    openPort($('portCustomInput').value.trim());
  };

  $('portsRefreshBtn').onclick = () => loadPorts();

  window.HostPorts = {
    onShow() {
      visible = true;
      loadPorts();
    },
    onHide() {
      visible = false;
    },
  };
})();
