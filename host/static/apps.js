// Host Apps tab: run, manage, inspect, and publish private Docker apps on the host.
'use strict';

(() => {
  const NAME_RE = /^[a-z][a-z0-9-]{1,29}$/;
  const POLL_FAST_MS = 3000;
  const POLL_SLOW_MS = 15000;

  const ICON_GRADIENTS = [
    ['#3b82f6', '#1d4ed8'],
    ['#10b981', '#047857'],
    ['#8b5cf6', '#6d28d9'],
    ['#f59e0b', '#d97706'],
    ['#ec4899', '#be185d'],
    ['#06b6d4', '#0e7490'],
    ['#ef4444', '#b91c1c'],
    ['#6366f1', '#4338ca'],
    ['#14b8a6', '#0f766e'],
    ['#f97316', '#c2410c'],
  ];

  let visible = false;
  let appsData = null;
  let loadError = '';
  let isLoading = false;
  let pollTimer = null;
  let fetchSeq = 0;
  const busyApps = new Map();
  const busyPending = new Set();

  const api = (path, options) => App.authedApi(path, options);

  // --------------------------------------------------------------------------- Helpers

  function iconGradient(key) {
    const str = String(key || 'app');
    let hash = 0;
    for (let i = 0; i < str.length; i++) {
      hash = ((hash << 5) - hash + str.charCodeAt(i)) | 0;
    }
    const pair = ICON_GRADIENTS[Math.abs(hash) % ICON_GRADIENTS.length];
    return `linear-gradient(135deg, ${pair[0]} 0%, ${pair[1]} 100%)`;
  }

  function iconLetter(title, name, template) {
    const raw = String(title || name || template || '?').trim();
    return raw ? raw.charAt(0).toUpperCase() : '?';
  }

  function toMs(ts) {
    if (ts === null || ts === undefined || ts === '') return null;
    if (typeof ts === 'number' && Number.isFinite(ts)) {
      return ts > 1e12 ? ts : ts * 1000;
    }
    const n = Number(ts);
    if (Number.isFinite(n) && String(ts).trim() !== '') {
      return n > 1e12 ? n : n * 1000;
    }
    const parsed = Date.parse(String(ts));
    return Number.isFinite(parsed) ? parsed : null;
  }

  function fmtTimeAgo(ts) {
    const ms = toMs(ts);
    if (ms === null) return '';
    const sec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
    if (sec < 60) return `${sec}s ago`;
    if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
    if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
    return `${Math.floor(sec / 86400)}d ago`;
  }

  function stateBadge(state) {
    const s = String(state || '').toLowerCase();
    if (s === 'running') return { cls: 'ok', label: 'running' };
    if (s === 'exited' || s === 'stopped') return { cls: '', label: 'stopped' };
    if (s === 'restarting') return { cls: 'warn', label: 'restarting' };
    if (s === 'missing') return { cls: 'bad', label: 'missing' };
    if (s === 'dead' || s === 'failed') return { cls: 'bad', label: s };
    if (s === 'paused' || s === 'created') return { cls: 'warn', label: s };
    return { cls: '', label: s || 'unknown' };
  }

  function safeDomainHref(domain) {
    const raw = String(domain || '').trim();
    if (!raw) return '';
    if (/^https?:\/\//i.test(raw)) return raw;
    if (/^[a-z][a-z0-9+.-]*:/i.test(raw)) return '';
    return `https://${raw}`;
  }

  function formatTlsText(tls) {
    if (tls === null || tls === undefined || tls === '') return '';
    if (typeof tls === 'string') return tls;
    if (typeof tls === 'boolean') return tls ? 'HTTPS enabled' : 'HTTP only';
    if (typeof tls === 'object') {
      if (tls.message) return String(tls.message);
      if (tls.status) return String(tls.status);
      try {
        return JSON.stringify(tls);
      } catch (e) {
        return String(tls);
      }
    }
    return String(tls);
  }

  async function copyToClipboard(text, okMsg) {
    try {
      await navigator.clipboard.writeText(String(text));
      App.toast(okMsg || 'Copied to clipboard');
    } catch (e) {
      App.toast('Clipboard unavailable — copy manually');
    }
  }

  function serverIdFromBase() {
    const m = App.BASE.match(/\/s\/([^/]+)\/$/);
    return m ? decodeURIComponent(m[1]) : '';
  }

  function showOpenFallbackSheet(port, url) {
    const s = App.sheet(`
      <h2>Open port ${App.esc(port)}</h2>
      <p class="muted">Tap below to open the forwarded app on its separate secure address:</p>
      <div class="row">
        <button type="button" id="apPoCancel">Close</button>
        <a href="${App.esc(url)}" target="_blank" rel="noopener" id="apPoGo" style="flex:1;text-align:center;text-decoration:none;background:var(--accent);color:#fff;padding:10px 14px;border-radius:8px;font-weight:600">Open :${App.esc(port)} ↗</a>
      </div>`);
    s.querySelector('#apPoCancel').onclick = () => s.close();
    s.querySelector('#apPoGo').onclick = () => setTimeout(() => s.close(), 150);
  }

  async function openAppPort(hostPort) {
    if (window.HostPorts && typeof window.HostPorts.openPort === 'function') {
      window.HostPorts.openPort(hostPort);
      return;
    }
    const port = parseInt(hostPort, 10);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      App.toast('Invalid app port.');
      return;
    }
    const sid = serverIdFromBase();
    if (!sid) {
      App.toast('Missing server ID in URL.');
      return;
    }
    try {
      const res = await api(
        `${App.HUB_BASE}api/servers/${encodeURIComponent(sid)}/ports/${port}/open`,
        { method: 'POST' },
      );
      const win = window.open(res.url, '_blank', 'noopener');
      if (!win) {
        showOpenFallbackSheet(port, res.url);
      }
    } catch (e) {
      if (!e.cancelled) App.toast(e.message || 'Could not open app');
    }
  }

  // --------------------------------------------------------------------------- Polling

  function stopPolling() {
    if (pollTimer) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
  }

  function schedulePoll() {
    stopPolling();
    if (!visible || document.hidden) return;
    const hasPending = !!(appsData && Array.isArray(appsData.pending) && appsData.pending.length > 0);
    const delay = hasPending ? POLL_FAST_MS : POLL_SLOW_MS;
    pollTimer = setTimeout(() => {
      pollTimer = null;
      if (!visible || document.hidden) return;
      fetchApps(true);
    }, delay);
  }

  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      stopPolling();
    } else if (visible) {
      fetchApps(true);
    }
  });

  // --------------------------------------------------------------------------- Data Loading

  async function fetchApps(silent = false) {
    if (!visible) return;
    const seq = ++fetchSeq;
    if (!silent) {
      isLoading = true;
      loadError = '';
      renderScreen();
    }
    try {
      const next = await api('api/apps');
      if (seq !== fetchSeq || !visible) return;
      appsData = next;
      loadError = '';
    } catch (e) {
      if (seq !== fetchSeq || !visible) return;
      if (e.cancelled) return;
      loadError = e.message || 'Could not load apps';
    } finally {
      if (seq === fetchSeq && visible) {
        isLoading = false;
        renderScreen();
        schedulePoll();
      }
    }
  }

  // --------------------------------------------------------------------------- Sheets

  function renderSecretRows(container, entries) {
    container.innerHTML = entries.map(([key], idx) => `
      <div class="ap-secret-row" data-sec-idx="${idx}">
        <div style="min-width:0;flex:1">
          <div class="ap-secret-key">${App.esc(key)}</div>
          <code class="ap-secret-val" data-sec-val="${idx}">••••••••••••</code>
        </div>
        <div class="ap-secret-acts">
          <button type="button" data-sec-toggle="${idx}">Show</button>
          <button type="button" data-sec-copy="${idx}">Copy</button>
        </div>
      </div>`).join('');

    const revealed = new Set();
    container.querySelectorAll('[data-sec-toggle]').forEach((btn) => {
      btn.onclick = () => {
        const idx = Number(btn.dataset.secToggle);
        const valEl = container.querySelector(`[data-sec-val="${idx}"]`);
        if (!valEl) return;
        if (revealed.has(idx)) {
          revealed.delete(idx);
          valEl.textContent = '••••••••••••';
          btn.textContent = 'Show';
        } else {
          revealed.add(idx);
          valEl.textContent = String(entries[idx][1] ?? '');
          btn.textContent = 'Hide';
        }
      };
    });
    container.querySelectorAll('[data-sec-copy]').forEach((btn) => {
      btn.onclick = () => {
        const idx = Number(btn.dataset.secCopy);
        copyToClipboard(entries[idx][1] ?? '', `Copied ${entries[idx][0]}`);
      };
    });
  }

  function openLogsSheet(app) {
    const s = App.sheet(`
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
        <h2 style="margin:0">Logs · ${App.esc(app.name)}</h2>
        <div style="display:flex;gap:6px">
          <button type="button" id="apLogCopy">Copy</button>
          <button type="button" id="apLogRefresh">↻ Refresh</button>
          <button type="button" id="apLogClose">Close</button>
        </div>
      </div>
      <div id="apLogErr" class="error" hidden></div>
      <pre id="apLogPre" class="ap-log-pre">Loading logs…</pre>
    `, true);

    const pre = s.querySelector('#apLogPre');
    const errEl = s.querySelector('#apLogErr');
    const refreshBtn = s.querySelector('#apLogRefresh');
    const copyBtn = s.querySelector('#apLogCopy');
    s.querySelector('#apLogClose').onclick = () => s.close();

    let latestLogs = '';
    copyBtn.onclick = () => copyToClipboard(latestLogs, 'Logs copied');

    async function loadLogs(scrollBottom = false) {
      refreshBtn.disabled = true;
      errEl.hidden = true;
      errEl.textContent = '';
      try {
        const res = await api(`api/apps/${encodeURIComponent(app.name)}/logs?lines=200`);
        if (!s.isConnected) return;
        latestLogs = (res && res.logs) ? String(res.logs) : '';
        pre.textContent = latestLogs || '(no logs yet)';
        if (scrollBottom) {
          pre.scrollTop = pre.scrollHeight;
        }
      } catch (e) {
        if (!s.isConnected || e.cancelled) return;
        errEl.textContent = e.message || 'Could not load logs';
        errEl.hidden = false;
        if (!latestLogs) pre.textContent = '';
      } finally {
        if (refreshBtn.isConnected) refreshBtn.disabled = false;
      }
    }

    refreshBtn.onclick = () => loadLogs(false);
    loadLogs(true);
  }

  function openSecretsSheet(app) {
    const s = App.sheet(`
      <h2>Passwords · ${App.esc(app.name)}</h2>
      <p class="muted">Generated credentials and secrets for this app.</p>
      <div id="apSecBody"><div class="muted" style="padding:8px 0">Loading passwords…</div></div>
      <div class="error" id="apSecErr"></div>
      <div class="row">
        <button type="button" id="apSecRetry" hidden>Retry</button>
        <button type="button" id="apSecClose" class="primary">Close</button>
      </div>
    `);

    const bodyEl = s.querySelector('#apSecBody');
    const errEl = s.querySelector('#apSecErr');
    const retryBtn = s.querySelector('#apSecRetry');
    s.querySelector('#apSecClose').onclick = () => s.close();

    async function loadSecrets() {
      errEl.textContent = '';
      retryBtn.hidden = true;
      bodyEl.innerHTML = '<div class="muted" style="padding:8px 0">Loading passwords…</div>';
      try {
        const res = await api(`api/apps/${encodeURIComponent(app.name)}/secrets`);
        if (!s.isConnected) return;
        const entries = Object.entries((res && res.secrets) || {});
        if (!entries.length) {
          bodyEl.innerHTML = '<div class="muted">No passwords stored for this app.</div>';
          return;
        }
        bodyEl.innerHTML = '<div class="ap-secrets-box" id="apSecBox"></div>';
        renderSecretRows(bodyEl.querySelector('#apSecBox'), entries);
      } catch (e) {
        if (!s.isConnected || e.cancelled) return;
        bodyEl.innerHTML = '';
        errEl.textContent = e.message || 'Could not load passwords';
        retryBtn.hidden = false;
      }
    }

    retryBtn.onclick = () => loadSecrets();
    loadSecrets();
  }

  function openPublishSheet(app) {
    const s = App.sheet(`
      <h2>Publish · ${App.esc(app.name)}</h2>
      <div class="ap-note-box">
        Your domain's DNS <b>A record</b> must point to this server's IP address first before publishing with HTTPS.
      </div>
      <form id="apPubForm" class="ap-form" style="margin-top:10px">
        <div class="ap-field">
          <label for="apPubDomain">Domain name</label>
          <input id="apPubDomain" value="${App.esc(app.domain || '')}" placeholder="app.example.com" spellcheck="false" autocapitalize="off" autocomplete="off" required>
        </div>
        <label class="ap-check-row">
          <input id="apPubHttps" type="checkbox" checked>
          <span>Turn on HTTPS</span>
        </label>
        <div class="error" id="apPubErr"></div>
        <div id="apPubValBox" class="ap-err-mono" hidden></div>
        <div id="apPubPreview" hidden></div>
        <div id="apPubResult"></div>
        <div class="row">
          <button type="button" id="apPubCancel">Close</button>
          <button type="button" id="apPubPreviewBtn">Preview</button>
          <button type="submit" id="apPubGo" class="primary">Publish</button>
        </div>
      </form>
    `);

    const domainInp = s.querySelector('#apPubDomain');
    const httpsChk = s.querySelector('#apPubHttps');
    const errEl = s.querySelector('#apPubErr');
    const valBox = s.querySelector('#apPubValBox');
    const prevWrap = s.querySelector('#apPubPreview');
    const resWrap = s.querySelector('#apPubResult');
    const previewBtn = s.querySelector('#apPubPreviewBtn');
    const goBtn = s.querySelector('#apPubGo');

    s.querySelector('#apPubCancel').onclick = () => s.close();
    domainInp.focus();

    async function runPublish(preview) {
      errEl.textContent = '';
      valBox.hidden = true;
      valBox.textContent = '';
      const domain = domainInp.value.trim();
      if (!domain) {
        errEl.textContent = 'Enter a domain name.';
        return;
      }
      const https = !!httpsChk.checked;
      previewBtn.disabled = true;
      goBtn.disabled = true;
      if (preview) previewBtn.textContent = 'Previewing…';
      else goBtn.textContent = 'Publishing…';

      try {
        const body = preview ? { domain, https, preview: true } : { domain, https };
        const res = await api(`api/apps/${encodeURIComponent(app.name)}/publish`, {
          method: 'POST',
          body: JSON.stringify(body),
        });
        if (!s.isConnected) return;

        if (preview) {
          prevWrap.hidden = false;
          prevWrap.innerHTML = `
            <div class="ap-field" style="margin-top:4px">
              <label>Generated nginx config${res.path ? ` (${App.esc(res.path)})` : ''}</label>
              <pre class="ap-log-pre" id="apPubPre" style="margin-top:4px;max-height:220px;min-height:100px"></pre>
            </div>`;
          prevWrap.querySelector('#apPubPre').textContent = res.preview || '';
        } else {
          const tlsText = formatTlsText(res.tls);
          const href = safeDomainHref(res.domain || domain);
          resWrap.innerHTML = `
            <div class="ap-pub-ok">
              <div style="font-weight:700;color:#9ef0c8">Published ${href
                ? `<a class="ap-domain-link" href="${App.esc(href)}" target="_blank" rel="noopener noreferrer">${App.esc(res.domain || domain)} ↗</a>`
                : App.esc(res.domain || domain)}</div>
              ${res.path ? `<div class="sys-mono" style="margin-top:4px">Config: ${App.esc(res.path)}</div>` : ''}
              ${tlsText ? `<div class="muted" style="margin-top:4px;font-size:12px">TLS: ${App.esc(tlsText)}</div>` : ''}
            </div>`;
          App.toast(`Published ${res.domain || domain}`);
          fetchApps(true);
        }
      } catch (e) {
        if (!s.isConnected || e.cancelled) return;
        errEl.textContent = (e.data && (e.data.message || e.data.error)) || e.message || 'Publish failed';
        if (e.data && e.data.validator) {
          valBox.textContent = String(e.data.validator);
          valBox.hidden = false;
        }
      } finally {
        if (previewBtn.isConnected) {
          previewBtn.disabled = false;
          previewBtn.textContent = 'Preview';
        }
        if (goBtn.isConnected) {
          goBtn.disabled = false;
          goBtn.textContent = 'Publish';
        }
      }
    }

    previewBtn.onclick = () => runPublish(true);
    s.querySelector('#apPubForm').onsubmit = (e) => {
      e.preventDefault();
      runPublish(false);
    };
  }

  function openRemoveSheet(app) {
    const appName = String(app.name || '');
    const s = App.sheet(`
      <h2>Remove · ${App.esc(appName)}</h2>
      <p class="muted">Choose whether to keep this app's saved data folder or delete everything permanently.</p>

      <div class="ap-rm-choice">
        <div style="font-weight:600">Remove app, keep its data</div>
        <div class="muted" style="font-size:12px;margin-top:3px">
          Stops and removes the container.${app.data_dir ? ` Files in <code>${App.esc(app.data_dir)}</code> stay untouched.` : ''}
        </div>
        <div class="row" style="margin-top:10px">
          <button type="button" id="apRmKeep">Remove app, keep its data</button>
        </div>
      </div>

      <div class="ap-rm-choice danger">
        <div style="font-weight:600;color:#ffb8b8">Remove app and delete its data</div>
        <div class="muted" style="font-size:12px;margin-top:3px">
          Permanently deletes the app and all data${app.data_dir ? ` in <code>${App.esc(app.data_dir)}</code>` : ''}. This cannot be undone.
        </div>
        <form id="apRmDelForm" style="margin-top:8px">
          <div class="ap-field">
            <label for="apRmConfirm">Type <code>${App.esc(appName)}</code> to confirm:</label>
            <input id="apRmConfirm" placeholder="${App.esc(appName)}" autocomplete="off" autocapitalize="off" spellcheck="false">
          </div>
          <div class="row" style="margin-top:10px">
            <button type="submit" id="apRmDelBtn" class="danger" disabled>Remove app and delete its data</button>
          </div>
        </form>
      </div>

      <div class="error" id="apRmErr"></div>
      <div class="row">
        <button type="button" id="apRmCancel">Cancel</button>
      </div>
    `);

    const keepBtn = s.querySelector('#apRmKeep');
    const confInp = s.querySelector('#apRmConfirm');
    const delBtn = s.querySelector('#apRmDelBtn');
    const errEl = s.querySelector('#apRmErr');
    s.querySelector('#apRmCancel').onclick = () => s.close();

    confInp.oninput = () => {
      errEl.textContent = '';
      delBtn.disabled = confInp.value.trim() !== appName;
    };

    keepBtn.onclick = async () => {
      errEl.textContent = '';
      keepBtn.disabled = true;
      delBtn.disabled = true;
      keepBtn.textContent = 'Removing…';
      try {
        const res = await api(`api/apps/${encodeURIComponent(appName)}/action`, {
          method: 'POST',
          body: JSON.stringify({ action: 'remove', delete_data: false }),
        });
        if (s.isConnected) s.close();
        const kept = res && res.data_kept ? ` (data kept at ${res.data_kept})` : ' (data kept)';
        App.toast(`Removed ${appName}${kept}`);
        fetchApps(true);
      } catch (e) {
        if (!s.isConnected || e.cancelled) return;
        errEl.textContent = e.message || 'Could not remove app';
        keepBtn.disabled = false;
        keepBtn.textContent = 'Remove app, keep its data';
        delBtn.disabled = confInp.value.trim() !== appName;
      }
    };

    s.querySelector('#apRmDelForm').onsubmit = async (e) => {
      e.preventDefault();
      errEl.textContent = '';
      const typed = confInp.value.trim();
      if (typed !== appName) {
        errEl.textContent = `Type "${appName}" exactly to confirm.`;
        return;
      }
      keepBtn.disabled = true;
      delBtn.disabled = true;
      delBtn.textContent = 'Deleting…';
      try {
        await api(`api/apps/${encodeURIComponent(appName)}/action`, {
          method: 'POST',
          body: JSON.stringify({ action: 'remove', delete_data: true, confirm: typed }),
        });
        if (s.isConnected) s.close();
        App.toast(`Removed ${appName} and deleted its data`);
        fetchApps(true);
      } catch (e2) {
        if (!s.isConnected || e2.cancelled) return;
        errEl.textContent = (e2.data && (e2.data.message || e2.data.error)) || e2.message || 'Could not delete app';
        keepBtn.disabled = false;
        delBtn.disabled = confInp.value.trim() !== appName;
        delBtn.textContent = 'Remove app and delete its data';
      }
    };
  }

  function openLaunchSheet(tpl) {
    const isCustom = String(tpl.id || '') === 'custom';
    const defName = String(tpl.id || '');
    const defMem = tpl.mem != null ? String(tpl.mem) : '256';
    const defCpus = tpl.cpus != null ? String(tpl.cpus) : '0.5';

    const s = App.sheet(`
      <div style="display:flex;align-items:center;gap:10px;margin-bottom:8px">
        <div class="ap-icon ap-icon-sm" style="background:${iconGradient(tpl.id)}">${App.esc(iconLetter(tpl.title, tpl.id, tpl.id))}</div>
        <div style="min-width:0">
          <h2 style="margin:0">Launch ${App.esc(tpl.title || tpl.id)}</h2>
          ${tpl.desc ? `<div class="muted" style="font-size:12px">${App.esc(tpl.desc)}</div>` : ''}
        </div>
      </div>

      <form id="apLaunchForm" class="ap-form">
        <div class="ap-field">
          <label for="apLnName">App name *</label>
          <input id="apLnName" value="${App.esc(defName)}" placeholder="my-app" spellcheck="false" autocapitalize="off" autocomplete="off" required>
          <div id="apLnNameHint" class="ap-hint">2–30 lowercase letters, numbers, or hyphens, starting with a letter.</div>
        </div>

        ${isCustom ? `
        <div class="ap-field-row2">
          <div class="ap-field">
            <label for="apLnImage">Docker image *</label>
            <input id="apLnImage" value="${App.esc(tpl.image || '')}" placeholder="e.g. nginx:alpine" spellcheck="false" autocapitalize="off" required>
          </div>
          <div class="ap-field">
            <label for="apLnPort">Container port</label>
            <input id="apLnPort" type="number" min="1" max="65535" value="${App.esc(tpl.port || '')}" placeholder="e.g. 80">
          </div>
        </div>` : ''}

        <div class="ap-field-row2">
          <div class="ap-field">
            <label for="apLnMem">Memory (MB)</label>
            <input id="apLnMem" type="number" min="16" step="1" value="${App.esc(defMem)}" required>
          </div>
          <div class="ap-field">
            <label for="apLnCpus">CPUs</label>
            <input id="apLnCpus" type="number" min="0.1" step="0.1" value="${App.esc(defCpus)}" required>
          </div>
        </div>

        <div class="ap-field">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
            <label>Environment variables (optional)</label>
            <button type="button" id="apLnAddEnv" style="padding:4px 9px;font-size:12px">+ Add variable</button>
          </div>
          <div id="apLnEnvList" class="ap-env-list"></div>
        </div>

        <div id="apLnNote" class="ap-note-box">
          Starts on 127.0.0.1 only, capped at <span id="apLnCapVal">${App.esc(defMem)}</span> MB memory.
        </div>

        <div class="error" id="apLnErr"></div>
        <div class="row">
          <button type="button" id="apLnCancel">Cancel</button>
          <button type="submit" id="apLnGo" class="primary">Launch</button>
        </div>
      </form>

      <div id="apLnDone" hidden></div>
    `);

    const form = s.querySelector('#apLaunchForm');
    const doneEl = s.querySelector('#apLnDone');
    const nameInp = s.querySelector('#apLnName');
    const nameHint = s.querySelector('#apLnNameHint');
    const memInp = s.querySelector('#apLnMem');
    const cpusInp = s.querySelector('#apLnCpus');
    const capVal = s.querySelector('#apLnCapVal');
    const envList = s.querySelector('#apLnEnvList');
    const errEl = s.querySelector('#apLnErr');
    const goBtn = s.querySelector('#apLnGo');

    s.querySelector('#apLnCancel').onclick = () => s.close();

    function validateNameLive() {
      const v = nameInp.value.trim();
      const ok = NAME_RE.test(v);
      nameHint.classList.toggle('bad', v.length > 0 && !ok);
      nameHint.classList.toggle('ok', ok);
      if (!v) {
        nameHint.textContent = '2–30 lowercase letters, numbers, or hyphens, starting with a letter.';
      } else if (ok) {
        nameHint.textContent = 'Valid app name.';
      } else {
        nameHint.textContent = 'Must match ^[a-z][a-z0-9-]{1,29}$ (lowercase letters, digits, hyphens; 2–30 chars).';
      }
      goBtn.disabled = !ok;
      return ok;
    }

    nameInp.oninput = () => {
      errEl.textContent = '';
      validateNameLive();
    };
    memInp.oninput = () => {
      const m = parseInt(memInp.value, 10);
      capVal.textContent = Number.isFinite(m) && m > 0 ? String(m) : '—';
    };
    validateNameLive();

    function addEnvRow(k = '', v = '') {
      const row = document.createElement('div');
      row.className = 'ap-env-row';
      row.innerHTML = `
        <input class="ap-env-key" value="${App.esc(k)}" placeholder="KEY" spellcheck="false" autocapitalize="off" autocomplete="off">
        <input class="ap-env-val" value="${App.esc(v)}" placeholder="value" spellcheck="false" autocapitalize="off" autocomplete="off">
        <button type="button" class="danger ap-env-rm" title="Remove variable" aria-label="Remove variable">✕</button>
      `;
      row.querySelector('.ap-env-rm').onclick = () => row.remove();
      envList.appendChild(row);
    }

    s.querySelector('#apLnAddEnv').onclick = () => addEnvRow();

    form.onsubmit = async (e) => {
      e.preventDefault();
      errEl.textContent = '';
      const name = nameInp.value.trim();
      if (!validateNameLive()) {
        errEl.textContent = 'Enter a valid app name.';
        return;
      }

      const mem = parseInt(memInp.value, 10);
      if (!Number.isFinite(mem) || mem < 16) {
        errEl.textContent = 'Enter a valid memory limit in MB (at least 16).';
        return;
      }

      const cpus = parseFloat(cpusInp.value);
      if (!Number.isFinite(cpus) || cpus <= 0) {
        errEl.textContent = 'Enter a valid CPU limit (greater than 0).';
        return;
      }

      const payload = {
        template: tpl.id,
        name,
        mem,
        cpus,
      };

      if (isCustom) {
        const image = s.querySelector('#apLnImage').value.trim();
        const portRaw = s.querySelector('#apLnPort').value.trim();
        if (!image) {
          errEl.textContent = 'Enter a Docker image.';
          return;
        }
        payload.image = image;
        if (portRaw) {
          const port = parseInt(portRaw, 10);
          if (!Number.isInteger(port) || port < 1 || port > 65535) {
            errEl.textContent = 'Container port must be between 1 and 65535.';
            return;
          }
          payload.port = port;
        }
      }

      const env = {};
      let envCount = 0;
      let envErr = '';
      envList.querySelectorAll('.ap-env-row').forEach((row) => {
        const k = row.querySelector('.ap-env-key').value.trim();
        const v = row.querySelector('.ap-env-val').value;
        if (!k && !v) return;
        if (!k) {
          envErr = 'Each environment variable needs a key (or remove empty rows).';
          return;
        }
        env[k] = v;
        envCount += 1;
      });
      if (envErr) {
        errEl.textContent = envErr;
        return;
      }
      if (envCount > 0) payload.env = env;

      goBtn.disabled = true;
      goBtn.textContent = 'Launching…';

      try {
        const res = await api('api/apps', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        if (!s.isConnected) {
          fetchApps(true);
          return;
        }

        const secretEntries = Object.entries((res && res.secrets) || {});
        const msg = (res && res.message) || `Launch started for ${res.name || name}.`;
        const hostPortTxt = (res && res.host_port)
          ? `Private port: 127.0.0.1:${res.host_port}`
          : '';

        form.hidden = true;
        doneEl.hidden = false;
        doneEl.innerHTML = `
          <div class="ap-secrets-box">
            <div style="font-weight:700;color:#9ef0c8">${App.esc(msg)}</div>
            ${hostPortTxt ? `<div class="sys-mono" style="margin-top:4px">${App.esc(hostPortTxt)}</div>` : ''}
            ${secretEntries.length ? `
              <div class="muted" style="font-size:12px;margin-top:8px">
                Save these generated passwords now — they are shown here once:
              </div>
              <div id="apLnSecRows" style="margin-top:6px"></div>
            ` : ''}
          </div>
          <div class="row" style="margin-top:12px">
            ${secretEntries.length > 1 ? '<button type="button" id="apLnCopyAll">Copy all</button>' : ''}
            <button type="button" id="apLnClose" class="primary">Done</button>
          </div>
        `;

        if (secretEntries.length) {
          renderSecretRows(doneEl.querySelector('#apLnSecRows'), secretEntries);
          const copyAllBtn = doneEl.querySelector('#apLnCopyAll');
          if (copyAllBtn) {
            copyAllBtn.onclick = () => {
              const txt = secretEntries.map(([k, v]) => `${k}=${v}`).join('\n');
              copyToClipboard(txt, 'All secrets copied');
            };
          }
        }
        doneEl.querySelector('#apLnClose').onclick = () => s.close();

        App.toast(msg);
        fetchApps(true);
      } catch (e2) {
        if (!s.isConnected || e2.cancelled) return;
        errEl.textContent = (e2.data && (e2.data.message || e2.data.error)) || e2.message || 'Launch failed';
        goBtn.disabled = !NAME_RE.test(nameInp.value.trim());
        goBtn.textContent = 'Launch';
      }
    };
  }

  // --------------------------------------------------------------------------- Rendering

  function renderPendingCard(p) {
    const name = String(p.name || '');
    const step = String(p.step || '');
    const isFailed = step === 'failed';
    const startedAgo = p.started ? fmtTimeAgo(p.started) : '';
    const isDismissing = busyPending.has(name);

    return `
      <div class="ap-card ap-pending-card ${isFailed ? 'failed' : ''}">
        <div class="ap-app-top">
          <div class="ap-icon ap-icon-sm" style="background:${iconGradient(name)}">${App.esc(iconLetter(name, name, name))}</div>
          <div class="ap-app-meta">
            <div class="ap-app-title-row">
              <div>
                <div class="ap-app-title">${App.esc(name)}</div>
                ${startedAgo ? `<div class="ap-app-name">Started ${App.esc(startedAgo)}</div>` : ''}
              </div>
              <span class="pill ${isFailed ? 'bad' : 'info'}">${isFailed ? 'failed' : 'launching'}</span>
            </div>
            ${isFailed ? `
              <div class="ap-err-mono">${App.esc(p.error || 'Launch failed')}</div>
              <div class="ap-acts" style="margin-top:8px">
                <button type="button" class="danger" data-ap-dismiss="${App.esc(name)}" ${isDismissing ? 'disabled' : ''}>${isDismissing ? 'Dismissing…' : 'Dismiss'}</button>
              </div>
            ` : `
              <div class="ap-prog-wrap">
                <div class="ap-prog-step">
                  <span>${App.esc(step || 'Preparing…')}</span>
                </div>
                <div class="ap-prog-bar"><i></i></div>
              </div>
            `}
          </div>
        </div>
      </div>`;
  }

  function renderAppCard(app) {
    const name = String(app.name || '');
    const title = String(app.title || name);
    const tpl = String(app.template || name);
    const state = String(app.state || '').toLowerCase();
    const badge = stateBadge(state);
    const isRunning = state === 'running';
    const busy = busyApps.get(name) || '';
    const hasSecrets = Array.isArray(app.secret_keys) && app.secret_keys.length > 0;
    const domain = app.domain ? String(app.domain).trim() : '';
    const domainHref = domain ? safeDomainHref(domain) : '';

    let accessHtml = '<span>Private on this server</span>';
    if (domain) {
      accessHtml = domainHref
        ? `<a class="ap-domain-link" href="${App.esc(domainHref)}" target="_blank" rel="noopener noreferrer">${App.esc(domain)} ↗</a> <span class="pill ok">published</span>`
        : `<span>${App.esc(domain)}</span> <span class="pill ok">published</span>`;
    } else if (app.host_port) {
      accessHtml = `<span>Private on this server (port <code>127.0.0.1:${App.esc(app.host_port)}</code>)</span>`;
    }

    const cpuText = app.cpu ? String(app.cpu) : (isRunning ? '0%' : '—');
    const memText = app.mem_usage ? String(app.mem_usage) : '—';
    const capText = app.mem != null ? `${app.mem} MB cap` : '';

    return `
      <div class="ap-card ap-app-card" data-app="${App.esc(name)}">
        <div class="ap-app-top">
          <div class="ap-icon" style="background:${iconGradient(tpl)}">${App.esc(iconLetter(title, name, tpl))}</div>
          <div class="ap-app-meta">
            <div class="ap-app-title-row">
              <div style="min-width:0">
                <div class="ap-app-title">${App.esc(title)}</div>
                <div class="ap-app-name">${App.esc(name)}${app.image ? ` · ${App.esc(app.image)}` : ''}</div>
              </div>
              <span class="pill ${badge.cls}">${App.esc(badge.label)}</span>
            </div>
          </div>
        </div>

        <div class="ap-metrics">
          <span class="ap-metric">CPU <strong>${App.esc(cpuText)}</strong></span>
          <span class="ap-metric">Mem <strong>${App.esc(memText)}</strong></span>
          ${capText ? `<span class="ap-metric">Cap <strong>${App.esc(capText)}</strong></span>` : ''}
          ${app.cpus != null ? `<span class="ap-metric">Limit <strong>${App.esc(app.cpus)} CPU</strong></span>` : ''}
        </div>

        <div class="ap-access">${accessHtml}</div>

        <div class="ap-acts">
          ${(app.http && isRunning && app.host_port)
            ? `<button type="button" class="primary" data-ap-open="${App.esc(name)}" ${busy ? 'disabled' : ''}>Open</button>`
            : ''}
          <button type="button" data-ap-toggle="${App.esc(name)}" ${busy ? 'disabled' : ''}>
            ${busy === 'start' ? 'Starting…' : busy === 'stop' ? 'Stopping…' : (isRunning ? 'Stop' : 'Start')}
          </button>
          <button type="button" data-ap-restart="${App.esc(name)}" ${busy ? 'disabled' : ''}>
            ${busy === 'restart' ? 'Restarting…' : 'Restart'}
          </button>
          <button type="button" data-ap-update="${App.esc(name)}" ${busy ? 'disabled' : ''}>
            ${busy === 'update' ? 'Updating…' : 'Update'}
          </button>
          <button type="button" data-ap-logs="${App.esc(name)}">Logs</button>
          ${hasSecrets ? `<button type="button" data-ap-secrets="${App.esc(name)}">Passwords</button>` : ''}
          <button type="button" data-ap-publish="${App.esc(name)}">Publish</button>
          <button type="button" class="danger" data-ap-remove="${App.esc(name)}" ${busy ? 'disabled' : ''}>Remove</button>
        </div>
      </div>`;
  }

  function renderTemplateCard(tpl, dockerOk) {
    const id = String(tpl.id || '');
    const title = String(tpl.title || id);
    const imgText = tpl.image ? String(tpl.image) : (id === 'custom' ? 'Any Docker image' : '');
    const memText = tpl.mem != null ? `${tpl.mem} MB RAM` : '';

    return `
      <button type="button" class="ap-tpl-card" data-ap-tpl="${App.esc(id)}" ${dockerOk ? '' : 'disabled'}>
        <div class="ap-tpl-top">
          <div class="ap-icon ap-icon-sm" style="background:${iconGradient(id)}">${App.esc(iconLetter(title, id, id))}</div>
          <div style="min-width:0;flex:1">
            <div class="ap-app-title">${App.esc(title)}</div>
          </div>
          ${tpl.http ? '<span class="pill info">web</span>' : ''}
        </div>
        ${tpl.desc ? `<p class="ap-tpl-desc">${App.esc(tpl.desc)}</p>` : ''}
        <div class="ap-tpl-foot">
          <span class="ap-tpl-img">${App.esc(imgText)}</span>
          ${memText ? `<span class="pill">${App.esc(memText)}</span>` : ''}
        </div>
      </button>`;
  }

  function renderScreen() {
    const root = $('appsBody');
    if (!root) return;

    if (isLoading && !appsData) {
      root.innerHTML = `
        <div class="ap-wrap ap-fade">
          <div class="ap-card skel" style="height:80px"></div>
          <div class="ap-card skel skel-card"></div>
          <div class="ap-card skel skel-card"></div>
        </div>`;
      return;
    }

    if (loadError && !appsData) {
      root.innerHTML = `
        <div class="ap-wrap ap-fade">
          <div class="ap-err-box">
            <span>${App.esc(loadError)}</span>
            <button type="button" id="apRetryBtn">Retry</button>
          </div>
        </div>`;
      const rb = root.querySelector('#apRetryBtn');
      if (rb) rb.onclick = () => fetchApps(false);
      return;
    }

    const d = appsData || {};
    const dockerOk = d.docker !== false;
    const apps = Array.isArray(d.apps) ? d.apps : [];
    const pending = Array.isArray(d.pending) ? d.pending : [];
    const templates = Array.isArray(d.templates) ? d.templates : [];

    const dockerCardHtml = !dockerOk ? `
      <div class="ap-card ap-docker-card">
        <div style="min-width:0;flex:1">
          <div class="ap-app-title">Docker is needed</div>
          <div class="muted" style="margin-top:4px">Docker is not available or not running on this server. Install and start Docker to launch private apps.</div>
        </div>
        <button type="button" id="apDockerRetry">↻ Check again</button>
      </div>` : '';

    const pendingHtml = pending.length
      ? `<div class="ap-pending-list">${pending.map(renderPendingCard).join('')}</div>`
      : '';

    const appsHtml = apps.length
      ? `<div class="ap-apps-grid">${apps.map(renderAppCard).join('')}</div>`
      : (!pending.length ? `
        <div class="ap-card ap-empty">
          <div style="font-weight:700;font-size:15px">No apps running yet</div>
          <div class="muted" style="margin-top:4px">${dockerOk ? 'Pick an app below to start it privately on this server.' : 'Install Docker on this server to start adding apps.'}</div>
        </div>` : '');

    const templatesHtml = templates.length
      ? `<div class="ap-tpl-grid">${templates.map((t) => renderTemplateCard(t, dockerOk)).join('')}</div>`
      : '<div class="ap-card muted">No app templates available.</div>';

    root.innerHTML = `
      <div class="ap-wrap ap-fade">
        <div class="ap-card">
          <div class="ap-header">
            <div style="min-width:0;flex:1">
              <h2 class="ap-h2">Apps</h2>
              <p class="ap-sub">Run apps privately on this server. Nothing is open to the internet unless you publish a domain.</p>
              ${d.data_root ? `<div class="sys-mono" style="margin-top:4px">Data folder: ${App.esc(d.data_root)}</div>` : ''}
            </div>
            <button type="button" id="apRefreshBtn">↻ Refresh</button>
          </div>
        </div>

        ${loadError ? `
          <div class="ap-err-box">
            <span>${App.esc(loadError)}</span>
            <button type="button" id="apRetryInline">Retry</button>
          </div>` : ''}

        ${dockerCardHtml}

        <div class="ap-section-head">
          <h3 class="ap-section-title">Your apps</h3>
          <span class="muted" style="font-size:12px">${apps.length + pending.length} ${(apps.length + pending.length) === 1 ? 'app' : 'apps'}</span>
        </div>
        ${pendingHtml}
        ${appsHtml}

        <div class="ap-section-head" style="margin-top:22px">
          <h3 class="ap-section-title">Add an app</h3>
          <span class="muted" style="font-size:12px">Starts privately on 127.0.0.1</span>
        </div>
        ${templatesHtml}
      </div>`;

    bindEvents(root, apps, templates, dockerOk);
  }

  async function runAppAction(name, action) {
    busyApps.set(name, action);
    renderScreen();
    try {
      const res = await api(`api/apps/${encodeURIComponent(name)}/action`, {
        method: 'POST',
        body: JSON.stringify({ action }),
      });
      App.toast((res && res.message) || `${name}: ${action} complete`);
    } catch (e) {
      if (!e.cancelled) App.toast(e.message || `Could not ${action} ${name}`);
    } finally {
      busyApps.delete(name);
      if (visible) fetchApps(true);
    }
  }

  function bindEvents(root, apps, templates, dockerOk) {
    const findApp = (name) => apps.find((a) => String(a.name || '') === name);
    const findTpl = (id) => templates.find((t) => String(t.id || '') === id);

    const refreshBtn = root.querySelector('#apRefreshBtn');
    if (refreshBtn) refreshBtn.onclick = () => fetchApps(false);

    const retryInline = root.querySelector('#apRetryInline');
    if (retryInline) retryInline.onclick = () => fetchApps(false);

    const dockerRetry = root.querySelector('#apDockerRetry');
    if (dockerRetry) dockerRetry.onclick = () => fetchApps(false);

    root.querySelectorAll('[data-ap-dismiss]').forEach((btn) => {
      btn.onclick = async () => {
        const name = btn.dataset.apDismiss;
        if (!name) return;
        busyPending.add(name);
        renderScreen();
        try {
          await api(`api/apps/${encodeURIComponent(name)}/action`, {
            method: 'POST',
            body: JSON.stringify({ action: 'remove' }),
          });
          App.toast(`Dismissed ${name}`);
        } catch (e) {
          if (!e.cancelled) App.toast(e.message || `Could not dismiss ${name}`);
        } finally {
          busyPending.delete(name);
          if (visible) fetchApps(true);
        }
      };
    });

    root.querySelectorAll('[data-ap-open]').forEach((btn) => {
      btn.onclick = () => {
        const app = findApp(btn.dataset.apOpen);
        if (app && app.host_port) openAppPort(app.host_port);
      };
    });

    root.querySelectorAll('[data-ap-toggle]').forEach((btn) => {
      btn.onclick = () => {
        const app = findApp(btn.dataset.apToggle);
        if (!app) return;
        const action = String(app.state || '').toLowerCase() === 'running' ? 'stop' : 'start';
        runAppAction(app.name, action);
      };
    });

    root.querySelectorAll('[data-ap-restart]').forEach((btn) => {
      btn.onclick = () => {
        const app = findApp(btn.dataset.apRestart);
        if (app) runAppAction(app.name, 'restart');
      };
    });

    root.querySelectorAll('[data-ap-update]').forEach((btn) => {
      btn.onclick = async () => {
        const app = findApp(btn.dataset.apUpdate);
        if (!app) return;
        const ok = await App.confirmAction(
          `Update ${app.name}`,
          'Download the newest version? If it fails to start, the current version is put back.',
          'Update',
          false,
        );
        if (ok) runAppAction(app.name, 'update');
      };
    });

    root.querySelectorAll('[data-ap-logs]').forEach((btn) => {
      btn.onclick = () => {
        const app = findApp(btn.dataset.apLogs);
        if (app) openLogsSheet(app);
      };
    });

    root.querySelectorAll('[data-ap-secrets]').forEach((btn) => {
      btn.onclick = () => {
        const app = findApp(btn.dataset.apSecrets);
        if (app) openSecretsSheet(app);
      };
    });

    root.querySelectorAll('[data-ap-publish]').forEach((btn) => {
      btn.onclick = () => {
        const app = findApp(btn.dataset.apPublish);
        if (app) openPublishSheet(app);
      };
    });

    root.querySelectorAll('[data-ap-remove]').forEach((btn) => {
      btn.onclick = () => {
        const app = findApp(btn.dataset.apRemove);
        if (app) openRemoveSheet(app);
      };
    });

    root.querySelectorAll('[data-ap-tpl]').forEach((btn) => {
      btn.onclick = () => {
        if (!dockerOk) return;
        const tpl = findTpl(btn.dataset.apTpl);
        if (tpl) openLaunchSheet(tpl);
      };
    });
  }

  // --------------------------------------------------------------------------- Lifecycle

  window.HostApps = {
    onShow() {
      visible = true;
      fetchApps(Boolean(appsData));
    },
    onHide() {
      visible = false;
      stopPolling();
    },
  };
})();
