// Host Safe Changes (Guard) UI: firewall & sshd changes with automatic rollback safety timer.
'use strict';

(() => {
  const POLL_MS = 2000;
  const TICK_MS = 1000;
  const RING_R = 22;
  const RING_C = 2 * Math.PI * RING_R;

  let activeRoot = null;
  let pollTimer = null;
  let tickTimer = null;
  let guardData = null;
  let guardFetchedAt = 0;
  let guardError = '';
  let guardLoading = false;
  let fetchSeq = 0;

  let knownPendingMap = new Map();
  let manuallySettledIds = new Set();
  let openDiffIds = new Set();
  let renderedPendingKey = '';

  // Firewall draft state
  let fwAction = 'allow';
  let fwPort = '';
  let fwProto = 'tcp';
  let fwFrom = '';
  let fwError = '';
  let fwBusy = false;

  // SSHD state
  let sshdLoading = false;
  let sshdLoadError = '';
  let sshdPath = '/etc/ssh/sshd_config';
  let sshdContent = '';
  let previewBusy = false;
  let previewError = '';
  let previewResult = null;
  let previewCheckedText = null;
  let sshdApplyBusy = false;
  let sshdApplyError = '';
  let sshdApplyHint = '';

  const api = (path, options) => App.authedApi(path, options);

  // --------------------------------------------------------------------------- Helpers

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

  function fmtDateTime(ts) {
    const ms = toMs(ts);
    if (ms === null) return '-';
    return new Date(ms).toLocaleString();
  }

  function calcSecondsLeft(item) {
    if (!item) return 0;
    const elapsed = Math.max(0, Math.floor((Date.now() - guardFetchedAt) / 1000));
    const base = Number(item.seconds_left);
    if (Number.isFinite(base)) return Math.max(0, base - elapsed);
    const dlMs = toMs(item.deadline);
    if (dlMs !== null) return Math.max(0, Math.round((dlMs - Date.now()) / 1000));
    return 0;
  }

  function renderDiffHtml(diffText) {
    const raw = String(diffText || '');
    if (!raw.trim()) return '<div class="muted" style="font-size:12px">No diff lines.</div>';
    const lines = raw.split(/\r?\n/).map((line) => {
      let cls = 'ctx';
      if (line.startsWith('+++') || line.startsWith('---')) cls = 'hdr';
      else if (line.startsWith('@@')) cls = 'hunk';
      else if (line.startsWith('+')) cls = 'add';
      else if (line.startsWith('-')) cls = 'del';
      return `<div class="gd-diff-line ${cls}">${App.esc(line || ' ')}</div>`;
    }).join('');
    return `<div class="gd-diff">${lines}</div>`;
  }

  function kindLabel(kind) {
    if (kind === 'firewall') return 'Firewall';
    if (kind === 'sshd') return 'SSH config';
    return kind || 'Change';
  }

  function stopTimers() {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    if (tickTimer) {
      clearInterval(tickTimer);
      tickTimer = null;
    }
  }

  function syncTimers() {
    if (!activeRoot || !activeRoot.isConnected) {
      stopTimers();
      return;
    }
    const pending = (guardData && Array.isArray(guardData.pending)) ? guardData.pending : [];
    if (pending.length) {
      if (!tickTimer) {
        tickTimer = setInterval(() => {
          if (!activeRoot || !activeRoot.isConnected) {
            stopTimers();
            return;
          }
          tickCountdowns();
        }, TICK_MS);
      }
      if (!pollTimer) {
        pollTimer = setInterval(() => {
          if (document.hidden) return;
          if (!activeRoot || !activeRoot.isConnected) {
            stopTimers();
            return;
          }
          fetchGuard(true);
        }, POLL_MS);
      }
    } else {
      stopTimers();
    }
  }

  function tickCountdowns() {
    if (!activeRoot || !guardData) return;
    const pending = Array.isArray(guardData.pending) ? guardData.pending : [];
    const confirmSec = Number(guardData.confirm_seconds) || 60;

    pending.forEach((p) => {
      const pid = String(p.id || '');
      const left = calcSecondsLeft(p);
      const total = Math.max(confirmSec, Number(p.seconds_left) || 1, 1);
      const frac = Math.max(0, Math.min(1, left / total));
      const offset = RING_C * (1 - frac);

      const numEl = activeRoot.querySelector(`[data-gd-sec="${CSS.escape(pid)}"]`);
      if (numEl) numEl.textContent = `${left}s`;

      const ringEl = activeRoot.querySelector(`[data-gd-ring="${CSS.escape(pid)}"]`);
      if (ringEl) ringEl.style.strokeDashoffset = offset.toFixed(2);

      const boxEl = activeRoot.querySelector(`[data-gd-timer="${CSS.escape(pid)}"]`);
      if (boxEl) boxEl.classList.toggle('urgent', left <= 10);
    });
  }

  // --------------------------------------------------------------------------- Data Fetching

  async function fetchGuard(silent = false) {
    const seq = ++fetchSeq;
    if (!silent) {
      guardLoading = true;
      guardError = '';
      renderPendingArea();
      renderRecentArea();
    }
    try {
      const next = await api('api/guard');
      if (seq !== fetchSeq) return;
      guardFetchedAt = Date.now();

      const nextPending = Array.isArray(next.pending) ? next.pending : [];
      const nextRecent = Array.isArray(next.recent) ? next.recent : [];
      const nextPendingIds = new Set(nextPending.map((p) => String(p.id || '')));

      // Notify if any previously pending change finished during background polling
      if (knownPendingMap.size) {
        knownPendingMap.forEach((prevItem, id) => {
          if (!nextPendingIds.has(id) && !manuallySettledIds.has(id)) {
            const match = nextRecent.find((r) => String(r.id || '') === id);
            if (match) {
              if (match.status === 'confirmed') {
                App.toast(`Kept: ${match.description || prevItem.description || 'change'}`);
              } else if (match.status === 'reverted') {
                const rsn = match.revert_reason ? ` (${match.revert_reason})` : '';
                App.toast(`Undone automatically${rsn}`);
              } else if (match.status === 'revert_failed') {
                App.toast('Automatic revert failed — check server!');
              }
            } else {
              App.toast('Pending change finished');
            }
          }
        });
      }

      knownPendingMap = new Map(nextPending.map((p) => [String(p.id || ''), p]));
      nextPendingIds.forEach((id) => manuallySettledIds.delete(id));

      guardData = next;
      guardError = '';
    } catch (e) {
      if (seq !== fetchSeq) return;
      if (e.cancelled) return;
      if (!guardData || !silent) {
        guardError = e.message || 'Failed to load safe changes status';
      }
    } finally {
      if (seq === fetchSeq) {
        guardLoading = false;
        updateIntroText();
        renderPendingArea();
        renderRecentArea();
        syncTimers();
      }
    }
  }

  async function loadSshdConfig() {
    sshdLoading = true;
    sshdLoadError = '';
    renderSshdArea();
    try {
      const res = await api('api/guard/sshd');
      sshdPath = (res && res.path) || '/etc/ssh/sshd_config';
      sshdContent = (res && res.content) || '';
      previewResult = null;
      previewCheckedText = null;
      previewError = '';
      sshdApplyError = '';
    } catch (e) {
      if (e.cancelled) return;
      sshdLoadError = e.message || 'Could not load SSH config';
    } finally {
      sshdLoading = false;
      renderSshdArea();
    }
  }

  // --------------------------------------------------------------------------- Section Rendering

  function updateIntroText() {
    if (!activeRoot) return;
    const el = activeRoot.querySelector('#gdIntroText');
    if (!el) return;
    const n = (guardData && guardData.confirm_seconds) ? guardData.confirm_seconds : 60;
    el.textContent = `Changes that could lock you out are applied with a safety timer. If you do not press Keep within ${n} seconds (for example because you lost access), the old settings come back automatically.`;
  }

  function renderPendingArea() {
    if (!activeRoot) return;
    const area = activeRoot.querySelector('#gdPendingArea');
    if (!area) return;

    if (guardLoading && !guardData) {
      area.innerHTML = '<div class="mon-card skel" style="height:72px"></div>';
      renderedPendingKey = '';
      return;
    }

    if (guardError && !guardData) {
      area.innerHTML = `
        <div class="mon-err-box">
          <span>${App.esc(guardError)}</span>
          <button type="button" id="gdRetryBtn">Retry</button>
        </div>`;
      const rb = area.querySelector('#gdRetryBtn');
      if (rb) rb.onclick = () => fetchGuard(false);
      renderedPendingKey = '';
      return;
    }

    const pending = (guardData && Array.isArray(guardData.pending)) ? guardData.pending : [];
    if (!pending.length) {
      area.innerHTML = '';
      renderedPendingKey = '';
      return;
    }

    const key = pending.map((p) => `${p.id}|${p.status}|${p.description}|${p.diff || ''}`).join(';;');
    if (key === renderedPendingKey && area.children.length) {
      tickCountdowns();
      return;
    }
    renderedPendingKey = key;

    const confirmSec = (guardData && Number(guardData.confirm_seconds)) || 60;
    const bannersHtml = pending.map((p) => {
      const pid = String(p.id || '');
      const left = calcSecondsLeft(p);
      const total = Math.max(confirmSec, Number(p.seconds_left) || 1, 1);
      const frac = Math.max(0, Math.min(1, left / total));
      const offset = RING_C * (1 - frac);
      const urgentCls = left <= 10 ? ' urgent' : '';
      const diffOpen = openDiffIds.has(pid);

      return `
        <div class="gd-pending-card" data-gd-pid="${App.esc(pid)}">
          <div class="gd-pending-top">
            <div class="gd-timer${urgentCls}" data-gd-timer="${App.esc(pid)}">
              <svg class="gd-ring" viewBox="0 0 56 56" width="56" height="56" aria-hidden="true">
                <circle class="gd-ring-bg" cx="28" cy="28" r="${RING_R}" />
                <circle class="gd-ring-fg" data-gd-ring="${App.esc(pid)}" cx="28" cy="28" r="${RING_R}"
                        stroke-dasharray="${RING_C.toFixed(2)}"
                        stroke-dashoffset="${offset.toFixed(2)}" />
              </svg>
              <span class="gd-timer-num mon-num" data-gd-sec="${App.esc(pid)}">${left}s</span>
            </div>

            <div class="gd-pending-info">
              <div style="display:flex;flex-wrap:wrap;align-items:center;gap:6px">
                <span class="pill warn">Pending confirmation</span>
                <span class="pill">${App.esc(kindLabel(p.kind))}</span>
              </div>
              <div class="gd-pending-desc">${App.esc(p.description || 'Pending safe change')}</div>
              ${p.validator ? `<div class="sys-mono" style="margin-top:2px">${App.esc(p.validator)}</div>` : ''}
            </div>
          </div>

          ${p.diff ? `
            <details class="mon-details gd-pending-diff" data-gd-diff-id="${App.esc(pid)}" ${diffOpen ? 'open' : ''}>
              <summary>Show changes</summary>
              <div style="margin-top:6px">${renderDiffHtml(p.diff)}</div>
            </details>` : ''}

          <div class="gd-pending-acts">
            <button type="button" class="gd-keep-btn" data-gd-keep="${App.esc(pid)}">✓ Keep this change</button>
            <button type="button" class="danger gd-undo-btn" data-gd-undo="${App.esc(pid)}">Undo now</button>
          </div>
        </div>`;
    }).join('');

    area.innerHTML = `<div class="gd-pending-wrap">${bannersHtml}</div>`;

    area.querySelectorAll('[data-gd-diff-id]').forEach((det) => {
      det.ontoggle = () => {
        const id = det.dataset.gdDiffId;
        if (det.open) openDiffIds.add(id);
        else openDiffIds.delete(id);
      };
    });

    area.querySelectorAll('[data-gd-keep]').forEach((btn) => {
      btn.onclick = async () => {
        const id = btn.dataset.gdKeep;
        btn.disabled = true;
        manuallySettledIds.add(id);
        try {
          await api(`api/guard/${encodeURIComponent(id)}/confirm`, { method: 'POST', body: '{}' });
          App.toast('Change kept');
          await fetchGuard(true);
        } catch (e) {
          manuallySettledIds.delete(id);
          if (!e.cancelled) App.toast(e.message || 'Could not confirm change');
          if (btn.isConnected) btn.disabled = false;
        }
      };
    });

    area.querySelectorAll('[data-gd-undo]').forEach((btn) => {
      btn.onclick = async () => {
        const id = btn.dataset.gdUndo;
        btn.disabled = true;
        manuallySettledIds.add(id);
        try {
          await api(`api/guard/${encodeURIComponent(id)}/undo`, { method: 'POST', body: '{}' });
          App.toast('Change undone');
          await fetchGuard(true);
        } catch (e) {
          manuallySettledIds.delete(id);
          if (!e.cancelled) App.toast(e.message || 'Could not undo change');
          if (btn.isConnected) btn.disabled = false;
        }
      };
    });
  }

  function renderFirewallArea() {
    if (!activeRoot) return;
    const area = activeRoot.querySelector('#gdFwArea');
    if (!area) return;

    area.innerHTML = `
      <div class="mon-card">
        <div class="sys-head" style="margin-bottom:8px">
          <div>
            <div class="sys-title">Firewall rule</div>
            <div class="sys-sub">Automatically rolls back if you lose access and do not confirm.</div>
          </div>
        </div>
        <form id="gdFwForm">
          <div class="gd-fw-grid">
            <div class="mon-field">
              <label for="gdFwAction">Action</label>
              <select id="gdFwAction">
                <option value="allow" ${fwAction === 'allow' ? 'selected' : ''}>Open a port</option>
                <option value="deny" ${fwAction === 'deny' ? 'selected' : ''}>Block a port</option>
                <option value="limit" ${fwAction === 'limit' ? 'selected' : ''}>Rate-limit a port (good for SSH)</option>
                <option value="delete-allow" ${fwAction === 'delete-allow' ? 'selected' : ''}>Remove an open-port rule</option>
                <option value="delete-deny" ${fwAction === 'delete-deny' ? 'selected' : ''}>Remove a block rule</option>
              </select>
            </div>
            <div class="mon-field">
              <label for="gdFwPort">Port or range</label>
              <input id="gdFwPort" value="${App.esc(fwPort)}" placeholder="e.g. 443 or 6000:6010" spellcheck="false" autocapitalize="off" required>
            </div>
            <div class="mon-field">
              <label for="gdFwProto">Protocol</label>
              <select id="gdFwProto">
                <option value="tcp" ${fwProto === 'tcp' ? 'selected' : ''}>TCP</option>
                <option value="udp" ${fwProto === 'udp' ? 'selected' : ''}>UDP</option>
                <option value="any" ${fwProto === 'any' ? 'selected' : ''}>Any (TCP &amp; UDP)</option>
              </select>
            </div>
            <div class="mon-field">
              <label for="gdFwFrom">Only from IP / network (optional)</label>
              <input id="gdFwFrom" value="${App.esc(fwFrom)}" placeholder="e.g. 203.0.113.5 or 10.0.0.0/8" spellcheck="false" autocapitalize="off">
            </div>
          </div>
          <div class="error" id="gdFwErr">${App.esc(fwError)}</div>
          <div style="margin-top:10px">
            <button type="submit" id="gdFwApplyBtn" class="primary gd-apply-btn" ${fwBusy ? 'disabled' : ''}>${fwBusy ? 'Applying…' : 'Apply with safety timer'}</button>
          </div>
        </form>
      </div>`;

    const actEl = area.querySelector('#gdFwAction');
    const portEl = area.querySelector('#gdFwPort');
    const protoEl = area.querySelector('#gdFwProto');
    const fromEl = area.querySelector('#gdFwFrom');
    const errEl = area.querySelector('#gdFwErr');

    actEl.onchange = () => { fwAction = actEl.value; fwError = ''; errEl.textContent = ''; };
    portEl.oninput = () => { fwPort = portEl.value; fwError = ''; errEl.textContent = ''; };
    protoEl.onchange = () => { fwProto = protoEl.value; fwError = ''; errEl.textContent = ''; };
    fromEl.oninput = () => { fwFrom = fromEl.value; fwError = ''; errEl.textContent = ''; };

    area.querySelector('#gdFwForm').onsubmit = async (e) => {
      e.preventDefault();
      fwAction = actEl.value;
      fwPort = portEl.value.trim();
      fwProto = protoEl.value;
      fwFrom = fromEl.value.trim();
      fwError = '';
      errEl.textContent = '';

      if (!fwPort) {
        fwError = 'Enter a port number or range.';
        errEl.textContent = fwError;
        return;
      }

      const payload = {
        action: fwAction,
        port: fwPort,
        proto: fwProto,
      };
      if (fwFrom) payload.from = fwFrom;

      fwBusy = true;
      const btn = area.querySelector('#gdFwApplyBtn');
      btn.disabled = true;
      btn.textContent = 'Applying…';

      try {
        await api('api/guard/firewall', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        App.toast('Firewall rule applied — press Keep before the timer expires');
        await fetchGuard(true);
        if (activeRoot && typeof activeRoot.scrollTo === 'function') {
          activeRoot.scrollTo({ top: 0, behavior: 'smooth' });
        }
      } catch (ex) {
        if (!ex.cancelled) {
          fwError = (ex.data && (ex.data.message || ex.data.error)) || ex.message || 'Failed to apply firewall rule';
          errEl.textContent = fwError;
        }
      } finally {
        fwBusy = false;
        if (btn.isConnected) {
          btn.disabled = false;
          btn.textContent = 'Apply with safety timer';
        }
      }
    };
  }

  function renderSshdPreviewHtml() {
    if (previewError) {
      return `<div class="error" style="margin-top:8px">${App.esc(previewError)}</div>`;
    }
    if (!previewResult) return '';

    const valid = !!previewResult.valid;
    const badge = valid
      ? `<span class="pill ok">✓ Valid</span>`
      : `<span class="pill bad">✕ Invalid config</span>`;
    const valTxt = previewResult.validator
      ? `<span class="${valid ? 'gd-val-ok' : 'gd-val-bad'}">${App.esc(previewResult.validator)}</span>`
      : '';
    const noteHtml = previewResult.note
      ? `<div class="muted" style="font-size:12px;margin-top:6px">${App.esc(previewResult.note)}</div>`
      : '';
    const diffHtml = previewResult.diff
      ? `<div style="margin-top:8px">${renderDiffHtml(previewResult.diff)}</div>`
      : (previewResult.changed === false ? '<div class="muted" style="font-size:12px;margin-top:6px">No changes from current file.</div>' : '');

    return `
      <div class="gd-preview-box ${valid ? 'ok' : 'bad'}">
        <div style="display:flex;flex-wrap:wrap;align-items:center;gap:8px">
          ${badge}
          ${valTxt}
        </div>
        ${noteHtml}
        ${diffHtml}
      </div>`;
  }

  function renderSshdArea() {
    if (!activeRoot) return;
    const area = activeRoot.querySelector('#gdSshdArea');
    if (!area) return;

    if (sshdLoading) {
      area.innerHTML = `
        <div class="mon-card">
          <div class="sys-title" style="margin-bottom:8px">SSH server settings</div>
          <div class="skel" style="height:180px"></div>
        </div>`;
      return;
    }

    if (sshdLoadError) {
      area.innerHTML = `
        <div class="mon-card">
          <div class="sys-title" style="margin-bottom:8px">SSH server settings</div>
          <div class="mon-err-box" style="margin-bottom:0">
            <span>${App.esc(sshdLoadError)}</span>
            <button type="button" id="gdSshdRetryBtn">Retry</button>
          </div>
        </div>`;
      const rb = area.querySelector('#gdSshdRetryBtn');
      if (rb) rb.onclick = () => loadSshdConfig();
      return;
    }

    const canApply = !!(previewResult && previewResult.valid && previewCheckedText === sshdContent && !sshdApplyBusy);

    area.innerHTML = `
      <div class="mon-card">
        <div class="sys-head" style="margin-bottom:6px">
          <div style="min-width:0">
            <div class="sys-title">SSH server settings</div>
            <div class="sys-mono">${App.esc(sshdPath)}</div>
          </div>
          <button type="button" id="gdSshdReloadBtn" style="padding:5px 9px;font-size:12px">↻ Reload</button>
        </div>

        <textarea id="gdSshdText" class="hl-textarea gd-sshd-text" spellcheck="false" autocapitalize="off"></textarea>

        <div id="gdSshdPreviewArea">${renderSshdPreviewHtml()}</div>
        <div class="error" id="gdSshdErr">${App.esc(sshdApplyError)}</div>
        ${sshdApplyHint ? `<div class="warn-box" id="gdSshdHint" style="margin-top:8px">${App.esc(sshdApplyHint)}</div>` : ''}

        <div class="gd-sshd-acts">
          <button type="button" id="gdSshdCheckBtn" ${previewBusy ? 'disabled' : ''}>${previewBusy ? 'Checking…' : 'Check'}</button>
          <button type="button" id="gdSshdApplyBtn" class="primary gd-apply-btn" ${canApply ? '' : 'disabled'}>${sshdApplyBusy ? 'Applying…' : 'Apply with safety timer'}</button>
        </div>
      </div>`;

    const ta = area.querySelector('#gdSshdText');
    const checkBtn = area.querySelector('#gdSshdCheckBtn');
    const applyBtn = area.querySelector('#gdSshdApplyBtn');
    const previewArea = area.querySelector('#gdSshdPreviewArea');
    const errEl = area.querySelector('#gdSshdErr');

    ta.value = sshdContent;

    const updateApplyState = () => {
      applyBtn.disabled = !(previewResult && previewResult.valid && previewCheckedText === ta.value && !sshdApplyBusy);
    };

    ta.oninput = () => {
      sshdContent = ta.value;
      sshdApplyError = '';
      errEl.textContent = '';
      updateApplyState();
    };

    area.querySelector('#gdSshdReloadBtn').onclick = () => {
      sshdApplyHint = '';
      loadSshdConfig();
    };

    checkBtn.onclick = async () => {
      sshdContent = ta.value;
      previewBusy = true;
      previewError = '';
      sshdApplyError = '';
      errEl.textContent = '';
      checkBtn.disabled = true;
      checkBtn.textContent = 'Checking…';
      applyBtn.disabled = true;

      try {
        const res = await api('api/guard/preview', {
          method: 'POST',
          body: JSON.stringify({ kind: 'sshd', content: sshdContent }),
        });
        previewResult = res || { valid: false, validator: 'Empty preview response' };
        previewCheckedText = sshdContent;
      } catch (ex) {
        if (!ex.cancelled) {
          previewError = (ex.data && (ex.data.message || ex.data.error)) || ex.message || 'Check failed';
          previewResult = null;
          previewCheckedText = null;
        }
      } finally {
        previewBusy = false;
        if (checkBtn.isConnected) {
          checkBtn.disabled = false;
          checkBtn.textContent = 'Check';
          previewArea.innerHTML = renderSshdPreviewHtml();
          updateApplyState();
        }
      }
    };

    applyBtn.onclick = async () => {
      if (!(previewResult && previewResult.valid && previewCheckedText === ta.value)) return;
      sshdContent = ta.value;
      sshdApplyBusy = true;
      sshdApplyError = '';
      sshdApplyHint = '';
      errEl.textContent = '';
      applyBtn.disabled = true;
      applyBtn.textContent = 'Applying…';

      try {
        const res = await api('api/guard/sshd', {
          method: 'POST',
          body: JSON.stringify({ content: sshdContent }),
        });
        sshdApplyBusy = false;
        sshdApplyHint = (res && res.hint) || 'Test a new SSH login in a separate terminal before pressing Keep.';
        previewResult = null;
        previewCheckedText = null;
        App.toast('SSH settings applied — test login and press Keep');
        renderSshdArea();
        await fetchGuard(true);
        if (activeRoot && typeof activeRoot.scrollTo === 'function') {
          activeRoot.scrollTo({ top: 0, behavior: 'smooth' });
        }
      } catch (ex) {
        sshdApplyBusy = false;
        if (!ex.cancelled) {
          const msg = (ex.data && (ex.data.message || ex.data.error)) || ex.message || 'Failed to apply SSH settings';
          const val = ex.data && ex.data.validator ? ` (${ex.data.validator})` : '';
          sshdApplyError = msg + val;
          errEl.textContent = sshdApplyError;
        }
        if (applyBtn.isConnected) {
          applyBtn.textContent = 'Apply with safety timer';
          updateApplyState();
        }
      }
    };
  }

  function renderRecentArea() {
    if (!activeRoot) return;
    const area = activeRoot.querySelector('#gdRecentArea');
    if (!area) return;

    if (guardLoading && !guardData) {
      area.innerHTML = '<div class="mon-card skel skel-card"></div>';
      return;
    }

    const recent = (guardData && Array.isArray(guardData.recent)) ? guardData.recent : [];
    const listHtml = recent.length
      ? recent.map((r) => {
        const st = String(r.status || '');
        let pill = `<span class="pill">${App.esc(st || 'done')}</span>`;
        if (st === 'confirmed') pill = '<span class="pill ok">kept</span>';
        else if (st === 'reverted') pill = '<span class="pill warn">undone</span>';
        else if (st === 'revert_failed') pill = '<span class="pill bad">revert failed</span>';

        return `
          <div class="gd-recent-row">
            <div class="gd-recent-top">
              <div style="min-width:0;flex:1">
                <div style="display:flex;flex-wrap:wrap;align-items:center;gap:6px">
                  ${pill}
                  <span class="pill">${App.esc(kindLabel(r.kind))}</span>
                  <b>${App.esc(r.description || 'Change')}</b>
                </div>
                ${r.revert_reason ? `<div class="sys-sub" style="color:#ffd78a;margin-top:4px">Reason: ${App.esc(r.revert_reason)}</div>` : ''}
              </div>
              <span class="muted" style="font-size:12px">${App.esc(fmtDateTime(r.created))}</span>
            </div>
            ${r.diff ? `
              <details class="mon-details" style="margin-top:6px">
                <summary style="font-size:12px;color:var(--muted)">Diff</summary>
                <div style="margin-top:6px">${renderDiffHtml(r.diff)}</div>
              </details>` : ''}
          </div>`;
      }).join('')
      : '<div class="muted">No safe changes recorded yet.</div>';

    area.innerHTML = `
      <div class="mon-card">
        <div class="sys-head" style="margin-bottom:6px">
          <div class="sys-title">Recent safe changes</div>
          <span class="pill">${recent.length}</span>
        </div>
        <div>${listHtml}</div>
      </div>`;
  }

  // --------------------------------------------------------------------------- Lifecycle

  function stop() {
    stopTimers();
  }

  function render(el) {
    if (!el) return;
    stop();
    activeRoot = el;
    renderedPendingKey = '';

    const n = (guardData && guardData.confirm_seconds) ? guardData.confirm_seconds : 60;
    el.innerHTML = `
      <div class="mon-wrap mon-fade gd-wrap">
        <div id="gdPendingArea" class="gd-sticky-slot"></div>

        <div class="mon-card gd-intro-card">
          <h2 class="gd-h2">Safe changes</h2>
          <div id="gdIntroText" class="muted">Changes that could lock you out are applied with a safety timer. If you do not press Keep within ${App.esc(n)} seconds (for example because you lost access), the old settings come back automatically.</div>
        </div>

        <div id="gdFwArea"></div>
        <div id="gdSshdArea"></div>
        <div id="gdRecentArea"></div>
      </div>`;

    renderPendingArea();
    renderFirewallArea();
    renderSshdArea();
    renderRecentArea();

    fetchGuard(false);
    loadSshdConfig();
  }

  window.HostGuard = {
    render,
    stop,
  };
})();
