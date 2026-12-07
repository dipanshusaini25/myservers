// Host system manager frontend: Services & timers, Processes, Docker containers, Live log tail.
'use strict';

(() => {
  const MAX_LOG_LINES = 2000;
  let visible = false;
  let subTab = 'services';
  let autoRefresh = false;
  let autoTimer = null;
  let svcFilter = 'all';
  let procSort = 'cpu';
  let servicesCache = [];
  let dockerCache = [];

  // Live log state
  let logWs = null;
  let logPaused = false;
  let logAutoScroll = true;
  let logLines = [];

  const sysApi = (path, options) => App.authedApi(path, options);

  async function ensureReauthReady() {
    await App.refreshMe();
    if (App.reauthActive) return true;
    return App.ensureReauth({ status: 403, code: 'reauth_required' });
  }

  function renderSubFilterBar() {
    const fbar = $('sysFilterBar');
    const sum = $('sysSummary');
    const body = $('sysBody');
    const logsPane = $('sysLogsPane');
    const isLogs = subTab === 'logs';
    fbar.hidden = isLogs;
    body.hidden = isLogs;
    logsPane.hidden = !isLogs;
    sum.hidden = subTab !== 'processes';
    $('sysRefreshBtn').hidden = isLogs;
    $('sysAutoBtn').hidden = isLogs;

    const filters = $('sysFilters');
    if (subTab === 'services') {
      $('sysSearch').placeholder = 'Search services & timers…';
      filters.innerHTML = [
        ['all', 'All'],
        ['active', 'Active'],
        ['timer', 'Timers'],
        ['failed', 'Failed'],
      ].map(([k, lbl]) => `<button data-flt="${k}" class="${svcFilter === k ? 'on' : ''}">${lbl}</button>`).join('');
    } else if (subTab === 'processes') {
      $('sysSearch').placeholder = 'Search PID, user, command…';
      filters.innerHTML = [
        ['cpu', 'Sort: CPU %'],
        ['mem', 'Sort: Mem %'],
      ].map(([k, lbl]) => `<button data-sort="${k}" class="${procSort === k ? 'on' : ''}">${lbl}</button>`).join('');
    } else if (subTab === 'docker') {
      $('sysSearch').placeholder = 'Search containers…';
      filters.innerHTML = '';
    }
  }

  async function loadCurrent(silent = false) {
    if (!visible || subTab === 'logs') return;
    if (subTab === 'services') await loadServices(silent);
    else if (subTab === 'processes') await loadProcesses(silent);
    else if (subTab === 'docker') await loadDocker(silent);
  }

  // --------------------------------------------------------------------------- Services

  async function loadServices(silent = false) {
    if (!silent) $('sysBody').innerHTML = '<div class="muted" style="padding:12px">Loading services…</div>';
    try {
      const data = await sysApi('api/sys/services');
      servicesCache = data.services || [];
      renderServices();
      updateLogDatalist();
    } catch (e) {
      if (!e.cancelled) $('sysBody').innerHTML = `<div class="error" style="padding:12px">${App.esc(e.message)}</div>`;
    }
  }

  function renderServices() {
    const q = $('sysSearch').value.trim().toLowerCase();
    const list = servicesCache.filter((s) => {
      if (svcFilter === 'active' && s.state !== 'active') return false;
      if (svcFilter === 'timer' && s.type !== 'timer') return false;
      if (svcFilter === 'failed' && s.state !== 'failed') return false;
      if (q && !s.name.toLowerCase().includes(q) && !s.description.toLowerCase().includes(q)) return false;
      return true;
    });
    if (!list.length) {
      $('sysBody').innerHTML = '<div class="muted" style="padding:12px">No matching units.</div>';
      return;
    }
    $('sysBody').innerHTML = list.map((s) => {
      const stateCls = s.state === 'active' ? 'ok' : (s.state === 'failed' ? 'bad' : '');
      const running = s.state === 'active';
      return `
        <div class="sys-card" data-unit="${App.esc(s.name)}" data-prot="${s.protected ? '1' : '0'}" data-self="${s.is_self ? '1' : '0'}">
          <div class="sys-head">
            <div>
              <div class="sys-title">${App.esc(s.name)}</div>
              <div class="sys-sub">${App.esc(s.description || '')}</div>
            </div>
            <div class="sys-pills">
              <span class="pill ${stateCls}">${App.esc(s.state)}/${App.esc(s.sub_state)}</span>
              ${s.enabled ? `<span class="pill">${App.esc(s.enabled)}</span>` : ''}
              ${s.protected ? '<span class="pill prot">protected</span>' : ''}
            </div>
          </div>
          <div class="sys-acts">
            <button data-sact="detail">Status &amp; Logs</button>
            <button data-sact="tail">Live Tail</button>
            ${running
              ? `<button data-sact="restart">Restart</button>${s.is_self ? '' : '<button data-sact="stop" class="danger">Stop</button>'}`
              : '<button data-sact="start" class="primary">Start</button>'}
          </div>
        </div>`;
    }).join('');
  }

  async function runServiceAction(unit, action, isProtected) {
    let confirmVal = '';
    if (isProtected) {
      const typed = await App.confirmTyped(
        `Confirm ${action}`,
        `Unit "${unit}" is protected. Type its exact name to ${action} it.`,
        unit,
        action.toUpperCase()
      );
      if (typed === null) return false;
      confirmVal = typed;
    } else {
      const ok = await App.confirmAction(
        `${action} service`,
        `Run "systemctl ${action} ${unit}"?`,
        action.toUpperCase(),
        action === 'stop' || action === 'disable'
      );
      if (!ok) return false;
    }

    try {
      await sysApi(`api/sys/services/${encodeURIComponent(unit)}/action?action=${encodeURIComponent(action)}`, {
        method: 'POST',
        body: JSON.stringify({ action, confirm: confirmVal }),
      });
      App.toast(`${unit}: ${action} ok`);
      await loadServices(true);
      return true;
    } catch (e) {
      if (e.code === 'confirm_required') {
        const typed = await App.confirmTyped(`Confirm ${action}`, e.message, unit, action.toUpperCase());
        if (typed !== null) {
          try {
            await sysApi(`api/sys/services/${encodeURIComponent(unit)}/action?action=${encodeURIComponent(action)}`, {
              method: 'POST',
              body: JSON.stringify({ action, confirm: typed }),
            });
            App.toast(`${unit}: ${action} ok`);
            await loadServices(true);
            return true;
          } catch (ex) {
            if (!ex.cancelled) App.toast(ex.message);
          }
        }
        return false;
      }
      if (!e.cancelled) App.toast(e.message);
      return false;
    }
  }

  async function openServiceDetail(unit) {
    try {
      const data = await sysApi(`api/sys/services/${encodeURIComponent(unit)}?lines=50`);
      const p = data.properties || {};
      const rows = [
        ['State', `${p.ActiveState || ''} (${p.SubState || ''}) · ${p.UnitFileState || ''}`],
        ['Main PID', p.MainPID && p.MainPID !== '0' ? p.MainPID : '-'],
        ['Since', p.ExecMainStartTimestamp || '-'],
        ['File', p.FragmentPath || '-'],
      ];
      const selfNote = data.is_self ? '<div class="warn-box">myservers-host: Stop and Disable are disabled here so you do not lock yourself out. Restart is allowed with typed confirmation.</div>' : '';
      const logs = (data.journal_lines || []).join('\n') || '(no recent journal lines)';
      const s = App.sheet(`
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
          <h2 style="margin:0;word-break:break-all">${App.esc(unit)}</h2>
          ${data.protected ? '<span class="pill prot">protected</span>' : ''}
        </div>
        <div class="muted">${App.esc(p.Description || '')}</div>
        ${selfNote}
        <div style="margin:8px 0;font-size:12px">
          ${rows.map(([k, v]) => `<div><span class="muted">${App.esc(k)}:</span> <span class="sys-mono">${App.esc(v)}</span></div>`).join('')}
        </div>
        <div class="sys-acts" style="margin-bottom:8px">
          <button data-uact="start">Start</button>
          <button data-uact="stop" class="danger" ${data.is_self ? 'disabled' : ''}>Stop</button>
          <button data-uact="restart">Restart</button>
          <button data-uact="reload">Reload</button>
          <button data-uact="enable">Enable</button>
          <button data-uact="disable" class="danger" ${data.is_self ? 'disabled' : ''}>Disable</button>
          <button data-uact="tail" class="primary">Live Tail</button>
        </div>
        <div class="muted" style="margin-bottom:4px">Last 50 journal lines</div>
        <pre style="flex:1;min-height:160px;overflow:auto;margin:0;padding:8px;background:#0b0e12;border:1px solid var(--line);border-radius:8px;font:12px/1.4 ui-monospace,monospace;white-space:pre-wrap;word-break:break-word">${App.esc(logs)}</pre>
        <div class="row"><button id="sdClose">Close</button></div>
      `, true);
      s.querySelector('#sdClose').onclick = () => s.close();
      s.querySelector('.sys-acts').onclick = async (ev) => {
        const btn = ev.target.closest('[data-uact]');
        if (!btn || btn.disabled) return;
        const act = btn.dataset.uact;
        if (act === 'tail') {
          s.close();
          openLiveLogs('unit', unit);
          return;
        }
        const ok = await runServiceAction(unit, act, data.protected);
        if (ok) s.close();
      };
    } catch (e) {
      if (!e.cancelled) App.toast(e.message);
    }
  }

  // --------------------------------------------------------------------------- Processes

  async function loadProcesses(silent = false) {
    if (!silent) $('sysBody').innerHTML = '<div class="muted" style="padding:12px">Loading processes…</div>';
    try {
      const data = await sysApi(`api/sys/processes?sort=${encodeURIComponent(procSort)}`);
      renderProcesses(data);
    } catch (e) {
      if (!e.cancelled) $('sysBody').innerHTML = `<div class="error" style="padding:12px">${App.esc(e.message)}</div>`;
    }
  }

  function renderProcesses(data) {
    const sum = data.summary || {};
    const memPct = sum.mem_total_bytes ? Math.round((sum.mem_used_bytes / sum.mem_total_bytes) * 100) : 0;
    const diskFree = App.fmtBytes(sum.disk_free_bytes || 0);
    const diskTot = App.fmtBytes(sum.disk_total_bytes || 0);
    $('sysSummary').innerHTML = `
      <span>Load: <b>${App.esc(sum.loadavg || '-')}</b></span>
      <span>RAM: <b>${App.fmtBytes(sum.mem_used_bytes || 0)} / ${App.fmtBytes(sum.mem_total_bytes || 0)}</b> (${memPct}%)</span>
      <span>Disk /: <b>${diskFree} free</b> / ${diskTot}</span>
      <span>Procs: <b>${data.total_count || 0}</b></span>`;

    const q = $('sysSearch').value.trim().toLowerCase();
    const list = (data.processes || []).filter((p) => {
      if (!q) return true;
      return String(p.pid).includes(q)
        || p.user.toLowerCase().includes(q)
        || p.command.toLowerCase().includes(q)
        || (p.protected_target || '').toLowerCase().includes(q);
    });
    if (!list.length) {
      $('sysBody').innerHTML = '<div class="muted" style="padding:12px">No matching processes.</div>';
      return;
    }
    $('sysBody').innerHTML = list.map((p) => {
      const rss = App.fmtBytes((p.rss_kb || 0) * 1024);
      const dis = p.hard_protected ? 'disabled' : '';
      return `
        <div class="sys-card" data-pid="${p.pid}" data-ptarget="${App.esc(p.protected_target || '')}">
          <div class="sys-head">
            <div style="min-width:0;flex:1">
              <div class="sys-title">PID ${p.pid} · ${App.esc(p.user)} <span class="muted">(${App.esc(p.stat)}, ${App.esc(p.start_time)})</span></div>
              <div class="sys-mono" style="margin-top:3px">${App.esc(p.command)}</div>
            </div>
            <div class="sys-pills" style="flex:none">
              <span class="pill ${p.cpu >= 50 ? 'warn' : ''}">CPU ${p.cpu.toFixed(1)}%</span>
              <span class="pill">Mem ${p.mem.toFixed(1)}% (${rss})</span>
              ${p.protected_target ? `<span class="pill prot">${App.esc(p.protected_target)}</span>` : ''}
              ${p.hard_protected ? '<span class="pill bad">system</span>' : ''}
            </div>
          </div>
          <div class="sys-acts">
            <button data-psig="TERM" ${dis}>TERM</button>
            <button data-psig="HUP" ${dis}>HUP</button>
            <button data-psig="KILL" class="danger" ${dis}>KILL</button>
          </div>
        </div>`;
    }).join('');
  }

  async function signalProcess(pid, sig, protTarget) {
    let confirmVal = '';
    if (protTarget) {
      const typed = await App.confirmTyped(
        `Signal protected process`,
        `PID ${pid} belongs to "${protTarget}". Type "${protTarget}" to send SIG${sig}.`,
        protTarget,
        `Send ${sig}`
      );
      if (typed === null) return;
      confirmVal = typed;
    } else {
      const ok = await App.confirmAction(
        `Send SIG${sig}`,
        `Send SIG${sig} to PID ${pid}?`,
        `Send ${sig}`,
        sig === 'KILL'
      );
      if (!ok) return;
    }
    try {
      await sysApi(`api/sys/processes/${pid}/signal?signal=${encodeURIComponent(sig)}`, {
        method: 'POST',
        body: JSON.stringify({ signal: sig, confirm: confirmVal }),
      });
      App.toast(`Sent SIG${sig} to PID ${pid}`);
      await loadProcesses(true);
    } catch (e) {
      if (e.code === 'confirm_required' && e.data && e.data.target) {
        return signalProcess(pid, sig, e.data.target);
      }
      if (!e.cancelled) App.toast(e.message);
    }
  }

  // --------------------------------------------------------------------------- Docker

  async function loadDocker(silent = false) {
    if (!silent) $('sysBody').innerHTML = '<div class="muted" style="padding:12px">Loading containers…</div>';
    try {
      const data = await sysApi('api/sys/docker');
      if (!data.available) {
        dockerCache = [];
        updateLogDatalist();
        $('sysBody').innerHTML = `<div class="sys-card"><div class="sys-title">Docker not installed</div><div class="sys-sub">${App.esc(data.message || 'Docker is not available on this host.')}</div></div>`;
        return;
      }
      dockerCache = data.containers || [];
      renderDocker();
      updateLogDatalist();
    } catch (e) {
      if (!e.cancelled) $('sysBody').innerHTML = `<div class="error" style="padding:12px">${App.esc(e.message)}</div>`;
    }
  }

  function renderDocker() {
    const q = $('sysSearch').value.trim().toLowerCase();
    const list = dockerCache.filter((c) => {
      if (!q) return true;
      return c.name.toLowerCase().includes(q) || c.image.toLowerCase().includes(q);
    });
    if (!list.length) {
      $('sysBody').innerHTML = '<div class="muted" style="padding:12px">No containers found.</div>';
      return;
    }
    $('sysBody').innerHTML = list.map((c) => {
      const running = c.state === 'running';
      const stCls = running ? 'ok' : (c.state === 'exited' ? 'bad' : '');
      return `
        <div class="sys-card" data-cname="${App.esc(c.name)}" data-prot="${c.protected ? '1' : '0'}">
          <div class="sys-head">
            <div style="min-width:0;flex:1">
              <div class="sys-title">${App.esc(c.name)}</div>
              <div class="sys-sub">${App.esc(c.image)} · ${App.esc(c.status)}</div>
              ${c.ports ? `<div class="sys-mono" style="margin-top:2px">${App.esc(c.ports)}</div>` : ''}
            </div>
            <div class="sys-pills">
              <span class="pill ${stCls}">${App.esc(c.state)}</span>
              ${c.protected ? '<span class="pill prot">protected</span>' : ''}
            </div>
          </div>
          <div class="sys-sub" style="margin-top:6px">CPU: <b>${App.esc(c.cpu)}</b> · Mem: <b>${App.esc(c.mem)}</b> (${App.esc(c.mem_perc)})</div>
          <div class="sys-acts">
            <button data-dact="logs">Logs</button>
            <button data-dact="tail">Live Tail</button>
            ${running
              ? '<button data-dact="restart">Restart</button><button data-dact="stop" class="danger">Stop</button>'
              : '<button data-dact="start" class="primary">Start</button>'}
            ${c.protected ? '' : '<button data-dact="remove" class="danger">Remove</button>'}
          </div>
        </div>`;
    }).join('');
  }

  async function runDockerAction(name, action, isProtected) {
    let confirmVal = '';
    if (isProtected && (action === 'stop' || action === 'restart')) {
      const typed = await App.confirmTyped(
        `Confirm ${action}`,
        `Container "${name}" is protected. Type its exact name to ${action} it.`,
        name,
        action.toUpperCase()
      );
      if (typed === null) return;
      confirmVal = typed;
    } else if (action !== 'start') {
      const ok = await App.confirmAction(
        `${action} container`,
        action === 'remove'
          ? `Remove container "${name}" (force-stop if running)?`
          : `Run "docker ${action} ${name}"?`,
        action.toUpperCase(),
        action === 'stop' || action === 'remove'
      );
      if (!ok) return;
    }

    try {
      await sysApi(`api/sys/docker/${encodeURIComponent(name)}/action?action=${encodeURIComponent(action)}`, {
        method: 'POST',
        body: JSON.stringify({ action, confirm: confirmVal }),
      });
      App.toast(`${name}: ${action} ok`);
      await loadDocker(true);
    } catch (e) {
      if (e.code === 'confirm_required') {
        return runDockerAction(name, action, true);
      }
      if (!e.cancelled) App.toast(e.message);
    }
  }

  async function openDockerLogs(name) {
    try {
      const data = await sysApi(`api/sys/docker/${encodeURIComponent(name)}/logs?lines=100`);
      const text = (data.lines || []).join('\n') || '(no logs)';
      const s = App.sheet(`
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
          <h2 style="margin:0">${App.esc(name)} logs</h2>
          <button id="dlTail" class="primary">Live Tail</button>
        </div>
        <pre style="flex:1;min-height:220px;overflow:auto;margin:10px 0 0;padding:8px;background:#0b0e12;border:1px solid var(--line);border-radius:8px;font:12px/1.4 ui-monospace,monospace;white-space:pre-wrap;word-break:break-word">${App.esc(text)}</pre>
        <div class="row"><button id="dlClose">Close</button></div>
      `, true);
      s.querySelector('#dlClose').onclick = () => s.close();
      s.querySelector('#dlTail').onclick = () => {
        s.close();
        openLiveLogs('docker', name);
      };
    } catch (e) {
      if (!e.cancelled) App.toast(e.message);
    }
  }

  // --------------------------------------------------------------------------- Live Logs

  function updateLogDatalist() {
    const kind = $('sysLogKind').value;
    const dl = $('sysLogTargets');
    let opts = [];
    if (kind === 'unit') {
      opts = servicesCache.map((s) => s.name);
      $('sysLogTarget').placeholder = 'e.g. nginx.service';
    } else if (kind === 'docker') {
      opts = dockerCache.map((c) => c.name);
      $('sysLogTarget').placeholder = 'e.g. workspace-hub';
    } else {
      opts = ['/var/log/syslog', '/var/log/auth.log', '/var/log/nginx/error.log', '/var/log/nginx/access.log'];
      $('sysLogTarget').placeholder = '/var/log/syslog';
    }
    dl.innerHTML = opts.slice(0, 150).map((v) => `<option value="${App.esc(v)}">`).join('');
  }

  function renderLogView() {
    const out = $('sysLogOut');
    const q = $('sysLogFilter').value.trim().toLowerCase();
    const shown = q ? logLines.filter((l) => l.toLowerCase().includes(q)) : logLines;
    out.textContent = shown.join('\n');
    if (logAutoScroll) out.scrollTop = out.scrollHeight;
  }

  function stopLogTail() {
    if (logWs) {
      const s = logWs;
      logWs = null;
      s.close();
    }
    $('sysLogStartBtn').textContent = 'Start';
    $('sysLogStartBtn').classList.remove('danger');
    $('sysLogStartBtn').classList.add('primary');
    $('sysLogState').textContent = 'Stopped';
  }

  async function startLogTail() {
    stopLogTail();
    const kind = $('sysLogKind').value;
    const target = $('sysLogTarget').value.trim();
    const lines = Math.max(0, Math.min(parseInt($('sysLogLines').value || '100', 10) || 100, 1000));
    if (!target) {
      App.toast('Enter a unit, container, or file path.');
      return;
    }
    if (!(await ensureReauthReady())) return;

    logLines = [];
    logPaused = false;
    $('sysLogPauseBtn').classList.remove('on');
    $('sysLogPauseBtn').textContent = 'Pause';
    renderLogView();

    const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
    const url = `${proto}${location.host}${App.BASE}api/sys/logs/ws?kind=${encodeURIComponent(kind)}&target=${encodeURIComponent(target)}&lines=${lines}`;
    const sock = new WebSocket(url);
    logWs = sock;
    let gotReady = false;
    $('sysLogState').textContent = 'Connecting…';
    $('sysLogStartBtn').textContent = 'Stop';
    $('sysLogStartBtn').classList.remove('primary');
    $('sysLogStartBtn').classList.add('danger');

    sock.onmessage = (ev) => {
      if (logWs !== sock) return;
      try {
        const msg = JSON.parse(ev.data);
        if (msg.op === 'ready') {
          gotReady = true;
          $('sysLogState').textContent = `Live: ${msg.target}`;
        } else if (msg.op === 'lines' && Array.isArray(msg.lines)) {
          if (logPaused) return;
          for (const ln of msg.lines) {
            if (logLines.length >= MAX_LOG_LINES) logLines.shift();
            logLines.push(ln);
          }
          renderLogView();
        } else if (msg.op === 'exit') {
          $('sysLogState').textContent = `Ended (exit ${msg.code})`;
          stopLogTail();
        }
      } catch (e) { /* ignore */ }
    };
    sock.onclose = async () => {
      if (logWs !== sock) return;
      logWs = null;
      $('sysLogStartBtn').textContent = 'Start';
      $('sysLogStartBtn').classList.remove('danger');
      $('sysLogStartBtn').classList.add('primary');
      if (!gotReady) {
        await App.refreshMe();
        if (!App.reauthActive) {
          $('sysLogState').textContent = 'Root locked';
          if (await App.requireReauth()) startLogTail();
          return;
        }
        $('sysLogState').textContent = 'Failed to start tail';
      } else {
        $('sysLogState').textContent = 'Disconnected';
      }
    };
  }

  function openLiveLogs(kind, target) {
    switchSubTab('logs');
    $('sysLogKind').value = kind;
    updateLogDatalist();
    $('sysLogTarget').value = target;
    startLogTail();
  }

  // --------------------------------------------------------------------------- Event bindings

  function switchSubTab(next) {
    subTab = next;
    $('sysSubTabs').querySelectorAll('button').forEach((b) => {
      b.classList.toggle('on', b.dataset.sub === next);
    });
    $('sysSearch').value = '';
    renderSubFilterBar();
    loadCurrent();
  }

  $('sysSubTabs').onclick = (ev) => {
    const b = ev.target.closest('[data-sub]');
    if (b) switchSubTab(b.dataset.sub);
  };

  $('sysFilters').onclick = (ev) => {
    const flt = ev.target.closest('[data-flt]');
    if (flt) {
      svcFilter = flt.dataset.flt;
      renderSubFilterBar();
      renderServices();
      return;
    }
    const srt = ev.target.closest('[data-sort]');
    if (srt) {
      procSort = srt.dataset.sort;
      renderSubFilterBar();
      loadProcesses();
    }
  };

  $('sysSearch').oninput = () => {
    if (subTab === 'services') renderServices();
    else if (subTab === 'docker') renderDocker();
    else if (subTab === 'processes') loadProcesses(true);
  };

  $('sysRefreshBtn').onclick = () => loadCurrent();
  $('sysAutoBtn').onclick = () => {
    autoRefresh = !autoRefresh;
    $('sysAutoBtn').classList.toggle('on', autoRefresh);
    $('sysAutoBtn').textContent = autoRefresh ? 'Auto: 5s' : 'Auto: Off';
    syncAutoTimer();
  };

  function syncAutoTimer() {
    clearInterval(autoTimer);
    autoTimer = null;
    if (autoRefresh && visible) {
      autoTimer = setInterval(() => {
        if (!document.hidden && visible && subTab !== 'logs') {
          loadCurrent(true);
        }
      }, 5000);
    }
  }

  $('sysBody').onclick = (ev) => {
    const sBtn = ev.target.closest('[data-sact]');
    if (sBtn) {
      const card = sBtn.closest('[data-unit]');
      const unit = card.dataset.unit;
      const prot = card.dataset.prot === '1';
      const act = sBtn.dataset.sact;
      if (act === 'detail') openServiceDetail(unit);
      else if (act === 'tail') openLiveLogs('unit', unit);
      else runServiceAction(unit, act, prot);
      return;
    }
    const pBtn = ev.target.closest('[data-psig]');
    if (pBtn && !pBtn.disabled) {
      const card = pBtn.closest('[data-pid]');
      signalProcess(parseInt(card.dataset.pid, 10), pBtn.dataset.psig, card.dataset.ptarget || '');
      return;
    }
    const dBtn = ev.target.closest('[data-dact]');
    if (dBtn) {
      const card = dBtn.closest('[data-cname]');
      const name = card.dataset.cname;
      const prot = card.dataset.prot === '1';
      const act = dBtn.dataset.dact;
      if (act === 'logs') openDockerLogs(name);
      else if (act === 'tail') openLiveLogs('docker', name);
      else runDockerAction(name, act, prot);
    }
  };

  $('sysLogKind').onchange = updateLogDatalist;
  $('sysLogForm').onsubmit = (e) => {
    e.preventDefault();
    if (logWs) stopLogTail();
    else startLogTail();
  };
  $('sysLogPauseBtn').onclick = () => {
    logPaused = !logPaused;
    $('sysLogPauseBtn').classList.toggle('on', logPaused);
    $('sysLogPauseBtn').textContent = logPaused ? 'Resume' : 'Pause';
  };
  $('sysLogScrollBtn').onclick = () => {
    logAutoScroll = !logAutoScroll;
    $('sysLogScrollBtn').classList.toggle('on', logAutoScroll);
  };
  $('sysLogFilter').oninput = renderLogView;
  $('sysLogClearBtn').onclick = () => { logLines = []; renderLogView(); };
  $('sysLogDlBtn').onclick = () => {
    const blob = new Blob([$('sysLogOut').textContent], { type: 'text/plain;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `logs-${Date.now()}.log`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  };

  renderSubFilterBar();
  updateLogDatalist();

  window.HostSystem = {
    onShow() {
      visible = true;
      syncAutoTimer();
      loadCurrent();
    },
    onHide() {
      visible = false;
      syncAutoTimer();
    },
  };
})();
