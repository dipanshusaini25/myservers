// Host Scheduled tasks UI: MyServers-managed cron tasks (create/edit/run/pause/history), root crontab
// pause/resume, and a read-only view of system cron files, cron.daily-style folders and systemd timers.
'use strict';

(() => {
  const POLL_MS = 4000;
  const api = (path, options) => App.authedApi(path, options);
  const esc = (s) => App.esc(s == null ? '' : String(s));

  let root = null;
  let data = null;
  let loadError = '';
  let pollTimer = null;
  let seq = 0;
  const openHistory = new Set();
  const runningNow = new Set();
  let showOther = false;

  const QUICK = [
    { label: 'Every 5 min', expr: '*/5 * * * *' },
    { label: 'Hourly', expr: '0 * * * *' },
    { label: 'Daily 03:00', expr: '0 3 * * *' },
    { label: 'Weekdays 09:00', expr: '0 9 * * 1-5' },
    { label: 'Sundays 04:00', expr: '0 4 * * 0' },
    { label: 'Monthly (1st)', expr: '0 5 1 * *' },
  ];

  const PRESETS = [
    { icon: '🔒', name: 'Renew SSL certificates', schedule: '17 3 * * *', command: 'certbot renew --quiet', hint: 'Let’s Encrypt renewals, once a day' },
    { icon: '🐳', name: 'Clean up Docker', schedule: '0 4 * * 0', command: 'docker system prune -af --filter "until=168h"', hint: 'Unused images and containers older than a week' },
    { icon: '🧾', name: 'Trim system logs', schedule: '30 4 * * 0', command: 'journalctl --vacuum-time=14d', hint: 'Keep the last 14 days of journal logs' },
    { icon: '🔄', name: 'Restart a service nightly', schedule: '0 5 * * *', command: 'systemctl restart nginx', hint: 'Change nginx to your service' },
    { icon: '🌐', name: 'Ping a URL', schedule: '*/10 * * * *', command: 'curl -fsS --max-time 20 https://example.com/cron >/dev/null', hint: 'Wake a web app or a heartbeat service' },
  ];

  // --------------------------------------------------------------------------- Helpers

  function rel(ts) {
    if (!ts) return '';
    const diff = Math.round(ts - Date.now() / 1000);
    const a = Math.abs(diff);
    let txt;
    if (a < 60) txt = `${a}s`;
    else if (a < 3600) txt = `${Math.round(a / 60)}m`;
    else if (a < 86400) txt = `${Math.floor(a / 3600)}h ${Math.floor((a % 3600) / 60)}m`;
    else txt = `${Math.round(a / 86400)}d`;
    return diff >= 0 ? `in ${txt}` : `${txt} ago`;
  }

  function when(ts) {
    if (!ts) return '-';
    const d = new Date(ts * 1000);
    const today = new Date();
    const sameDay = d.toDateString() === today.toDateString();
    const t = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    return sameDay ? `today ${t}` : `${d.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' })} ${t}`;
  }

  function dur(s) {
    if (s == null) return '';
    if (s < 1) return `${Math.round(s * 1000)} ms`;
    if (s < 90) return `${s.toFixed(s < 10 ? 1 : 0)} s`;
    return `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`;
  }

  function statusPill(job) {
    if (job.running || runningNow.has(job.id)) return '<span class="pill info"><span class="ct-spin"></span> running</span>';
    if (!job.enabled) return '<span class="pill warn">paused</span>';
    const r = job.last;
    if (!r) return '<span class="pill">not run yet</span>';
    if (r.status === 'ok') return `<span class="pill ok">✓ ok · ${esc(rel(r.start))}</span>`;
    if (r.status === 'timeout') return `<span class="pill bad">timed out · ${esc(rel(r.start))}</span>`;
    if (r.status === 'skipped') return `<span class="pill warn">skipped · ${esc(rel(r.start))}</span>`;
    return `<span class="pill bad">✕ failed (${esc(r.exit ?? '?')}) · ${esc(rel(r.start))}</span>`;
  }

  function runDot(r) {
    const cls = r.status === 'ok' ? 'ok' : (r.status === 'skipped' ? 'warn' : 'bad');
    const tip = `${when(r.start)} · ${r.status}${r.exit != null ? ` (${r.exit})` : ''} · ${dur(r.duration)}`;
    return `<i class="ct-dot ${cls}" title="${esc(tip)}"></i>`;
  }

  // --------------------------------------------------------------------------- Data

  async function load(silent) {
    const my = ++seq;
    if (!silent && root && !data) {
      root.innerHTML = '<div class="skel-card"></div><div class="skel-card"></div><div class="skel-card"></div>';
    }
    try {
      const d = await api('api/cron');
      if (my !== seq) return;
      data = d;
      loadError = '';
    } catch (e) {
      if (e.cancelled || my !== seq) return;
      loadError = e.message || 'Could not load scheduled tasks';
    }
    paint();
    schedulePoll();
  }

  function schedulePoll() {
    clearTimeout(pollTimer);
    pollTimer = null;
    if (!root || !root.isConnected) return;
    const busy = data && (data.jobs || []).some((j) => j.running) ;
    if (busy || runningNow.size) pollTimer = setTimeout(() => load(true), POLL_MS);
  }

  // --------------------------------------------------------------------------- Rendering

  function paint() {
    if (!root || !root.isConnected) return;
    if (loadError && !data) {
      root.innerHTML = `<div class="sys-card"><div class="error">${esc(loadError)}</div>
        <div class="row" style="margin-top:10px"><button id="ctRetry">Try again</button></div></div>`;
      root.querySelector('#ctRetry').onclick = () => load(false);
      return;
    }
    if (!data) return;
    const jobs = data.jobs || [];
    const failing = jobs.filter((j) => j.enabled && j.last && (j.last.status === 'failed' || j.last.status === 'timeout')).length;
    const nexts = jobs.filter((j) => j.enabled && j.next && j.next.length).map((j) => j.next[0]).sort((a, b) => a - b);

    let banner = '';
    if (!data.cron_installed) {
      banner = `<div class="ct-banner bad">Cron is not installed, so tasks can’t run on a schedule yet. Install it with <code>apt install cron</code> in the terminal.</div>`;
    } else if (!data.cron_active) {
      banner = `<div class="ct-banner warn">The cron service is not running, so scheduled runs won’t happen. Start it with <code>systemctl enable --now cron</code>.</div>`;
    }

    const head = `
      <div class="sys-card ct-hero">
        <div class="bk-header-row">
          <div style="min-width:0">
            <h2 class="bk-h2">Scheduled tasks</h2>
            <div class="bk-summary">
              <span>${jobs.length} task${jobs.length === 1 ? '' : 's'}</span>
              ${failing ? `<span>· <b style="color:#ffb8b8">${failing} failing</b></span>` : ''}
              ${nexts.length ? `<span>· next run ${esc(rel(nexts[0]))}</span>` : ''}
              <span>· server time ${esc(data.tz || '')}</span>
            </div>
          </div>
          <div class="bk-header-acts">
            <button id="ctNew" class="primary">+ New task</button>
          </div>
        </div>
        ${banner}
      </div>`;

    const body = jobs.length ? jobs.map(jobCard).join('') : emptyState();
    root.innerHTML = head + body + otherSection();
    wire();
  }

  function emptyState() {
    return `
      <div class="sys-card bk-empty">
        <div class="bk-empty-icon ct-empty-icon">⏰</div>
        <div class="bk-empty-title">Run things on a schedule</div>
        <p class="muted" style="max-width:420px;margin:0 auto 14px">Renew certificates, clean up disk space or call a script every night.
        Every run is recorded with its output, and you get an alert if one fails.</p>
        <div class="ct-presets">${PRESETS.map((p, i) => `
          <button class="ct-preset" data-ct-preset="${i}">
            <span class="ct-preset-icon">${p.icon}</span>
            <span class="ct-preset-txt"><b>${esc(p.name)}</b><small>${esc(p.hint)}</small></span>
          </button>`).join('')}
        </div>
      </div>`;
  }

  function jobCard(j) {
    const runs = j.runs || [];
    const hist = openHistory.has(j.id);
    const nextTxt = j.enabled && j.next && j.next.length
      ? `Next: <b>${esc(when(j.next[0]))}</b> <span class="muted">(${esc(rel(j.next[0]))})</span>`
      : (j.enabled ? '<span class="muted">No upcoming run</span>' : '<span class="muted">Paused - not scheduled</span>');
    const dots = runs.length ? `<div class="ct-dots" title="Last ${Math.min(runs.length, 20)} runs, newest right">${runs.slice(0, 20).reverse().map(runDot).join('')}</div>` : '';
    const busy = j.running || runningNow.has(j.id);
    return `
      <div class="sys-card ct-job ${j.enabled ? '' : 'is-paused'}">
        <div class="ct-job-top">
          <div style="min-width:0">
            <div class="ct-job-name">${esc(j.name)}</div>
            <div class="ct-job-sched">🕑 ${esc(cap(j.describe))}${j.user && j.user !== 'root' ? ` · as <b>${esc(j.user)}</b>` : ''}</div>
          </div>
          <div class="ct-job-status">${statusPill(j)}</div>
        </div>
        <pre class="ct-cmd">${esc(j.command)}</pre>
        <div class="ct-job-meta">
          <span>${nextTxt}</span>
          ${dots}
        </div>
        <div class="bk-job-acts ct-acts">
          <button data-ct-run="${esc(j.id)}" class="primary" ${busy ? 'disabled' : ''}>${busy ? 'Running…' : '▶ Run now'}</button>
          <button data-ct-edit="${esc(j.id)}">Edit</button>
          <button data-ct-toggle="${esc(j.id)}">${j.enabled ? 'Pause' : 'Resume'}</button>
          <button data-ct-hist="${esc(j.id)}" ${runs.length ? '' : 'disabled'}>${hist ? 'Hide history' : `History (${runs.length})`}</button>
          <button data-ct-del="${esc(j.id)}" class="danger ct-del" title="Delete task">Delete</button>
        </div>
        ${hist ? historyList(j) : ''}
      </div>`;
  }

  function historyList(j) {
    return `<div class="ct-hist">${(j.runs || []).map((r, i) => `
      <details class="ct-run" ${i === 0 && r.status !== 'ok' ? 'open' : ''}>
        <summary>
          ${runDot(r)}
          <span class="ct-run-when">${esc(when(r.start))}</span>
          <span class="ct-run-st ${r.status === 'ok' ? 'ok' : 'bad'}">${esc(r.status)}${r.exit != null && r.status !== 'ok' ? ` · exit ${esc(r.exit)}` : ''}</span>
          <span class="muted">${esc(dur(r.duration))}${r.trigger === 'manual' ? ' · manual' : ''}</span>
        </summary>
        <pre class="ct-out">${r.output ? esc(r.output) : '<span class="muted">(no output)</span>'}</pre>
      </details>`).join('')}</div>`;
  }

  function otherSection() {
    const ct = data.crontab || [];
    const sys = data.system || [];
    const per = (data.periodic || []).filter((p) => p.scripts && p.scripts.length);
    const timers = data.timers || [];
    const total = ct.length + sys.length + per.reduce((a, p) => a + p.scripts.length, 0) + timers.length;
    const row = (e, toggle) => `
      <div class="ct-orow ${e.enabled === false ? 'is-paused' : ''}">
        <div style="min-width:0;flex:1">
          <div class="ct-orow-top"><b>${esc(cap(e.describe))}</b>
            <span class="muted">${e.user ? `· ${esc(e.user)}` : ''}${e.next ? ` · next ${esc(rel(e.next))}` : ''}</span></div>
          <code class="ct-ocmd">${esc(e.command)}</code>
        </div>
        ${toggle ? `<button class="ct-small" data-ct-ctab="${esc(e.id)}" data-on="${e.enabled ? '0' : '1'}">${e.enabled ? 'Pause' : 'Resume'}</button>` : ''}
      </div>`;
    const groups = [];
    if (data.crontab_error) groups.push(`<div class="error">Root crontab: ${esc(data.crontab_error)}</div>`);
    if (ct.length) {
      groups.push(`<div class="ct-ogroup"><div class="ct-ohead">Root crontab <span class="muted">· pausing comments the line out and keeps a backup</span></div>${ct.map((e) => row(e, true)).join('')}</div>`);
    }
    if (sys.length) {
      const bySrc = {};
      sys.forEach((e) => { (bySrc[e.source] = bySrc[e.source] || []).push(e); });
      groups.push(Object.keys(bySrc).map((src) => `<div class="ct-ogroup"><div class="ct-ohead mono">${esc(src)} <span class="muted">· read-only</span></div>${bySrc[src].map((e) => row(e, false)).join('')}</div>`).join(''));
    }
    if (per.length) {
      groups.push(`<div class="ct-ogroup"><div class="ct-ohead">Periodic scripts <span class="muted">· read-only</span></div>${per.map((p) => `
        <div class="ct-orow"><div style="min-width:0;flex:1"><div class="ct-orow-top"><b>${esc(cap(p.period))}</b> <span class="muted mono">${esc(p.dir)}</span></div>
        <div class="bk-chips" style="margin-top:4px">${p.scripts.map((s) => `<span class="bk-chip mono">${esc(s)}</span>`).join('')}</div></div></div>`).join('')}</div>`);
    }
    if (timers.length) {
      groups.push(`<div class="ct-ogroup"><div class="ct-ohead">systemd timers <span class="muted">· read-only</span></div>${timers.map((t) => `
        <div class="ct-orow"><div style="min-width:0;flex:1"><div class="ct-orow-top"><b class="mono">${esc(t.unit.replace(/\.timer$/, ''))}</b>
          <span class="muted">${t.next ? `· next ${esc(rel(t.next))}` : '· not scheduled'}${t.last ? ` · last ${esc(rel(t.last))}` : ''}</span></div>
          <code class="ct-ocmd">runs ${esc(t.activates || '?')}</code></div></div>`).join('')}</div>`);
    }
    return `
      <div class="sys-card ct-other">
        <button class="ct-other-toggle" id="ctOtherToggle" aria-expanded="${showOther}">
          <span><b>Other scheduled jobs on this server</b> <span class="muted">· ${total} found</span></span>
          <span class="ct-chev ${showOther ? 'open' : ''}">›</span>
        </button>
        ${showOther ? (groups.join('') || '<div class="muted" style="padding:8px 0">Nothing else is scheduled.</div>') : ''}
      </div>`;
  }

  function cap(s) {
    s = String(s || '');
    return s.charAt(0).toUpperCase() + s.slice(1);
  }

  // --------------------------------------------------------------------------- Actions

  function findJob(id) {
    return ((data && data.jobs) || []).find((j) => j.id === id);
  }

  function wire() {
    root.querySelector('#ctNew').onclick = () => openEditor(null);
    root.querySelectorAll('[data-ct-preset]').forEach((b) => {
      b.onclick = () => openEditor(null, PRESETS[Number(b.dataset.ctPreset)]);
    });
    root.querySelectorAll('[data-ct-edit]').forEach((b) => {
      b.onclick = () => { const j = findJob(b.dataset.ctEdit); if (j) openEditor(j); };
    });
    root.querySelectorAll('[data-ct-hist]').forEach((b) => {
      b.onclick = () => {
        const id = b.dataset.ctHist;
        if (openHistory.has(id)) openHistory.delete(id); else openHistory.add(id);
        paint();
      };
    });
    root.querySelectorAll('[data-ct-run]').forEach((b) => { b.onclick = () => runNow(b.dataset.ctRun); });
    root.querySelectorAll('[data-ct-toggle]').forEach((b) => {
      b.onclick = async () => {
        const j = findJob(b.dataset.ctToggle);
        if (!j) return;
        b.disabled = true;
        try {
          await api(`api/cron/jobs/${encodeURIComponent(j.id)}`, { method: 'PUT', body: JSON.stringify({ enabled: !j.enabled }) });
          App.toast(j.enabled ? `Paused “${j.name}”` : `Resumed “${j.name}”`);
          await load(true);
        } catch (e) {
          if (!e.cancelled) App.toast(e.message || 'Could not change the task');
          b.disabled = false;
        }
      };
    });
    root.querySelectorAll('[data-ct-del]').forEach((b) => {
      b.onclick = async () => {
        const j = findJob(b.dataset.ctDel);
        if (!j) return;
        const ok = await App.confirmAction('Delete task', `Delete “${j.name}” and its run history? It will no longer run.`, 'Delete', true);
        if (!ok) return;
        try {
          await api(`api/cron/jobs/${encodeURIComponent(j.id)}`, { method: 'DELETE' });
          openHistory.delete(j.id);
          App.toast('Task deleted');
          await load(true);
        } catch (e) {
          if (!e.cancelled) App.toast(e.message || 'Could not delete the task');
        }
      };
    });
    root.querySelectorAll('[data-ct-ctab]').forEach((b) => {
      b.onclick = async () => {
        const on = b.dataset.on === '1';
        if (!on) {
          const ok = await App.confirmAction('Pause crontab line', 'The line is commented out in root’s crontab (a backup of the crontab is saved first). You can resume it here any time.', 'Pause');
          if (!ok) return;
        }
        b.disabled = true;
        try {
          await api('api/cron/crontab', { method: 'POST', body: JSON.stringify({ id: b.dataset.ctCtab, enabled: on }) });
          App.toast(on ? 'Crontab line resumed' : 'Crontab line paused');
          await load(true);
        } catch (e) {
          if (!e.cancelled) App.toast(e.message || 'Could not change the crontab');
          b.disabled = false;
        }
      };
    });
    const ot = root.querySelector('#ctOtherToggle');
    if (ot) ot.onclick = () => { showOther = !showOther; paint(); };
  }

  async function runNow(id) {
    const j = findJob(id);
    if (!j || runningNow.has(id)) return;
    runningNow.add(id);
    paint();
    try {
      const res = await api(`api/cron/jobs/${encodeURIComponent(id)}/run?wait=1`, { method: 'POST', body: '{}' });
      runningNow.delete(id);
      if (res.finished && res.run) {
        const r = res.run;
        App.toast(r.status === 'ok' ? `“${j.name}” finished in ${dur(r.duration)}` : `“${j.name}” ${r.status === 'timeout' ? 'timed out' : `failed (exit ${r.exit})`}`);
        openHistory.add(id);
      } else {
        App.toast(`“${j.name}” is still running - it will show up in History when done.`);
      }
    } catch (e) {
      runningNow.delete(id);
      if (!e.cancelled) App.toast(e.message || 'Could not start the task');
    }
    await load(true);
  }

  // --------------------------------------------------------------------------- Editor

  function openEditor(job, preset) {
    const src = job || preset || {};
    const isNew = !job;
    const timeouts = [[60, '1 minute'], [600, '10 minutes'], [3600, '1 hour'], [10800, '3 hours'], [21600, '6 hours']];
    const curTimeout = Number(src.timeout) || 3600;
    if (!timeouts.some(([v]) => v === curTimeout)) timeouts.push([curTimeout, `${curTimeout} seconds`]);
    const s = App.sheet(`
      <h2>${isNew ? 'New scheduled task' : 'Edit task'}</h2>
      <form id="ctForm" class="ct-form" autocomplete="off">
        <div class="mon-field">
          <label for="ctName">Name</label>
          <input id="ctName" maxlength="60" required value="${esc(src.name || '')}" placeholder="Nightly database dump">
        </div>
        <div class="mon-field">
          <label for="ctSched">When</label>
          <div class="ct-quick">${QUICK.map((q) => `<button type="button" class="ct-chipbtn" data-q="${esc(q.expr)}">${esc(q.label)}</button>`).join('')}</div>
          <input id="ctSched" class="mono" required value="${esc(src.schedule || '0 3 * * *')}" spellcheck="false" autocapitalize="off" placeholder="minute hour day month weekday">
          <div class="ct-preview" id="ctPrev"><span class="muted">…</span></div>
        </div>
        <div class="mon-field">
          <label for="ctCmd">Command <span class="muted">(runs with /bin/sh)</span></label>
          <textarea id="ctCmd" class="mono" rows="3" required spellcheck="false" autocapitalize="off" placeholder="/root/scripts/backup.sh">${esc(src.command || '')}</textarea>
        </div>
        <details class="ct-adv" ${job && (job.user !== 'root' || job.cwd) ? 'open' : ''}>
          <summary>More options</summary>
          <div class="bk-ed-row2">
            <div class="mon-field">
              <label for="ctUser">Run as user</label>
              <input id="ctUser" value="${esc(src.user || 'root')}" spellcheck="false" autocapitalize="off">
            </div>
            <div class="mon-field">
              <label for="ctTimeout">Stop it after</label>
              <select id="ctTimeout">${timeouts.map(([v, l]) => `<option value="${v}" ${v === curTimeout ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select>
            </div>
          </div>
          <div class="mon-field" style="margin-top:8px">
            <label for="ctCwd">Working folder <span class="muted">(optional)</span></label>
            <input id="ctCwd" class="mono" value="${esc(src.cwd || '')}" placeholder="/var/www/app" spellcheck="false" autocapitalize="off">
          </div>
        </details>
        <label class="ct-check"><input type="checkbox" id="ctAlert" ${src.alert === false ? '' : 'checked'}> Alert me when it fails or times out</label>
        <div class="error" id="ctErr"></div>
        <div class="row">
          <button type="button" id="ctCancel">Cancel</button>
          <button type="submit" id="ctSave" class="primary">${isNew ? 'Create task' : 'Save'}</button>
        </div>
      </form>`);

    const q = (sel) => s.querySelector(sel);
    const schedEl = q('#ctSched');
    const prevEl = q('#ctPrev');
    let prevTimer = null;
    let prevSeq = 0;

    const markQuick = () => {
      s.querySelectorAll('[data-q]').forEach((b) => b.classList.toggle('on', b.dataset.q === schedEl.value.trim()));
    };
    const preview = async () => {
      const my = ++prevSeq;
      const expr = schedEl.value.trim();
      markQuick();
      if (!expr) { prevEl.innerHTML = '<span class="muted">Pick a schedule above or type one.</span>'; return; }
      try {
        const p = await api('api/cron/preview', { method: 'POST', body: JSON.stringify({ schedule: expr }) });
        if (my !== prevSeq) return;
        if (!p.ok) {
          prevEl.innerHTML = `<span class="ct-prev-bad">✕ ${esc(p.error)}</span>`;
          return;
        }
        const runs = (p.next || []).slice(0, 3).map((t) => `<span class="ct-next-chip">${esc(when(t))}</span>`).join('');
        prevEl.innerHTML = `<span class="ct-prev-ok">✓ ${esc(cap(p.describe))}</span>${runs ? `<div class="ct-next">${runs}</div>` : ''}`;
      } catch (e) {
        if (!e.cancelled && my === prevSeq) prevEl.innerHTML = `<span class="muted">${esc(e.message || '')}</span>`;
      }
    };
    schedEl.oninput = () => { clearTimeout(prevTimer); prevTimer = setTimeout(preview, 300); };
    s.querySelectorAll('[data-q]').forEach((b) => {
      b.onclick = () => { schedEl.value = b.dataset.q; preview(); };
    });
    preview();
    q('#ctCancel').onclick = () => s.close();
    (isNew && !preset ? q('#ctName') : q('#ctCmd')).focus();

    q('#ctForm').onsubmit = async (e) => {
      e.preventDefault();
      const btn = q('#ctSave');
      const err = q('#ctErr');
      err.textContent = '';
      btn.disabled = true;
      const body = {
        name: q('#ctName').value.trim(),
        schedule: schedEl.value.trim(),
        command: q('#ctCmd').value.trim(),
        user: q('#ctUser').value.trim() || 'root',
        timeout: Number(q('#ctTimeout').value),
        cwd: q('#ctCwd').value.trim(),
        alert: q('#ctAlert').checked,
      };
      try {
        if (isNew) {
          await api('api/cron/jobs', { method: 'POST', body: JSON.stringify(body) });
        } else {
          await api(`api/cron/jobs/${encodeURIComponent(job.id)}`, { method: 'PUT', body: JSON.stringify(body) });
        }
        s.close();
        App.toast(isNew ? 'Task created' : 'Task saved');
        await load(true);
      } catch (ex) {
        if (!ex.cancelled) err.textContent = ex.message || 'Could not save';
        btn.disabled = false;
      }
    };
  }

  // --------------------------------------------------------------------------- Lifecycle

  function stop() {
    clearTimeout(pollTimer);
    pollTimer = null;
  }

  function render(el) {
    if (!el) return;
    stop();
    root = el;
    data = null;
    load(false);
  }

  window.HostTasks = { render, stop };
})();
