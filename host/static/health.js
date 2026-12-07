// Host Site Health UI: Overview, Snapshot, Cleanup, Config Safe Apply, SSL & DNS, Security.
'use strict';

(() => {
  let visible = false;
  let subTab = 'investigate';
  let lastSnapshot = null;
  let duPath = '/';
  let cfgState = { configs: [], systemd_units: [], pm2_apps: [], pm2_available: false };
  let cfgPath = '';
  let cfgContent = '';
  let cfgBackups = [];
  let cfgApplyResult = null;
  let appRestartResult = null;
  let certRenewResult = null;

  const hApi = (path, options) => App.authedApi(path, options);

  function fmtTime(epoch) {
    if (!epoch) return '-';
    return new Date(epoch * 1000).toLocaleString();
  }

  function pillClassForPct(pct) {
    if (pct >= 90) return 'bad';
    if (pct >= 80) return 'warn';
    return 'ok';
  }

  function stopLeavingSubTab(prev, next) {
    if (prev === 'monitor' && next !== 'monitor' && window.HostMonitor && window.HostMonitor.stop) {
      window.HostMonitor.stop();
    }
    if (prev === 'backups' && next !== 'backups' && window.HostBackup && window.HostBackup.stop) {
      window.HostBackup.stop();
    }
    if (prev === 'guard' && next !== 'guard' && window.HostGuard && window.HostGuard.stop) {
      window.HostGuard.stop();
    }
    if (prev === 'tasks' && next !== 'tasks' && window.HostTasks && window.HostTasks.stop) {
      window.HostTasks.stop();
    }
  }

  function switchSubTab(next) {
    stopLeavingSubTab(subTab, next);
    subTab = next;
    $('healthSubTabs').querySelectorAll('button').forEach((b) => {
      b.classList.toggle('on', b.dataset.hsub === next);
    });
    loadCurrent();
  }

  async function loadCurrent() {
    if (!visible) return;
    if (subTab === 'investigate') {
      if (window.HostInvestigate) window.HostInvestigate.render($('healthBody'));
    } else if (subTab === 'monitor') {
      if (window.HostMonitor) window.HostMonitor.render($('healthBody'));
    } else if (subTab === 'backups') {
      if (window.HostBackup) window.HostBackup.render($('healthBody'));
    } else if (subTab === 'guard') {
      if (window.HostGuard) window.HostGuard.render($('healthBody'));
    } else if (subTab === 'tasks') {
      if (window.HostTasks) window.HostTasks.render($('healthBody'));
    } else if (subTab === 'changes') {
      if (window.HostMonitor) await window.HostMonitor.renderChanges($('healthBody'));
    } else if (subTab === 'overview') await loadOverview();
    else if (subTab === 'snapshot') renderSnapshotShell();
    else if (subTab === 'cleanup') await loadCleanupPreview();
    else if (subTab === 'config') await loadConfigTab();
    else if (subTab === 'ssl') await loadSslDns();
    else if (subTab === 'security') await loadSecurity();
  }

  // --------------------------------------------------------------------------- Overview

  async function loadOverview() {
    $('healthBody').innerHTML = '<div class="muted" style="padding:12px">Loading site health overview…</div>';
    try {
      const data = await hApi('api/sys/health/overview');
      renderOverview(data);
    } catch (e) {
      if (!e.cancelled) $('healthBody').innerHTML = `<div class="error" style="padding:12px">${App.esc(e.message)}</div>`;
    }
  }

  function renderOverview(d) {
    const mem = d.memory || {};
    const memCls = pillClassForPct(mem.pct || 0);
    const loops = d.restart_loops || {};
    const flaggedSys = loops.flagged_systemd || [];
    const flaggedPm2 = loops.flagged_pm2 || [];
    const failed = d.failed_units || [];
    const oom = d.oom_events || { total: 0, events: [] };

    const disksHtml = (d.disks || []).map((dk) => {
      const cls = dk.status === 'critical' ? 'bad' : (dk.status === 'warn' ? 'warn' : 'ok');
      return `
        <div class="hl-row" style="display:block">
          <div style="display:flex;justify-content:space-between;gap:8px;align-items:center">
            <span><b>${App.esc(dk.mount)}</b> <span class="muted">(${App.esc(dk.filesystem)})</span></span>
            <span class="pill ${cls}">${dk.pct}% · ${App.fmtBytes(dk.avail_bytes)} free</span>
          </div>
          <div class="hl-bar"><i class="${cls}" style="width:${Math.min(100, dk.pct)}%"></i></div>
          <div class="muted" style="font-size:12px">${App.fmtBytes(dk.used_bytes)} used of ${App.fmtBytes(dk.total_bytes)}</div>
        </div>`;
    }).join('') || '<div class="muted">No filesystems reported.</div>';

    const rssHtml = (d.top_rss || []).map((p) => `
      <div class="hl-row">
        <span class="sys-mono" style="flex:1;min-width:0">PID ${p.pid} · ${App.esc(p.comm)} <span class="muted">(${App.esc(p.user)})</span></span>
        <span class="pill">${App.fmtBytes(p.rss_kb * 1024)} (${p.mem_pct.toFixed(1)}%)</span>
      </div>`).join('') || '<div class="muted">No process data.</div>';

    const oomHtml = oom.events && oom.events.length
      ? oom.events.slice(0, 10).map((ev) => `
        <div class="hl-row" style="display:block">
          <div><span class="pill bad">${App.esc(ev.process)}</span> <span class="muted">${App.esc(ev.time)} · ${App.esc(ev.unit)}</span></div>
          <div class="sys-mono" style="margin-top:3px">${App.esc(ev.line)}</div>
        </div>`).join('')
      : '<div class="muted">No OOM killer events in the last 7 days.</div>';

    const sysLoopsHtml = (loops.systemd || []).slice(0, 12).map((u) => `
      <div class="hl-row">
        <span class="sys-mono" style="flex:1;min-width:0">${App.esc(u.unit)} <span class="muted">(${App.esc(u.active)}/${App.esc(u.sub_state)})</span></span>
        <span class="pill ${u.looping ? 'bad' : ''}">1h: ${u.restarts_1h} · total: ${u.n_restarts}</span>
      </div>`).join('') || '<div class="muted">No systemd service restarts recorded.</div>';

    const pm2Html = loops.pm2_available
      ? ((loops.pm2 || []).map((a) => `
        <div class="hl-row">
          <span style="flex:1;min-width:0"><b>${App.esc(a.name)}</b> <span class="muted">(${App.esc(a.status)})</span></span>
          <span class="pill ${a.looping ? 'bad' : (a.status === 'online' ? 'ok' : 'warn')}">restarts: ${a.restarts} · unstable: ${a.unstable_restarts}</span>
        </div>`).join('') || '<div class="muted">No PM2 apps.</div>')
      : '<div class="muted">PM2 not installed.</div>';

    const failedHtml = failed.length
      ? failed.map((u) => `
        <div class="hl-row">
          <span class="sys-mono">${App.esc(u.name)}</span>
          <span class="pill bad">${App.esc(u.sub_state || 'failed')}</span>
        </div>`).join('')
      : '<div class="muted">No failed systemd units.</div>';

    $('healthBody').innerHTML = `
      <div class="hl-grid">
        <div class="sys-card">
          <div class="sys-head">
            <div><div class="sys-title">${App.esc(d.hostname)}</div><div class="sys-sub">${App.esc(d.os)}</div></div>
            <span class="pill">${d.cpu_count} vCPU</span>
          </div>
          <div class="sys-sub" style="margin-top:6px">Uptime: <b>${(d.uptime_seconds / 3600).toFixed(1)} h</b> · Load: <b>${App.esc((d.loadavg || []).join(', '))}</b></div>
        </div>
        <div class="sys-card">
          <div class="sys-head">
            <div class="sys-title">Memory &amp; Swap</div>
            <span class="pill ${memCls}">${mem.pct || 0}% RAM</span>
          </div>
          <div class="hl-bar"><i class="${memCls}" style="width:${Math.min(100, mem.pct || 0)}%"></i></div>
          <div class="sys-sub">${App.fmtBytes(mem.used_bytes || 0)} used / ${App.fmtBytes(mem.total_bytes || 0)} (${App.fmtBytes(mem.available_bytes || 0)} avail)</div>
          <div class="sys-sub">Swap: ${App.fmtBytes(mem.swap_used_bytes || 0)} / ${App.fmtBytes(mem.swap_total_bytes || 0)}</div>
        </div>
      </div>

      <div class="sys-card">
        <div class="sys-head">
          <div class="sys-title">Disk Usage (warn 80% · critical 90%)</div>
          <button id="hlDuOpenBtn">Biggest Folders</button>
        </div>
        <div style="margin-top:6px">${disksHtml}</div>
      </div>

      <div class="hl-grid">
        <div class="sys-card">
          <div class="sys-head">
            <div class="sys-title">Restart Loops</div>
            <span class="pill ${(flaggedSys.length + flaggedPm2.length) ? 'bad' : 'ok'}">${flaggedSys.length + flaggedPm2.length} flagged</span>
          </div>
          <div class="muted" style="margin-top:6px;font-size:12px">Systemd (flagged &ge;3 restarts in 1h)</div>
          ${sysLoopsHtml}
          <div class="muted" style="margin-top:8px;font-size:12px">PM2 apps</div>
          ${pm2Html}
        </div>
        <div class="sys-card">
          <div class="sys-head">
            <div class="sys-title">Failed Units &amp; OOM Events (7d)</div>
            <span class="pill ${(failed.length || oom.total) ? 'warn' : 'ok'}">${failed.length} failed · ${oom.total} OOM</span>
          </div>
          <div class="muted" style="margin-top:6px;font-size:12px">Failed systemd units</div>
          ${failedHtml}
          <div class="muted" style="margin-top:8px;font-size:12px">Kernel OOM events (last 7d)</div>
          ${oomHtml}
        </div>
      </div>

      <div class="sys-card">
        <div class="sys-title">Top 10 Processes by RAM (RSS)</div>
        <div style="margin-top:6px">${rssHtml}</div>
      </div>`;

    $('hlDuOpenBtn').onclick = () => openBiggestFoldersSheet(duPath);
  }

  async function openBiggestFoldersSheet(startPath) {
    const s = App.sheet(`
      <h2>Biggest Folders (one filesystem)</h2>
      <form id="duForm" class="hl-form">
        <input id="duPathIn" value="${App.esc(startPath || '/')}" style="flex:1" placeholder="/">
        <button type="submit" class="primary">Scan</button>
        <button type="button" id="duRefreshBtn">Force Refresh</button>
      </form>
      <div class="muted" style="margin-top:6px;font-size:12px">Runs du -x --max-depth=1 under nice 15 &amp; ionice -c3 (cached 5 min).</div>
      <div id="duOut" style="margin-top:10px;overflow:auto;flex:1"><div class="muted">Scanning…</div></div>
      <div class="row"><button id="duClose">Close</button></div>
    `, true);
    s.querySelector('#duClose').onclick = () => s.close();

    async function runDu(path, refresh) {
      duPath = path || '/';
      const out = s.querySelector('#duOut');
      out.innerHTML = '<div class="muted">Scanning (may take up to 60s on large folders)…</div>';
      try {
        const res = await hApi(`api/sys/health/du?path=${encodeURIComponent(duPath)}&refresh=${refresh ? '1' : '0'}`);
        const rows = (res.entries || []).map((e) => `
          <div class="hl-row">
            <a href="#" data-du="${App.esc(e.path)}" style="color:#8fb6ff;text-decoration:none;word-break:break-all;flex:1">${App.esc(e.path)}</a>
            <span class="pill">${App.fmtBytes(e.bytes)} (${e.pct}%)</span>
          </div>`).join('') || '<div class="muted">No subfolders found.</div>';
        out.innerHTML = `
          <div class="muted" style="margin-bottom:6px">Total: <b>${App.fmtBytes(res.total_bytes || 0)}</b> · ${res.cached ? 'cached' : 'fresh scan'}</div>
          ${rows}`;
        out.querySelectorAll('[data-du]').forEach((a) => {
          a.onclick = (ev) => {
            ev.preventDefault();
            s.querySelector('#duPathIn').value = a.dataset.du;
            runDu(a.dataset.du, false);
          };
        });
      } catch (e) {
        if (!e.cancelled) out.innerHTML = `<div class="error">${App.esc(e.message)}</div>`;
      }
    }
    s.querySelector('#duForm').onsubmit = (e) => {
      e.preventDefault();
      runDu(s.querySelector('#duPathIn').value.trim() || '/', false);
    };
    s.querySelector('#duRefreshBtn').onclick = () => runDu(s.querySelector('#duPathIn').value.trim() || '/', true);
    runDu(duPath, false);
  }

  // --------------------------------------------------------------------------- Snapshot

  function renderSnapshotShell() {
    $('healthBody').innerHTML = `
      <div class="sys-card">
        <div class="sys-head">
          <div>
            <div class="sys-title">Diagnostic Snapshot</div>
            <div class="sys-sub">Captures system, processes, failed units, restart loops, OOMs, PM2, Docker, nginx -t, and redacted logs (&lt;10s).</div>
          </div>
        </div>
        <form id="snapForm" class="hl-form">
          <input id="snapUnitIn" value="${App.esc(lastSnapshot?.unit_requested || '')}" placeholder="Optional unit for 50 log lines (e.g. nginx.service)" style="flex:1;min-width:180px">
          <button type="submit" class="primary" id="snapRunBtn">Take Snapshot</button>
          <button type="button" id="snapCopyBtn" ${lastSnapshot ? '' : 'disabled'}>Copy report</button>
        </form>
      </div>
      <div id="snapOut"></div>`;

    $('snapForm').onsubmit = async (e) => {
      e.preventDefault();
      const unit = $('snapUnitIn').value.trim();
      const btn = $('snapRunBtn');
      btn.disabled = true;
      $('snapOut').innerHTML = '<div class="muted" style="padding:12px">Collecting diagnostic snapshot…</div>';
      try {
        const q = unit ? `?unit=${encodeURIComponent(unit)}` : '';
        lastSnapshot = await hApi(`api/sys/health/snapshot${q}`);
        $('snapCopyBtn').disabled = false;
        renderSnapshotResult(lastSnapshot);
      } catch (ex) {
        if (!ex.cancelled) $('snapOut').innerHTML = `<div class="error" style="padding:12px">${App.esc(ex.message)}</div>`;
      } finally {
        btn.disabled = false;
      }
    };
    $('snapCopyBtn').onclick = async () => {
      if (!lastSnapshot || !lastSnapshot.report_text) return;
      try {
        await navigator.clipboard.writeText(lastSnapshot.report_text);
        App.toast('Snapshot report copied');
      } catch (e) {
        App.toast('Clipboard unavailable; select text below');
      }
    };
    if (lastSnapshot) renderSnapshotResult(lastSnapshot);
  }

  function renderSnapshotResult(r) {
    const nt = r.nginx_test || {};
    $('snapOut').innerHTML = `
      <div class="sys-card">
        <div class="sys-head">
          <div class="sys-title">${App.esc(r.hostname)} · ${App.esc(r.generated_at)}</div>
          <span class="pill ok">${r.duration_s}s</span>
        </div>
        <div class="sys-pills" style="margin-top:6px">
          <span class="pill ${nt.ok ? 'ok' : 'bad'}">nginx -t: ${nt.ok ? 'OK' : 'FAILED'}</span>
          <span class="pill ${(r.failed_units || []).length ? 'bad' : 'ok'}">Failed units: ${(r.failed_units || []).length}</span>
          <span class="pill ${(r.docker_not_running || []).length ? 'warn' : 'ok'}">Stopped Docker: ${(r.docker_not_running || []).length}</span>
          <span class="pill ${(r.oom_events?.total || 0) ? 'warn' : 'ok'}">OOM 7d: ${r.oom_events?.total || 0}</span>
        </div>
        <pre class="hl-pre" style="max-height:460px;margin-top:10px">${App.esc(r.report_text || '')}</pre>
      </div>`;
  }

  // --------------------------------------------------------------------------- Cleanup

  async function loadCleanupPreview(journalSize = '500M') {
    $('healthBody').innerHTML = '<div class="muted" style="padding:12px">Scanning cleanup targets (dry run)…</div>';
    try {
      const data = await hApi(`api/sys/health/cleanup/preview?journal_size=${encodeURIComponent(journalSize)}`);
      renderCleanup(data);
    } catch (e) {
      if (!e.cancelled) $('healthBody').innerHTML = `<div class="error" style="padding:12px">${App.esc(e.message)}</div>`;
    }
  }

  function renderCleanup(d, runRes = null) {
    const rot = d.rotated_logs || {};
    const jrn = d.journal || {};
    const apt = d.apt_cache || {};
    const doc = d.docker_cache || {};
    const uncov = d.logrotate_uncovered || [];

    const rotList = (rot.files || []).slice(0, 25).map((f) =>
      `<div class="hl-row"><span class="sys-mono" style="flex:1">${App.esc(f.path)}</span><span class="pill">${App.fmtBytes(f.size)}</span></div>`
    ).join('') || '<div class="muted">No rotated log files found.</div>';

    const uncovHtml = uncov.length
      ? uncov.map((u) => `<div class="hl-row"><span class="sys-mono" style="flex:1">${App.esc(u.path)}</span><span class="pill bad">${App.fmtBytes(u.size)}</span></div>`).join('')
      : '<div class="muted">No uncovered app logs &ge; 100 MB found.</div>';

    const runBanner = runRes
      ? `<div class="sys-card"><div class="sys-title">Cleanup Completed</div><pre class="hl-pre">${App.esc(JSON.stringify(runRes.results, null, 2))}</pre></div>`
      : '';

    $('healthBody').innerHTML = `
      ${runBanner}
      <div class="sys-card">
        <div class="sys-title">Dry-Run Cleanup Preview</div>
        <div class="warn-box">Nothing is deleted until you confirm. Docker cleanup prunes build cache and dangling images only (never volumes, in-use images, or workspace-* containers). Clearing the build cache makes the next desktop image rebuild download everything again (about 1.5 GB).</div>
        <label class="hl-row" style="cursor:pointer">
          <span><input type="checkbox" class="cl-cat" value="rotated_logs" checked style="width:auto;margin-right:6px"><b>Rotated logs</b> (${App.esc(rot.root || '/var/log')}: *.gz, *.1, *.old · ${rot.count || 0} files)</span>
          <span class="pill">${App.fmtBytes(rot.total_bytes || 0)}</span>
        </label>
        <label class="hl-row" style="cursor:pointer">
          <span><input type="checkbox" class="cl-cat" value="journal" style="width:auto;margin-right:6px"><b>Systemd journal vacuum</b> (current: ${App.fmtBytes(jrn.current_bytes || 0)})</span>
          <span class="hl-form" style="margin:0">
            <input id="clJrnSize" value="${App.esc(jrn.target_size || '500M')}" style="width:76px;padding:4px 7px">
            <span class="pill">~${App.fmtBytes(jrn.reclaimable_bytes || 0)}</span>
          </span>
        </label>
        <label class="hl-row" style="cursor:pointer">
          <span><input type="checkbox" class="cl-cat" value="apt_cache" style="width:auto;margin-right:6px"><b>APT package cache</b> (apt-get clean · ${apt.count || 0} files)</span>
          <span class="pill">${App.fmtBytes(apt.total_bytes || 0)}</span>
        </label>
        <label class="hl-row" style="cursor:pointer">
          <span><input type="checkbox" class="cl-cat" value="docker_cache" ${doc.available ? '' : 'disabled'} style="width:auto;margin-right:6px"><b>Docker build cache &amp; dangling images</b> (${doc.dangling_images_count || 0} dangling)</span>
          <span class="pill">${doc.available ? App.fmtBytes(doc.total_bytes || 0) : 'n/a'}</span>
        </label>
        <div class="row" style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap">
          <button id="clRescanBtn">Rescan Dry Run</button>
          <button id="clRunBtn" class="danger">Clean Selected…</button>
        </div>
      </div>

      <div class="sys-card">
        <div class="sys-head">
          <div class="sys-title">Logrotate Check (&ge; 100 MB uncovered logs)</div>
          <span class="pill ${uncov.length ? 'warn' : 'ok'}">${uncov.length}</span>
        </div>
        <div style="margin-top:6px">${uncovHtml}</div>
      </div>

      <div class="sys-card">
        <div class="sys-title">Sample Rotated Logs (${rot.count || 0} total)</div>
        <div style="margin-top:6px">${rotList}</div>
      </div>`;

    $('clRescanBtn').onclick = () => loadCleanupPreview(($('clJrnSize')?.value || '500M').trim().toUpperCase());
    $('clRunBtn').onclick = async () => {
      const cats = Array.from(document.querySelectorAll('.cl-cat:checked')).map((el) => el.value);
      if (!cats.length) { App.toast('Select at least one category.'); return; }
      const jSize = ($('clJrnSize')?.value || '500M').trim().toUpperCase();
      const ok = await App.confirmAction(
        'Confirm cleanup',
        `Delete selected items (${cats.join(', ')})? This cannot be undone.`,
        'Clean Selected',
        true
      );
      if (!ok) return;
      try {
        const res = await hApi(`api/sys/health/cleanup/run?categories=${encodeURIComponent(cats.join(','))}`, {
          method: 'POST',
          body: JSON.stringify({ categories: cats, journal_size: jSize, confirm: true }),
        });
        App.toast('Cleanup finished');
        const nextPreview = await hApi(`api/sys/health/cleanup/preview?journal_size=${encodeURIComponent(jSize)}`);
        renderCleanup(nextPreview, res);
      } catch (e) {
        if (!e.cancelled) App.toast(e.message);
      }
    };
  }

  // --------------------------------------------------------------------------- Config & App Restart

  async function loadConfigTab() {
    $('healthBody').innerHTML = '<div class="muted" style="padding:12px">Loading config &amp; app restart tools…</div>';
    try {
      cfgState = await hApi('api/sys/health/configs');
      if (!cfgPath && cfgState.configs && cfgState.configs.length) {
        cfgPath = cfgState.configs[0].path;
      }
      if (cfgPath && !cfgContent) {
        await fetchConfigContentAndBackups(cfgPath);
      }
      renderConfigTab();
    } catch (e) {
      if (!e.cancelled) $('healthBody').innerHTML = `<div class="error" style="padding:12px">${App.esc(e.message)}</div>`;
    }
  }

  async function fetchConfigContentAndBackups(path) {
    const [rd, bk] = await Promise.all([
      hApi(`api/fs/read?path=${encodeURIComponent(path)}`).catch(() => ({ content: '' })),
      hApi(`api/sys/health/config/backups?path=${encodeURIComponent(path)}`).catch(() => ({ backups: [] })),
    ]);
    cfgContent = rd.content || '';
    cfgBackups = bk.backups || [];
  }

  function renderConfigTab() {
    const cfgOpts = (cfgState.configs || []).map((c) =>
      `<option value="${App.esc(c.path)}" ${c.path === cfgPath ? 'selected' : ''}>${App.esc(c.path)} (${c.backup_count} backups)</option>`
    ).join('');
    const selectedCfg = (cfgState.configs || []).find((c) => c.path === cfgPath);
    const defaultHost = selectedCfg?.host_hint || '';

    const unitOpts = (cfgState.systemd_units || []).map((u) =>
      `<option value="${App.esc(u.name)}">${App.esc(u.name)} (${App.esc(u.state)})${u.protected ? ' [protected]' : ''}</option>`
    ).join('');
    const pm2Opts = (cfgState.pm2_apps || []).map((a) =>
      `<option value="${App.esc(a.name)}">${App.esc(a.name)} (${App.esc(a.status)})${a.protected ? ' [protected]' : ''}</option>`
    ).join('');

    const bakHtml = cfgBackups.length
      ? cfgBackups.map((b) => `
        <div class="hl-row">
          <div style="flex:1;min-width:0">
            <div class="sys-mono">${App.esc(b.id)}</div>
            <div class="muted" style="font-size:12px">${App.esc(fmtTime(b.created))} · ${App.fmtBytes(b.size || 0)}</div>
          </div>
          <button data-restore="${App.esc(b.id)}">Restore</button>
        </div>`).join('')
      : '<div class="muted">No backups yet for this file. Applying a change creates one automatically (keeps last 20).</div>';

    const applyStepsHtml = cfgApplyResult ? `
      <div class="sys-card" style="border-color:${cfgApplyResult.ok ? 'var(--ok)' : 'var(--bad)'}">
        <div class="sys-head">
          <div class="sys-title">${cfgApplyResult.ok ? 'Config Applied Successfully' : (cfgApplyResult.rolled_back ? 'Failed &amp; Automatically Rolled Back' : 'Config Apply Failed')}</div>
          <span class="pill ${cfgApplyResult.ok ? 'ok' : 'bad'}">${cfgApplyResult.ok ? 'OK' : App.esc(cfgApplyResult.failed_step || 'error')}</span>
        </div>
        ${cfgApplyResult.error ? `<div class="error" style="margin-top:4px">${App.esc(cfgApplyResult.error)}</div>` : ''}
        <div style="margin-top:6px">
          ${(cfgApplyResult.steps || []).map((st) => `
            <div class="hl-row">
              <span><span class="pill ${st.ok ? 'ok' : 'bad'}">${st.ok ? 'PASS' : 'FAIL'}</span> <b>${App.esc(st.step)}</b></span>
              <span class="sys-mono">${App.esc(st.detail || '')}</span>
            </div>`).join('')}
        </div>
      </div>` : '';

    const restartOutHtml = appRestartResult ? `
      <div class="sys-card" style="border-color:${appRestartResult.ok ? 'var(--ok)' : 'var(--bad)'}">
        <div class="sys-head">
          <div class="sys-title">${App.esc(appRestartResult.target)}: ${appRestartResult.ok ? 'Healthy' : 'Unhealthy / Failed'}</div>
          <span class="pill ${appRestartResult.ok ? 'ok' : 'bad'}">${appRestartResult.elapsed_s}s</span>
        </div>
        <div class="sys-sub" style="margin-top:4px">${App.esc(appRestartResult.ok ? (appRestartResult.health || 'active') : (appRestartResult.error || 'failed'))}</div>
        ${(appRestartResult.log_lines && appRestartResult.log_lines.length)
          ? `<pre class="hl-pre">${App.esc(appRestartResult.log_lines.join('\n'))}</pre>` : ''}
      </div>` : '';

    $('healthBody').innerHTML = `
      ${applyStepsHtml}
      <div class="sys-card">
        <div class="sys-title">Safe Nginx Config Apply (Backup &rarr; nginx -t &rarr; Reload &rarr; Health Check)</div>
        <div class="hl-form">
          <select id="cfgPick" style="flex:1;min-width:180px">${cfgOpts || '<option value="">(no nginx configs found)</option>'}</select>
          <button id="cfgLoadBtn">Load</button>
        </div>
        <div class="hl-form">
          <input id="cfgPathIn" value="${App.esc(cfgPath)}" placeholder="/etc/nginx/sites-enabled/..." style="flex:1">
        </div>
        <textarea id="cfgEditor" class="hl-textarea" spellcheck="false"></textarea>
        <div class="hl-form">
          <input id="cfgLocalUrl" value="http://127.0.0.1/" placeholder="Local health URL" style="flex:1;min-width:160px">
          <input id="cfgHostHdr" value="${App.esc(defaultHost)}" placeholder="Host header (optional)" style="flex:1;min-width:140px">
          <input id="cfgPubUrl" value="" placeholder="Public URL (optional)" style="flex:1;min-width:160px">
        </div>
        <div class="row" style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap">
          <button id="cfgApplyBtn" class="primary">Apply Safely</button>
        </div>
      </div>

      <div class="sys-card">
        <div class="sys-title">Recent Backups for ${App.esc(cfgPath || '(none)')}</div>
        <div style="margin-top:6px">${bakHtml}</div>
      </div>

      ${restartOutHtml}
      <div class="sys-card">
        <div class="sys-title">App Restart &amp; Health Verify</div>
        <form id="arForm" class="hl-form">
          <select id="arKind">
            <option value="systemd">Systemd Unit</option>
            ${cfgState.pm2_available ? '<option value="pm2">PM2 App</option>' : ''}
          </select>
          <input id="arTarget" list="arTargets" placeholder="Unit or PM2 app name" style="flex:1;min-width:160px">
          <datalist id="arTargets">${unitOpts}</datalist>
          <input id="arUrl" placeholder="Optional health URL (e.g. http://127.0.0.1:3001/)" style="flex:1;min-width:180px">
          <input id="arWait" type="number" min="1" max="60" value="15" style="width:72px" title="Wait seconds">
          <button type="submit" class="primary">Restart &amp; Check</button>
        </form>
      </div>`;

    $('cfgEditor').value = cfgContent;
    $('cfgPick').onchange = async () => {
      cfgPath = $('cfgPick').value;
      $('cfgPathIn').value = cfgPath;
      await fetchConfigContentAndBackups(cfgPath);
      renderConfigTab();
    };
    $('cfgLoadBtn').onclick = async () => {
      cfgPath = $('cfgPathIn').value.trim();
      if (!cfgPath) return;
      await fetchConfigContentAndBackups(cfgPath);
      renderConfigTab();
    };
    $('cfgApplyBtn').onclick = async () => {
      cfgPath = $('cfgPathIn').value.trim();
      cfgContent = $('cfgEditor').value;
      if (!cfgPath) { App.toast('Enter config path'); return; }
      const ok = await App.confirmAction('Apply config safely', `Save backup, run nginx -t, reload nginx, and verify health for ${cfgPath}?`, 'Apply Safely');
      if (!ok) return;
      $('cfgApplyBtn').disabled = true;
      try {
        cfgApplyResult = await hApi(`api/sys/health/config/apply?path=${encodeURIComponent(cfgPath)}`, {
          method: 'POST',
          body: JSON.stringify({
            path: cfgPath,
            content: cfgContent,
            local_url: $('cfgLocalUrl').value.trim() || 'http://127.0.0.1/',
            host_header: $('cfgHostHdr').value.trim(),
            public_url: $('cfgPubUrl').value.trim(),
          }),
        });
        await fetchConfigContentAndBackups(cfgPath);
        renderConfigTab();
      } catch (e) {
        if (!e.cancelled) App.toast(e.message);
      } finally {
        if ($('cfgApplyBtn')) $('cfgApplyBtn').disabled = false;
      }
    };

    document.querySelectorAll('[data-restore]').forEach((btn) => {
      btn.onclick = async () => {
        const bid = btn.dataset.restore;
        const ok = await App.confirmAction('Restore backup', `Restore ${bid} onto ${cfgPath} through nginx -t, reload, and health check?`, 'Restore', true);
        if (!ok) return;
        try {
          cfgApplyResult = await hApi(`api/sys/health/config/restore?path=${encodeURIComponent(cfgPath)}`, {
            method: 'POST',
            body: JSON.stringify({
              path: cfgPath,
              backup_id: bid,
              local_url: $('cfgLocalUrl').value.trim() || 'http://127.0.0.1/',
              host_header: $('cfgHostHdr').value.trim(),
              public_url: $('cfgPubUrl').value.trim(),
            }),
          });
          await fetchConfigContentAndBackups(cfgPath);
          renderConfigTab();
        } catch (e) {
          if (!e.cancelled) App.toast(e.message);
        }
      };
    });

    $('arKind').onchange = () => {
      $('arTargets').innerHTML = $('arKind').value === 'pm2' ? pm2Opts : unitOpts;
      $('arTarget').value = '';
    };
    $('arForm').onsubmit = async (e) => {
      e.preventDefault();
      const kind = $('arKind').value;
      const target = $('arTarget').value;
      const healthUrl = $('arUrl').value.trim();
      const waitSec = parseInt($('arWait').value || '15', 10) || 15;
      if (!target) return;

      async function sendRestart(confirmVal) {
        appRestartResult = await hApi(`api/sys/health/app-restart?target=${encodeURIComponent(target)}`, {
          method: 'POST',
          body: JSON.stringify({ kind, target, health_url: healthUrl, wait_seconds: waitSec, confirm: confirmVal }),
        });
        renderConfigTab();
      }

      try {
        await sendRestart('');
      } catch (ex) {
        if (ex.code === 'confirm_required') {
          const typed = await App.confirmTyped('Confirm protected restart', ex.message, target, 'Restart');
          if (typed !== null) {
            try { await sendRestart(typed); } catch (ex2) { if (!ex2.cancelled) App.toast(ex2.message); }
          }
        } else if (!ex.cancelled) {
          App.toast(ex.message);
        }
      }
    };
  }

  // --------------------------------------------------------------------------- SSL, DNS & Firewall

  async function loadSslDns() {
    $('healthBody').innerHTML = '<div class="muted" style="padding:12px">Checking SSL certificates, DNS, and firewall…</div>';
    try {
      const data = await hApi('api/sys/health/ssl-dns');
      renderSslDns(data);
    } catch (e) {
      if (!e.cancelled) $('healthBody').innerHTML = `<div class="error" style="padding:12px">${App.esc(e.message)}</div>`;
    }
  }

  function renderSslDns(d) {
    const fw = d.firewall || {};
    const ports = fw.ports || {};
    const portPills = ['22', '80', '443'].map((p) => {
      if (!(p in ports)) return '';
      return `<span class="pill ${ports[p] ? 'ok' : 'bad'}">Port ${p}: ${ports[p] ? 'allowed' : 'blocked'}</span>`;
    }).join('');

    const renewBox = certRenewResult ? `
      <div class="sys-card" style="border-color:${certRenewResult.ok ? 'var(--ok)' : 'var(--bad)'}">
        <div class="sys-head">
          <div class="sys-title">Certbot ${certRenewResult.dry_run ? 'Dry-Run' : 'Live Renew'}: ${App.esc(certRenewResult.cert_name)}</div>
          <span class="pill ${certRenewResult.ok ? 'ok' : 'bad'}">${certRenewResult.ok ? 'OK' : 'FAILED'}</span>
        </div>
        <pre class="hl-pre">${App.esc(certRenewResult.output || '')}</pre>
      </div>` : '';

    const domsHtml = (d.domains || []).map((item) => {
      const c = item.cert || {};
      const dns = item.dns || {};
      const dnsCls = dns.status === 'ok' ? 'ok' : (dns.status === 'not_found' ? 'bad' : 'warn');
      const certCls = !c.present ? 'bad' : (c.warn ? 'bad' : 'ok');
      const daysTxt = c.present && c.days_left !== null ? `${c.days_left}d left` : 'no cert';
      const cname = c.cert_name || '';
      return `
        <div class="sys-card">
          <div class="sys-head">
            <div>
              <div class="sys-title">${App.esc(item.domain)}</div>
              <div class="sys-mono">${App.esc(c.cert_path || c.error || '')}</div>
            </div>
            <div class="sys-pills">
              <span class="pill ${certCls}">${App.esc(daysTxt)}</span>
              <span class="pill ${dnsCls}">DNS: ${App.esc(dns.status || '-')}</span>
            </div>
          </div>
          <div class="sys-sub" style="margin-top:6px">
            ${c.present ? `Expires: <b>${App.esc(c.expires_at)}</b> · Issuer: ${App.esc(c.issuer)}` : App.esc(c.error || '')}
          </div>
          <div class="sys-mono" style="margin-top:4px">
            A: ${App.esc((dns.a || []).join(', ') || '-')} · AAAA: ${App.esc((dns.aaaa || []).join(', ') || '-')}
          </div>
          ${cname ? `
            <div class="sys-acts">
              <button data-dry="${App.esc(cname)}">Dry-run Renew (${App.esc(cname)})</button>
              <button data-renew="${App.esc(cname)}" class="danger">Live Renew…</button>
            </div>` : ''}
        </div>`;
    }).join('') || '<div class="muted">No server_name entries found in nginx sites.</div>';

    $('healthBody').innerHTML = `
      ${renewBox}
      <div class="sys-card">
        <div class="sys-head">
          <div class="sys-title">Server Public IPs &amp; Firewall (${App.esc(fw.backend || '-')})</div>
          <span class="pill ${fw.active ? 'ok' : 'warn'}">${fw.active ? 'active' : 'inactive'}</span>
        </div>
        <div class="sys-mono" style="margin-top:4px">Public IPs: ${App.esc((d.public_ips || []).join(', ') || 'none detected')}</div>
        <div class="sys-pills" style="margin-top:6px">${portPills}</div>
        ${(fw.rules && fw.rules.length) ? `<pre class="hl-pre">${App.esc(fw.rules.join('\n'))}</pre>` : ''}
      </div>
      <div class="warn-box">Certbot renewal may reload nginx automatically through its deploy hook. Always run a dry-run first.</div>
      ${domsHtml}`;

    document.querySelectorAll('[data-dry]').forEach((b) => {
      b.onclick = async () => {
        const cn = b.dataset.dry;
        b.disabled = true;
        try {
          certRenewResult = await hApi(`api/sys/health/cert/renew?dry_run=1&cert_name=${encodeURIComponent(cn)}`, {
            method: 'POST',
            body: JSON.stringify({ cert_name: cn, dry_run: true }),
          });
          renderSslDns(d);
        } catch (e) {
          if (!e.cancelled) App.toast(e.message);
        } finally {
          b.disabled = false;
        }
      };
    });

    document.querySelectorAll('[data-renew]').forEach((b) => {
      b.onclick = async () => {
        const cn = b.dataset.renew;
        const typed = await App.confirmTyped(
          'Confirm live certificate renew',
          `This runs certbot renew --cert-name ${cn} and may reload nginx via its deploy hook.`,
          cn,
          'Renew Live'
        );
        if (typed === null) return;
        try {
          certRenewResult = await hApi(`api/sys/health/cert/renew?dry_run=0&cert_name=${encodeURIComponent(cn)}`, {
            method: 'POST',
            body: JSON.stringify({ cert_name: cn, dry_run: false, confirm: typed }),
          });
          await loadSslDns();
        } catch (e) {
          if (!e.cancelled) App.toast(e.message);
        }
      };
    });
  }

  // --------------------------------------------------------------------------- Security

  async function loadSecurity() {
    $('healthBody').innerHTML = '<div class="muted" style="padding:12px">Loading SSH failed logins, firewall blocks, and updates…</div>';
    try {
      const data = await hApi('api/sys/health/security');
      renderSecurity(data);
    } catch (e) {
      if (!e.cancelled) $('healthBody').innerHTML = `<div class="error" style="padding:12px">${App.esc(e.message)}</div>`;
    }
  }

  function renderSecurity(d) {
    const ssh = d.ssh_failed || { total_count: 0, top_ips: [] };
    const blocked = d.blocked_ips || [];
    const upd = d.updates || { total_count: 0, security_count: 0, updates: [] };

    const topIpsHtml = (ssh.top_ips || []).map((item) => `
      <div class="hl-row">
        <span class="sys-mono" style="flex:1">${App.esc(item.ip)}</span>
        <span class="pill warn">${item.count} tries</span>
        <button data-block="${App.esc(item.ip)}" class="danger" style="padding:4px 8px;font-size:12px">Block</button>
      </div>`).join('') || '<div class="muted">No failed SSH logins in the last 24h.</div>';

    const blockedHtml = blocked.length
      ? blocked.map((b) => `
        <div class="hl-row">
          <div style="flex:1;min-width:0">
            <div class="sys-mono">${App.esc(b.ip)}</div>
            <div class="muted" style="font-size:12px">${App.esc(fmtTime(b.created))}</div>
          </div>
          <button data-unblock="${App.esc(b.ip)}" style="padding:5px 9px;font-size:12px">Unblock</button>
        </div>`).join('')
      : '<div class="muted">No IPs blocked from this app yet.</div>';

    const updRows = (upd.updates || []).slice(0, 60).map((u) => `
      <div class="hl-row">
        <span class="sys-mono" style="flex:1">${App.esc(u.package)} <span class="muted">${App.esc(u.new_version)}</span></span>
        ${u.security ? '<span class="pill bad">security</span>' : '<span class="pill">update</span>'}
      </div>`).join('') || '<div class="muted">All cached packages are up to date.</div>';

    $('healthBody').innerHTML = `
      <div class="sys-card">
        <div class="sys-head">
          <div class="sys-title">Failed SSH Logins (last 24h)</div>
          <span class="pill ${ssh.total_count > 20 ? 'warn' : 'ok'}">${ssh.total_count} total</span>
        </div>
        <div class="muted" style="margin-top:4px;font-size:12px">Your current IP (${App.esc(d.client_ip || 'unknown')}), private ranges, server IPs, and hub domain IPs can never be blocked.</div>
        <div style="margin-top:8px">${topIpsHtml}</div>
        <form id="secBlockForm" class="hl-form" style="margin-top:10px">
          <input id="secBlockIn" placeholder="IPv4 or IPv6 to block…" style="flex:1">
          <button type="submit" class="danger">Block IP…</button>
        </form>
      </div>

      <div class="sys-card">
        <div class="sys-head">
          <div class="sys-title">App-Blocked IPs</div>
          <span class="pill">${blocked.length}</span>
        </div>
        <div style="margin-top:6px">${blockedHtml}</div>
      </div>

      <div class="sys-card">
        <div class="sys-head">
          <div class="sys-title">Pending Updates (cached apt list)</div>
          <div class="sys-pills">
            <span class="pill ${upd.security_count ? 'bad' : 'ok'}">${upd.security_count} security</span>
            <span class="pill">${upd.total_count} total</span>
          </div>
        </div>
        <div style="margin-top:6px">${updRows}</div>
      </div>`;

    async function blockIpFlow(ip) {
      const clean = (ip || '').trim();
      if (!clean) return;
      const typed = await App.confirmTyped(
        'Block IP in firewall',
        `Run ufw deny from ${clean}? Type the exact IP to confirm.`,
        clean,
        'Block IP'
      );
      if (typed === null) return;
      try {
        await hApi(`api/sys/health/firewall/block?ip=${encodeURIComponent(clean)}`, {
          method: 'POST',
          body: JSON.stringify({ ip: clean, confirm: typed }),
        });
        App.toast(`Blocked ${clean}`);
        await loadSecurity();
      } catch (e) {
        if (!e.cancelled) App.toast(e.message);
      }
    }

    $('secBlockForm').onsubmit = (e) => {
      e.preventDefault();
      blockIpFlow($('secBlockIn').value);
    };
    document.querySelectorAll('[data-block]').forEach((b) => {
      b.onclick = () => blockIpFlow(b.dataset.block);
    });
    document.querySelectorAll('[data-unblock]').forEach((b) => {
      b.onclick = async () => {
        const ip = b.dataset.unblock;
        if (!(await App.confirmAction('Unblock IP', `Remove firewall deny rule for ${ip}?`, 'Unblock'))) return;
        try {
          await hApi(`api/sys/health/firewall/unblock?ip=${encodeURIComponent(ip)}`, {
            method: 'POST',
            body: JSON.stringify({ ip }),
          });
          App.toast(`Unblocked ${ip}`);
          await loadSecurity();
        } catch (e) {
          if (!e.cancelled) App.toast(e.message);
        }
      };
    });
  }

  // --------------------------------------------------------------------------- Bindings

  $('healthSubTabs').onclick = (ev) => {
    const b = ev.target.closest('[data-hsub]');
    if (b) switchSubTab(b.dataset.hsub);
  };
  $('healthRefreshBtn').onclick = () => loadCurrent();

  window.HostHealth = {
    onShow() {
      visible = true;
      loadCurrent();
    },
    onHide() {
      visible = false;
      if (window.HostMonitor && window.HostMonitor.stop) {
        window.HostMonitor.stop();
      }
      if (window.HostBackup && window.HostBackup.stop) {
        window.HostBackup.stop();
      }
      if (window.HostGuard && window.HostGuard.stop) {
        window.HostGuard.stop();
      }
      if (window.HostTasks && window.HostTasks.stop) {
        window.HostTasks.stop();
      }
    },
    open(sub) {
      const next = sub || 'investigate';
      stopLeavingSubTab(subTab, next);
      subTab = next;
      $('healthSubTabs').querySelectorAll('button').forEach((b) => {
        b.classList.toggle('on', b.dataset.hsub === next);
      });
      if (typeof window.showTab === 'function') {
        window.showTab('health');
      } else {
        visible = true;
        loadCurrent();
      }
    },
  };
})();
