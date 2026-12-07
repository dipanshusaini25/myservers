// Host Backups UI: backup jobs, snapshots, integrity verification, staging & in-place restore.
'use strict';

(() => {
  const POLL_MS = 3000;

  let activeRoot = null;
  let pollTimer = null;
  let backupData = null;
  let loadError = '';
  let isLoading = false;
  let isVerifying = false;
  let verifySummary = null;
  let expandedJobs = new Set();
  let safetyOpen = false;
  let fetchSeq = 0;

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

  function fmtTimeAgo(ts) {
    const ms = toMs(ts);
    if (ms === null) return 'never';
    const sec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
    if (sec < 60) return `${sec}s ago`;
    if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
    if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
    return `${Math.floor(sec / 86400)}d ago`;
  }

  function fmtDateTime(ts) {
    const ms = toMs(ts);
    if (ms === null) return '-';
    return new Date(ms).toLocaleString();
  }

  function fmtSchedule(job) {
    const sch = String(job && job.schedule ? job.schedule : 'manual');
    const at = job && job.at ? String(job.at) : '';
    if (sch === 'hourly') return 'Every hour';
    if (sch === 'daily') return at ? `Every day at ${at}` : 'Every day';
    if (sch === 'weekly') return at ? `Weekly at ${at}` : 'Weekly';
    return 'Only when I press Back up now';
  }

  function serializeJob(j) {
    const sch = String(j.schedule || 'manual');
    const out = {
      name: String(j.name || ''),
      paths: Array.isArray(j.paths) ? j.paths.slice() : [],
      exclude: Array.isArray(j.exclude) ? j.exclude.slice() : [],
      databases: Array.isArray(j.databases) ? j.databases.map((d) => ({ ...d })) : [],
      schedule: sch,
      keep: Number(j.keep) || 7,
      paused: !!j.paused,
    };
    if (j.id) out.id = j.id;
    if (sch === 'daily' || sch === 'weekly') {
      out.at = j.at || '03:00';
    } else if (j.at) {
      out.at = j.at;
    }
    return out;
  }

  function sortedSnapshots(snaps) {
    if (!Array.isArray(snaps)) return [];
    return snaps.slice().sort((a, b) => (toMs(b.created) || 0) - (toMs(a.created) || 0));
  }

  function dbChipText(db) {
    if (!db) return '';
    if (typeof db === 'string') return db;
    const t = String(db.type || 'db');
    const target = t === 'sqlite' ? (db.path || '') : (db.name || db.path || '');
    return target ? `${t}: ${target}` : t;
  }

  function anyJobRunning(data) {
    const jobs = (data && Array.isArray(data.jobs)) ? data.jobs : [];
    return jobs.some((j) => j && j.running != null);
  }

  function stopPolling() {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  function ensurePolling() {
    if (!activeRoot || !activeRoot.isConnected) {
      stopPolling();
      return;
    }
    if (anyJobRunning(backupData)) {
      if (!pollTimer) {
        pollTimer = setInterval(() => {
          if (document.hidden) return;
          if (!activeRoot || !activeRoot.isConnected) {
            stopPolling();
            return;
          }
          fetchBackup(true);
        }, POLL_MS);
      }
    } else {
      stopPolling();
    }
  }

  async function copyToClipboard(text, okMsg) {
    try {
      await navigator.clipboard.writeText(text);
      App.toast(okMsg || 'Copied to clipboard');
    } catch (e) {
      App.toast('Clipboard unavailable — copy manually');
    }
  }

  // --------------------------------------------------------------------------- Data Loading

  async function fetchBackup(silent = false) {
    const seq = ++fetchSeq;
    if (!silent) {
      isLoading = true;
      loadError = '';
      renderScreen();
    }
    try {
      const next = await api('api/backup');
      if (seq !== fetchSeq) return;
      backupData = next;
      loadError = '';
    } catch (e) {
      if (seq !== fetchSeq) return;
      if (e.cancelled) return;
      if (!backupData || !silent) {
        loadError = e.message || 'Could not load backups';
      }
    } finally {
      if (seq === fetchSeq) {
        isLoading = false;
        renderScreen();
        ensurePolling();
      }
    }
  }

  async function saveJobsList(nextJobs) {
    const res = await api('api/backup', {
      method: 'PUT',
      body: JSON.stringify({ jobs: nextJobs.map(serializeJob) }),
    });
    if (res && Array.isArray(res.jobs) && backupData) {
      backupData.jobs = res.jobs;
    }
    await fetchBackup(true);
    return res;
  }

  // --------------------------------------------------------------------------- Sheets

  function openJobEditor(existingJob, preset) {
    const isEdit = !!existingJob;
    const tools = (backupData && backupData.tools) || {};
    const pgOk = tools.pg_dump !== false;
    const myOk = tools.mysqldump !== false;

    const initial = existingJob ? serializeJob(existingJob) : {
      name: (preset && preset.name) || '',
      paths: (preset && preset.paths) || [],
      exclude: (preset && preset.exclude) || [],
      databases: (preset && preset.databases) || [],
      schedule: (preset && preset.schedule) || 'daily',
      at: (preset && preset.at) || '03:00',
      keep: (preset && preset.keep) || 7,
      paused: false,
    };

    const sch = initial.schedule || 'daily';
    const showTime = sch === 'daily' || sch === 'weekly';

    const s = App.sheet(`
      <h2>${isEdit ? 'Edit backup' : 'New backup'}</h2>
      <form id="bkEdForm" class="bk-ed-form">
        <div class="mon-field">
          <label for="bkEdName">Backup name *</label>
          <input id="bkEdName" value="${App.esc(initial.name)}" placeholder="e.g. Website &amp; database" required>
        </div>

        <div class="mon-field">
          <label for="bkEdPaths">Folders to back up (one per line) *</label>
          <textarea id="bkEdPaths" rows="3" spellcheck="false" autocapitalize="off" placeholder="/var/www&#10;/etc/nginx">${App.esc((initial.paths || []).join('\n'))}</textarea>
        </div>

        <div class="mon-field">
          <label for="bkEdExclude">Exclude patterns (optional, one per line)</label>
          <textarea id="bkEdExclude" rows="2" spellcheck="false" autocapitalize="off" placeholder="*.log&#10;node_modules">${App.esc((initial.exclude || []).join('\n'))}</textarea>
        </div>

        <div class="mon-field">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
            <label>Databases (optional)</label>
            <button type="button" id="bkEdAddDb" style="padding:4px 9px;font-size:12px">+ Add database</button>
          </div>
          <div id="bkEdDbList" class="bk-db-list"></div>
          ${(!pgOk || !myOk) ? `<div class="muted" style="font-size:11px">Unavailable tools on this server: ${[!pgOk ? 'pg_dump (Postgres)' : '', !myOk ? 'mysqldump (MySQL)' : ''].filter(Boolean).join(', ')}</div>` : ''}
        </div>

        <div class="bk-ed-row2">
          <div class="mon-field">
            <label for="bkEdSchedule">Schedule</label>
            <select id="bkEdSchedule">
              <option value="hourly" ${sch === 'hourly' ? 'selected' : ''}>Every hour</option>
              <option value="daily" ${sch === 'daily' ? 'selected' : ''}>Every day</option>
              <option value="weekly" ${sch === 'weekly' ? 'selected' : ''}>Weekly</option>
              <option value="manual" ${sch === 'manual' ? 'selected' : ''}>Manual only</option>
            </select>
          </div>
          <div class="mon-field" id="bkEdAtWrap" ${showTime ? '' : 'hidden'}>
            <label for="bkEdAt">Time (HH:MM)</label>
            <input id="bkEdAt" type="time" value="${App.esc(initial.at || '03:00')}">
          </div>
          <div class="mon-field">
            <label for="bkEdKeep">Keep snapshots (1-90)</label>
            <input id="bkEdKeep" type="number" min="1" max="90" value="${App.esc(initial.keep || 7)}" required>
          </div>
        </div>

        <div class="error" id="bkEdErr"></div>
        <div class="row">
          <button type="button" id="bkEdCancel">Cancel</button>
          <button type="submit" id="bkEdSave" class="primary">${isEdit ? 'Save changes' : 'Create backup'}</button>
        </div>
      </form>
    `);

    const dbListEl = s.querySelector('#bkEdDbList');
    const schEl = s.querySelector('#bkEdSchedule');
    const atWrap = s.querySelector('#bkEdAtWrap');
    const errEl = s.querySelector('#bkEdErr');

    function addDbRow(db = { type: 'sqlite', path: '' }) {
      const row = document.createElement('div');
      row.className = 'bk-db-row';
      const t = String(db.type || 'sqlite');
      const val = t === 'sqlite' ? (db.path || '') : (db.name || db.path || '');
      const pgDisabled = !pgOk && t !== 'postgres';
      const myDisabled = !myOk && t !== 'mysql';
      row.innerHTML = `
        <select class="bk-db-type">
          <option value="sqlite" ${t === 'sqlite' ? 'selected' : ''}>SQLite</option>
          <option value="postgres" ${t === 'postgres' ? 'selected' : ''} ${pgDisabled ? 'disabled' : ''}>Postgres${!pgOk ? ' (unavailable)' : ''}</option>
          <option value="mysql" ${t === 'mysql' ? 'selected' : ''} ${myDisabled ? 'disabled' : ''}>MySQL${!myOk ? ' (unavailable)' : ''}</option>
        </select>
        <input class="bk-db-val" value="${App.esc(val)}" placeholder="${t === 'sqlite' ? 'File path (e.g. /var/data/app.db)' : 'Database name'}" spellcheck="false" autocapitalize="off">
        <button type="button" class="danger bk-db-rm" title="Remove database" aria-label="Remove database">✕</button>
      `;
      const sel = row.querySelector('.bk-db-type');
      const inp = row.querySelector('.bk-db-val');
      sel.onchange = () => {
        inp.placeholder = sel.value === 'sqlite' ? 'File path (e.g. /var/data/app.db)' : 'Database name';
      };
      row.querySelector('.bk-db-rm').onclick = () => row.remove();
      dbListEl.appendChild(row);
    }

    (initial.databases || []).forEach((db) => addDbRow(db));

    s.querySelector('#bkEdAddDb').onclick = () => addDbRow({ type: 'sqlite', path: '' });
    schEl.onchange = () => {
      atWrap.hidden = schEl.value !== 'daily' && schEl.value !== 'weekly';
    };
    s.querySelector('#bkEdCancel').onclick = () => s.close();

    s.querySelector('#bkEdForm').onsubmit = async (e) => {
      e.preventDefault();
      errEl.textContent = '';

      const name = s.querySelector('#bkEdName').value.trim();
      const paths = s.querySelector('#bkEdPaths').value
        .split(/\r?\n/)
        .map((x) => x.trim())
        .filter(Boolean);
      const exclude = s.querySelector('#bkEdExclude').value
        .split(/\r?\n/)
        .map((x) => x.trim())
        .filter(Boolean);

      const databases = [];
      let dbInvalid = false;
      dbListEl.querySelectorAll('.bk-db-row').forEach((row) => {
        const type = row.querySelector('.bk-db-type').value;
        const val = row.querySelector('.bk-db-val').value.trim();
        if (!val) {
          dbInvalid = true;
          return;
        }
        if (type === 'sqlite') databases.push({ type: 'sqlite', path: val });
        else databases.push({ type, name: val });
      });

      if (!name) {
        errEl.textContent = 'Enter a backup name.';
        return;
      }
      if (dbInvalid) {
        errEl.textContent = 'Enter a path or name for each database row (or remove empty rows).';
        return;
      }
      if (!paths.length && !databases.length) {
        errEl.textContent = 'Add at least one folder or database to back up.';
        return;
      }

      const schedule = schEl.value;
      const at = (schedule === 'daily' || schedule === 'weekly')
        ? (s.querySelector('#bkEdAt').value.trim() || '03:00')
        : '';
      const keep = Math.max(1, Math.min(90, parseInt(s.querySelector('#bkEdKeep').value, 10) || 7));

      const draft = {
        name,
        paths,
        exclude,
        databases,
        schedule,
        at,
        keep,
        paused: existingJob ? !!existingJob.paused : false,
      };
      if (existingJob && existingJob.id) {
        draft.id = existingJob.id;
      }

      const currentJobs = (backupData && Array.isArray(backupData.jobs)) ? backupData.jobs : [];
      const nextJobs = existingJob
        ? currentJobs.map((j) => (j.id === existingJob.id ? draft : j))
        : [...currentJobs, draft];

      const saveBtn = s.querySelector('#bkEdSave');
      saveBtn.disabled = true;
      try {
        await saveJobsList(nextJobs);
        s.close();
        App.toast(isEdit ? 'Backup updated' : 'Backup created');
      } catch (ex) {
        if (!ex.cancelled) {
          errEl.textContent = (ex.data && (ex.data.message || ex.data.error)) || ex.message || 'Failed to save backup';
        }
      } finally {
        if (saveBtn.isConnected) saveBtn.disabled = false;
      }
    };
  }

  function openStagingRestoreSheet(job, snap) {
    const s = App.sheet(`
      <h2>Restore a copy</h2>
      <p class="muted">Extracts files from snapshot <b>${App.esc(fmtDateTime(snap.created))}</b> into a separate staging folder without touching your live files.</p>
      <form id="bkStgForm">
        <div class="mon-field">
          <label for="bkStgPath">Single file or folder to restore (optional)</label>
          <input id="bkStgPath" placeholder="Leave blank to restore everything" spellcheck="false" autocapitalize="off">
        </div>
        <div class="error" id="bkStgErr"></div>
        <div id="bkStgOut"></div>
        <div class="row" id="bkStgBtns">
          <button type="button" id="bkStgCancel">Cancel</button>
          <button type="submit" id="bkStgGo" class="primary">Restore a copy</button>
        </div>
      </form>
    `);

    const errEl = s.querySelector('#bkStgErr');
    const outEl = s.querySelector('#bkStgOut');
    const btnsEl = s.querySelector('#bkStgBtns');
    s.querySelector('#bkStgCancel').onclick = () => s.close();

    s.querySelector('#bkStgForm').onsubmit = async (e) => {
      e.preventDefault();
      errEl.textContent = '';
      const pathVal = s.querySelector('#bkStgPath').value.trim();
      const goBtn = s.querySelector('#bkStgGo');
      goBtn.disabled = true;
      goBtn.textContent = 'Restoring…';

      try {
        const body = { mode: 'staging' };
        if (pathVal) body.path = pathVal;
        const res = await api(`api/backup/${encodeURIComponent(job.id)}/${encodeURIComponent(snap.id)}/restore`, {
          method: 'POST',
          body: JSON.stringify(body),
        });

        const dest = res.dest || '';
        const itemsTxt = res.items !== undefined ? `${res.items} item(s) restored` : '';
        const skipTxt = res.skipped ? `, ${res.skipped} skipped` : '';
        outEl.innerHTML = `
          <div class="bk-restore-ok">
            <div style="font-weight:600;color:#9ef0c8">${App.esc(res.message || 'Copy restored to staging folder.')}</div>
            ${(itemsTxt || skipTxt) ? `<div class="muted" style="font-size:12px;margin-top:4px">${App.esc(itemsTxt + skipTxt)}</div>` : ''}
            ${dest ? `
              <div class="bk-dest-row">
                <code class="bk-dest-code">${App.esc(dest)}</code>
                <button type="button" id="bkStgCopyBtn">Copy path</button>
              </div>` : ''}
          </div>`;
        btnsEl.innerHTML = `<button type="button" id="bkStgDone" class="primary">Done</button>`;
        btnsEl.querySelector('#bkStgDone').onclick = () => s.close();
        const copyBtn = outEl.querySelector('#bkStgCopyBtn');
        if (copyBtn) copyBtn.onclick = () => copyToClipboard(dest, 'Destination path copied');
        App.toast('Copy restored');
      } catch (ex) {
        if (!ex.cancelled) {
          errEl.textContent = (ex.data && (ex.data.message || ex.data.error)) || ex.message || 'Restore failed';
        }
        if (goBtn.isConnected) {
          goBtn.disabled = false;
          goBtn.textContent = 'Restore a copy';
        }
      }
    };
  }

  function openInPlaceRestoreSheet(job, snap) {
    const jobName = String(job.name || '');
    const s = App.sheet(`
      <h2>Restore over live files</h2>
      <div class="warn-box">
        <b>Caution:</b> This overwrites live files on the server with snapshot <b>${App.esc(fmtDateTime(snap.created))}</b>.
        A <b>safety copy</b> of your current live files is made automatically first so you can undo if needed.
      </div>
      <form id="bkIpForm">
        <div class="mon-field">
          <label for="bkIpPath">Single file or folder to restore (optional)</label>
          <input id="bkIpPath" placeholder="Leave blank to restore everything" spellcheck="false" autocapitalize="off">
        </div>
        <div class="mon-field" style="margin-top:8px">
          <label for="bkIpConfirm">Type <code>${App.esc(jobName)}</code> to confirm:</label>
          <input id="bkIpConfirm" placeholder="${App.esc(jobName)}" autocomplete="off" autocapitalize="off" spellcheck="false">
        </div>
        <div class="error" id="bkIpErr"></div>
        <div id="bkIpOut"></div>
        <div class="row" id="bkIpBtns">
          <button type="button" id="bkIpCancel">Cancel</button>
          <button type="submit" id="bkIpGo" class="danger" disabled>Restore over live files</button>
        </div>
      </form>
    `);

    const confInp = s.querySelector('#bkIpConfirm');
    const goBtn = s.querySelector('#bkIpGo');
    const errEl = s.querySelector('#bkIpErr');
    const outEl = s.querySelector('#bkIpOut');
    const btnsEl = s.querySelector('#bkIpBtns');

    s.querySelector('#bkIpCancel').onclick = () => s.close();
    confInp.oninput = () => {
      errEl.textContent = '';
      goBtn.disabled = confInp.value.trim() !== jobName;
    };
    confInp.focus();

    s.querySelector('#bkIpForm').onsubmit = async (e) => {
      e.preventDefault();
      errEl.textContent = '';
      const confirmVal = confInp.value.trim();
      if (confirmVal !== jobName) {
        errEl.textContent = `Type "${jobName}" exactly to confirm.`;
        return;
      }
      const pathVal = s.querySelector('#bkIpPath').value.trim();
      goBtn.disabled = true;
      goBtn.textContent = 'Restoring…';

      try {
        const body = { mode: 'in_place', confirm: confirmVal };
        if (pathVal) body.path = pathVal;
        const res = await api(`api/backup/${encodeURIComponent(job.id)}/${encodeURIComponent(snap.id)}/restore`, {
          method: 'POST',
          body: JSON.stringify(body),
        });
        outEl.innerHTML = `
          <div class="bk-restore-ok">
            <div style="font-weight:600;color:#9ef0c8">${App.esc(res.message || 'Live files restored.')}</div>
            ${res.items !== undefined ? `<div class="muted" style="font-size:12px;margin-top:4px">${App.esc(res.items)} item(s) restored</div>` : ''}
            ${res.safety_snapshot ? `<div class="sys-mono" style="margin-top:4px">Safety copy: ${App.esc(res.safety_snapshot)}</div>` : ''}
          </div>`;
        btnsEl.innerHTML = `<button type="button" id="bkIpDone" class="primary">Done</button>`;
        btnsEl.querySelector('#bkIpDone').onclick = () => s.close();
        App.toast('Live files restored');
        fetchBackup(true);
      } catch (ex) {
        if (!ex.cancelled) {
          const msg = (ex.data && (ex.data.message || ex.data.error)) || ex.message || 'Restore failed';
          errEl.textContent = msg;
        }
        if (goBtn.isConnected) {
          goBtn.disabled = confInp.value.trim() !== jobName;
          goBtn.textContent = 'Restore over live files';
        }
      }
    };
  }

  // --------------------------------------------------------------------------- Rendering

  function renderVerifyBanner() {
    if (!verifySummary) return '';
    const damaged = Array.isArray(verifySummary.damaged) ? verifySummary.damaged : [];
    const cls = damaged.length ? 'bad' : 'ok';
    const text = damaged.length
      ? `Integrity check found ${damaged.length} damaged snapshot(s): ${damaged.join(', ')}`
      : `Integrity check passed: ${verifySummary.checked || 0} snapshot(s) verified intact.`;
    return `
      <div class="mon-verify-banner ${cls}">
        <span>${App.esc(text)}</span>
        <button type="button" id="bkDismissVerify" style="padding:3px 8px;font-size:12px">Dismiss</button>
      </div>`;
  }

  function renderJobCard(job) {
    const jid = String(job.id || '');
    const snaps = sortedSnapshots(job.snapshots);
    const isExpanded = expandedJobs.has(jid);
    const running = job.running;

    let statusPill = '<span class="pill">ready</span>';
    if (running) {
      statusPill = `<span class="pill info">running · ${App.esc(running.step || 'working…')}</span>`;
    } else if (job.paused) {
      statusPill = '<span class="pill warn">paused</span>';
    } else if (job.last_status && job.last_status !== 'ok') {
      statusPill = `<span class="pill bad">failed</span>`;
    } else if (job.last_status === 'ok' || job.last_run) {
      statusPill = `<span class="pill ok">ok · ${App.esc(fmtTimeAgo(job.last_run))}</span>`;
    }

    const pathChips = (job.paths || []).map((p) =>
      `<span class="bk-chip mono">${App.esc(p)}</span>`
    ).join('');
    const dbChips = (job.databases || []).map((db) =>
      `<span class="bk-chip db">${App.esc(dbChipText(db))}</span>`
    ).join('');
    const exclNote = (job.exclude && job.exclude.length)
      ? `<span class="bk-chip muted">excludes ${job.exclude.length}</span>`
      : '';

    const runBarHtml = running ? `
      <div class="bk-run-box">
        <div class="bk-run-label">
          <span>${App.esc(running.step || 'Running backup…')}</span>
          ${running.started ? `<span class="muted">${App.esc(fmtTimeAgo(running.started))}</span>` : ''}
        </div>
        <div class="bk-run-bar"><i></i></div>
      </div>` : '';

    const failMsgHtml = (!running && job.last_status && job.last_status !== 'ok')
      ? `<div class="error" style="margin-top:6px">Last error: ${App.esc(job.last_status)}</div>`
      : '';

    const snapsHtml = snaps.length
      ? snaps.map((sn) => {
        const sid = String(sn.id || '');
        let verifyBadge = '<span class="pill">not checked</span>';
        if (sn.verify_ok === true) verifyBadge = '<span class="pill ok">✓ verified</span>';
        else if (sn.verify_ok === false) verifyBadge = '<span class="pill bad">✕ damaged</span>';

        const snapDbs = (sn.databases && sn.databases.length)
          ? `<div class="bk-chips" style="margin-top:4px">${sn.databases.map((d) => `<span class="bk-chip db">${App.esc(dbChipText(d))}</span>`).join('')}</div>`
          : '';
        const missingHtml = (sn.missing && sn.missing.length)
          ? `<div class="muted" style="font-size:11px;color:#ffd78a;margin-top:4px">Missing paths: ${App.esc(sn.missing.join(', '))}</div>`
          : '';
        const warnHtml = (sn.warnings && sn.warnings.length)
          ? `<div class="muted" style="font-size:11px;color:#ffd78a;margin-top:3px">${App.esc(sn.warnings.join(' · '))}</div>`
          : '';

        return `
          <div class="bk-snap-row">
            <div class="bk-snap-top">
              <div style="min-width:0">
                <div class="bk-snap-date">${App.esc(fmtDateTime(sn.created))}</div>
                <div class="bk-snap-meta">
                  <span class="mon-num">${App.esc(App.fmtBytes(sn.bytes || 0))}</span>
                  <span>· ${App.esc(sn.files ?? 0)} files</span>
                  ${sn.reason ? `<span>· ${App.esc(sn.reason)}</span>` : ''}
                  ${sn.seconds !== undefined && sn.seconds !== null ? `<span>· ${Number(sn.seconds).toFixed(1)}s</span>` : ''}
                </div>
              </div>
              <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                ${verifyBadge}
              </div>
            </div>
            ${snapDbs}
            ${missingHtml}
            ${warnHtml}
            <div class="bk-snap-acts">
              <button type="button" data-bk-stage="${App.esc(jid)}" data-snap="${App.esc(sid)}">Restore a copy</button>
              <button type="button" class="danger" data-bk-inplace="${App.esc(jid)}" data-snap="${App.esc(sid)}">Restore over live files</button>
              <button type="button" class="danger" data-bk-delsnap="${App.esc(jid)}" data-snap="${App.esc(sid)}">Delete</button>
            </div>
          </div>`;
      }).join('')
      : '<div class="muted" style="padding:8px 0;font-size:12px">No snapshots taken yet. Press "Back up now" to create the first one.</div>';

    return `
      <div class="mon-card bk-job-card" data-job-id="${App.esc(jid)}">
        <div class="sys-head">
          <div style="min-width:0;flex:1">
            <div class="sys-title">${App.esc(job.name || 'Unnamed backup')}</div>
            <div class="sys-sub">${App.esc(fmtSchedule(job))} · Keep ${App.esc(job.keep ?? 7)} · ${App.esc(App.fmtBytes(job.total_bytes || 0))}</div>
          </div>
          <div class="sys-pills" style="margin-top:0">
            ${statusPill}
          </div>
        </div>

        <div class="bk-chips">${pathChips}${dbChips}${exclNote}</div>
        ${runBarHtml}
        ${failMsgHtml}

        <div class="bk-job-acts">
          <button type="button" class="primary" data-bk-run="${App.esc(jid)}" ${running ? 'disabled' : ''}>${running ? 'Running…' : 'Back up now'}</button>
          <button type="button" data-bk-edit="${App.esc(jid)}">Edit</button>
          <button type="button" data-bk-pause="${App.esc(jid)}">${job.paused ? 'Resume' : 'Pause'}</button>
          <button type="button" class="danger" data-bk-deljob="${App.esc(jid)}">Delete</button>
          <button type="button" class="bk-snap-toggle" data-bk-expand="${App.esc(jid)}" aria-expanded="${isExpanded ? 'true' : 'false'}">
            Snapshots (${snaps.length}) ${isExpanded ? '▾' : '▸'}
          </button>
        </div>

        ${isExpanded ? `<div class="bk-snap-list">${snapsHtml}</div>` : ''}
      </div>`;
  }

  function renderSafetyCopies(safetyCopies) {
    const groups = Array.isArray(safetyCopies) ? safetyCopies.filter((g) => g && Array.isArray(g.snapshots) && g.snapshots.length) : [];
    const totalSnaps = groups.reduce((acc, g) => acc + g.snapshots.length, 0);
    if (!totalSnaps) return '';

    const itemsHtml = groups.map((g) => `
      <div class="bk-safety-group">
        <div class="sys-title" style="font-size:13px">${App.esc(g.job || 'Safety copies')}</div>
        ${sortedSnapshots(g.snapshots).map((sn) => `
          <div class="hl-row">
            <div style="min-width:0;flex:1">
              <div class="sys-mono">${App.esc(sn.id || '-')}</div>
              <div class="muted" style="font-size:12px">${App.esc(fmtDateTime(sn.created))} · ${App.esc(sn.files ?? 0)} files</div>
            </div>
            <span class="pill">${App.esc(App.fmtBytes(sn.bytes || 0))}</span>
          </div>`).join('')}
      </div>`).join('');

    return `
      <div class="mon-card bk-safety-card">
        <details class="mon-details" id="bkSafetyDetails" ${safetyOpen ? 'open' : ''}>
          <summary>Safety copies (${totalSnaps})</summary>
          <div class="muted" style="font-size:12px;margin-top:6px">Automatic snapshots taken right before an in-place restore overwrote live files.</div>
          <div style="margin-top:8px">${itemsHtml}</div>
        </details>
      </div>`;
  }

  function renderEmptyState() {
    return `
      <div class="mon-card bk-empty">
        <div class="bk-empty-icon" aria-hidden="true">
          <svg viewBox="0 0 64 64" width="56" height="56" fill="none">
            <rect x="8" y="16" width="48" height="36" rx="8" fill="#182232" stroke="#3b7bf7" stroke-width="2"/>
            <path d="M8 26h48" stroke="#3b7bf7" stroke-width="2"/>
            <path d="M24 16v-4a4 4 0 0 1 4-4h8a4 4 0 0 1 4 4v4" stroke="#6ca0ff" stroke-width="2"/>
            <circle cx="32" cy="39" r="7" fill="#163829" stroke="#3ccf7a" stroke-width="2"/>
            <path d="M29 39l2 2 4-4" stroke="#3ccf7a" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
          </svg>
        </div>
        <div class="bk-empty-title">No backups configured yet</div>
        <div class="muted" style="max-width:460px;margin:0 auto">Create a scheduled backup for your website files, databases, or server config — or start from a quick preset below.</div>
        <div class="bk-presets">
          <button type="button" class="bk-preset-btn" data-preset="www">Website files (/var/www)</button>
          <button type="button" class="bk-preset-btn" data-preset="home">Home folders (/home)</button>
          <button type="button" class="bk-preset-btn" data-preset="etc">Server settings (/etc)</button>
        </div>
      </div>`;
  }

  function renderScreen() {
    if (!activeRoot) return;

    if (isLoading && !backupData) {
      activeRoot.innerHTML = `
        <div class="mon-wrap mon-fade">
          <div class="mon-card skel" style="height:76px"></div>
          <div class="mon-card skel skel-card"></div>
          <div class="mon-card skel skel-card"></div>
        </div>`;
      return;
    }

    if (loadError && !backupData) {
      activeRoot.innerHTML = `
        <div class="mon-wrap mon-fade">
          <div class="mon-err-box">
            <span>${App.esc(loadError)}</span>
            <button type="button" id="bkRetryBtn">Retry</button>
          </div>
        </div>`;
      const rb = activeRoot.querySelector('#bkRetryBtn');
      if (rb) rb.onclick = () => fetchBackup(false);
      return;
    }

    const d = backupData || {};
    const jobs = Array.isArray(d.jobs) ? d.jobs : [];
    const totalBytes = jobs.reduce((acc, j) => acc + (Number(j.total_bytes) || 0), 0);
    const freeTxt = d.free_bytes !== undefined && d.free_bytes !== null ? App.fmtBytes(d.free_bytes) : '--';
    const checkAgo = fmtTimeAgo(d.last_verify);
    const countLabel = `${jobs.length} ${jobs.length === 1 ? 'backup' : 'backups'}`;

    const bodyHtml = jobs.length
      ? jobs.map(renderJobCard).join('')
      : renderEmptyState();

    activeRoot.innerHTML = `
      <div class="mon-wrap mon-fade">
        <div class="mon-card bk-header-card">
          <div class="bk-header-row">
            <div style="min-width:0;flex:1">
              <h2 class="bk-h2">Backups</h2>
              <div class="bk-summary">
                <span><b>${App.esc(countLabel)}</b></span>
                <span>· ${App.esc(App.fmtBytes(totalBytes))} total</span>
                <span>· ${App.esc(freeTxt)} free disk</span>
                <span>· last integrity check: ${App.esc(checkAgo)}</span>
              </div>
              ${d.root ? `<div class="sys-mono" style="margin-top:3px">Location: ${App.esc(d.root)}</div>` : ''}
            </div>
            <div class="bk-header-acts">
              <button type="button" id="bkNewBtn" class="primary">New backup</button>
              <button type="button" id="bkVerifyBtn" ${isVerifying || !jobs.length ? 'disabled' : ''}>${isVerifying ? 'Checking…' : 'Check all backups now'}</button>
            </div>
          </div>
        </div>

        ${loadError ? `<div class="mon-err-box"><span>${App.esc(loadError)}</span><button type="button" id="bkRetryInline">Retry</button></div>` : ''}
        ${renderVerifyBanner()}
        ${bodyHtml}
        ${renderSafetyCopies(d.safety_copies)}
      </div>`;

    bindEvents();
  }

  function bindEvents() {
    if (!activeRoot) return;
    const jobs = (backupData && Array.isArray(backupData.jobs)) ? backupData.jobs : [];
    const findJob = (jid) => jobs.find((j) => String(j.id || '') === jid);
    const findSnap = (job, sid) => job && Array.isArray(job.snapshots)
      ? job.snapshots.find((s) => String(s.id || '') === sid)
      : null;

    const retryInline = activeRoot.querySelector('#bkRetryInline');
    if (retryInline) retryInline.onclick = () => fetchBackup(false);

    const dismissVerify = activeRoot.querySelector('#bkDismissVerify');
    if (dismissVerify) {
      dismissVerify.onclick = () => {
        verifySummary = null;
        renderScreen();
      };
    }

    const newBtn = activeRoot.querySelector('#bkNewBtn');
    if (newBtn) newBtn.onclick = () => openJobEditor(null, null);

    const verifyBtn = activeRoot.querySelector('#bkVerifyBtn');
    if (verifyBtn) {
      verifyBtn.onclick = async () => {
        isVerifying = true;
        renderScreen();
        try {
          const res = await api('api/backup/verify', { method: 'POST', body: '{}' });
          verifySummary = res || { checked: 0, damaged: [] };
          const dmg = Array.isArray(verifySummary.damaged) ? verifySummary.damaged.length : 0;
          App.toast(dmg ? `Found ${dmg} damaged snapshot(s)` : `Checked ${verifySummary.checked || 0} snapshot(s): all OK`);
          await fetchBackup(true);
        } catch (e) {
          if (!e.cancelled) App.toast(e.message || 'Verification failed');
        } finally {
          isVerifying = false;
          renderScreen();
        }
      };
    }

    activeRoot.querySelectorAll('[data-preset]').forEach((btn) => {
      btn.onclick = () => {
        const p = btn.dataset.preset;
        if (p === 'www') openJobEditor(null, { name: 'Website files', paths: ['/var/www'] });
        else if (p === 'home') openJobEditor(null, { name: 'Home folders', paths: ['/home'] });
        else if (p === 'etc') openJobEditor(null, { name: 'Server settings', paths: ['/etc'] });
      };
    });

    activeRoot.querySelectorAll('[data-bk-expand]').forEach((btn) => {
      btn.onclick = () => {
        const jid = btn.dataset.bkExpand;
        if (expandedJobs.has(jid)) expandedJobs.delete(jid);
        else expandedJobs.add(jid);
        renderScreen();
      };
    });

    activeRoot.querySelectorAll('[data-bk-run]').forEach((btn) => {
      btn.onclick = async () => {
        const job = findJob(btn.dataset.bkRun);
        if (!job) return;
        btn.disabled = true;
        btn.textContent = 'Starting…';
        try {
          await api(`api/backup/${encodeURIComponent(job.id)}/run`, { method: 'POST', body: '{}' });
          App.toast(`Backup started: ${job.name}`);
          await fetchBackup(true);
        } catch (e) {
          if (!e.cancelled) App.toast(e.message || 'Could not start backup');
          renderScreen();
        }
      };
    });

    activeRoot.querySelectorAll('[data-bk-edit]').forEach((btn) => {
      btn.onclick = () => {
        const job = findJob(btn.dataset.bkEdit);
        if (job) openJobEditor(job, null);
      };
    });

    activeRoot.querySelectorAll('[data-bk-pause]').forEach((btn) => {
      btn.onclick = async () => {
        const job = findJob(btn.dataset.bkPause);
        if (!job) return;
        btn.disabled = true;
        const nextPaused = !job.paused;
        const nextJobs = jobs.map((j) => (j.id === job.id ? { ...j, paused: nextPaused } : j));
        try {
          await saveJobsList(nextJobs);
          App.toast(nextPaused ? 'Backup paused' : 'Backup resumed');
        } catch (e) {
          if (!e.cancelled) App.toast(e.message || 'Failed to update backup');
        } finally {
          if (btn.isConnected) btn.disabled = false;
        }
      };
    });

    activeRoot.querySelectorAll('[data-bk-deljob]').forEach((btn) => {
      btn.onclick = async () => {
        const job = findJob(btn.dataset.bkDeljob);
        if (!job) return;
        const ok = await App.confirmAction(
          'Delete backup job',
          `Remove "${job.name}" and stop its schedule? Existing snapshots may also be removed.`,
          'Delete',
          true,
        );
        if (!ok) return;
        const nextJobs = jobs.filter((j) => j.id !== job.id);
        try {
          await saveJobsList(nextJobs);
          expandedJobs.delete(String(job.id || ''));
          App.toast('Backup job deleted');
        } catch (e) {
          if (!e.cancelled) App.toast(e.message || 'Failed to delete backup job');
        }
      };
    });

    activeRoot.querySelectorAll('[data-bk-stage]').forEach((btn) => {
      btn.onclick = () => {
        const job = findJob(btn.dataset.bkStage);
        const snap = findSnap(job, btn.dataset.snap);
        if (job && snap) openStagingRestoreSheet(job, snap);
      };
    });

    activeRoot.querySelectorAll('[data-bk-inplace]').forEach((btn) => {
      btn.onclick = () => {
        const job = findJob(btn.dataset.bkInplace);
        const snap = findSnap(job, btn.dataset.snap);
        if (job && snap) openInPlaceRestoreSheet(job, snap);
      };
    });

    activeRoot.querySelectorAll('[data-bk-delsnap]').forEach((btn) => {
      btn.onclick = async () => {
        const job = findJob(btn.dataset.bkDelsnap);
        const snap = findSnap(job, btn.dataset.snap);
        if (!job || !snap) return;
        const ok = await App.confirmAction(
          'Delete snapshot',
          `Delete snapshot from ${fmtDateTime(snap.created)} (${App.fmtBytes(snap.bytes || 0)})? This cannot be undone.`,
          'Delete',
          true,
        );
        if (!ok) return;
        btn.disabled = true;
        try {
          await api(`api/backup/${encodeURIComponent(job.id)}/${encodeURIComponent(snap.id)}`, { method: 'DELETE' });
          App.toast('Snapshot deleted');
          await fetchBackup(true);
        } catch (e) {
          if (!e.cancelled) App.toast(e.message || 'Failed to delete snapshot');
          if (btn.isConnected) btn.disabled = false;
        }
      };
    });

    const safetyDet = activeRoot.querySelector('#bkSafetyDetails');
    if (safetyDet) {
      safetyDet.ontoggle = () => { safetyOpen = safetyDet.open; };
    }
  }

  // --------------------------------------------------------------------------- Lifecycle

  function stop() {
    stopPolling();
  }

  function render(el) {
    if (!el) return;
    stop();
    activeRoot = el;
    fetchBackup(false);
  }

  window.HostBackup = {
    render,
    stop,
  };
})();
