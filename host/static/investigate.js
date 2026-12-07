// Host Investigate UI: plain-English root-cause diagnostics (read-only).
'use strict';

(() => {
  const PROGRESS_STEPS = [
    'Checking the website…',
    'Reading logs…',
    'Looking at recent changes…',
    'Checking services and resource pressure…',
    'Connecting the dots…',
  ];

  let activeRoot = null;
  let targetsCache = null;
  let targetsError = '';
  let targetSearch = '';
  let targetInput = '';
  let symptomVal = '';
  let windowMinutes = 60;
  let lastReport = null;
  let lastError = '';
  let onlyProblems = false;
  let showAllTimeline = false;
  let running = false;
  let runSeq = 0;
  let stepTimer = null;
  let stepIndex = 0;

  const api = (path, options) => App.authedApi(path, options);

  // --------------------------------------------------------------------------- Helpers

  function stopProgressTimer() {
    if (stepTimer) {
      clearInterval(stepTimer);
      stepTimer = null;
    }
  }

  function fmtUtc(ts, fallback) {
    if (ts !== null && ts !== undefined && Number.isFinite(Number(ts))) {
      const n = Number(ts);
      const d = new Date(n > 1e12 ? n : n * 1000);
      const iso = d.toISOString();
      return `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC`;
    }
    return fallback ? String(fallback) : '-';
  }

  function stateDotClass(state) {
    const s = String(state || '').toLowerCase();
    if (s === 'active' || s === 'running' || s === 'online' || s === 'up') return 'ok';
    if (s === 'failed' || s === 'exited' || s === 'dead' || s === 'errored' || s === 'stopped') return 'bad';
    if (s === 'reloading' || s === 'activating' || s === 'restarting') return 'warn';
    return '';
  }

  function statusMeta(status) {
    if (status === 'problem_found') {
      return { cls: 'bad', icon: '!', label: 'Problem found' };
    }
    if (status === 'healthy') {
      return { cls: 'ok', icon: '✓', label: 'Looks healthy' };
    }
    return { cls: 'warn', icon: '?', label: 'Inconclusive' };
  }

  function levelColorClass(level) {
    const l = String(level || 'info').toLowerCase();
    if (l === 'bad' || l === 'error' || l === 'critical') return 'bad';
    if (l === 'warn' || l === 'warning') return 'warn';
    if (l === 'ok') return 'ok';
    return 'info';
  }

  function formatTargetSummary(t) {
    if (!t) return targetInput || 'Whole server';
    const parts = [];
    parts.push(t.input ? t.input : 'Whole server');
    if (t.kind) parts.push(`(${t.kind})`);
    return parts.join(' ');
  }

  function buildPlainTextReport(r) {
    const lines = [];
    const st = statusMeta(r.status);
    lines.push(`=== Investigation Report (${st.label}) ===`);
    lines.push(`Target: ${formatTargetSummary(r.target)}`);
    if (r.symptom) lines.push(`Symptom: ${r.symptom}`);
    if (r.window) lines.push(`Window: last ${r.window.minutes} min`);
    if (r.took_ms !== undefined) lines.push(`Duration: ${r.took_ms} ms (read-only)`);
    lines.push('');
    lines.push('Summary:');
    lines.push(r.summary || '-');

    const hyps = Array.isArray(r.hypotheses) ? r.hypotheses : [];
    if (hyps.length) {
      lines.push('');
      lines.push('Likely causes:');
      hyps.forEach((h, i) => {
        lines.push(`${i + 1}. ${h.title} (${h.confidence}% - ${h.level})`);
        if (h.explain) lines.push(`   ${h.explain}`);
        if (h.evidence && h.evidence.length) lines.push(`   Based on: ${h.evidence.join(', ')}`);
        if (h.gaps && h.gaps.length) lines.push(`   Gaps: ${h.gaps.join('; ')}`);
      });
    }

    const gaps = Array.isArray(r.gaps) ? r.gaps : [];
    if (gaps.length) {
      lines.push('');
      lines.push('What we could not see:');
      gaps.forEach((g) => lines.push(`- ${g}`));
    }

    const ev = Array.isArray(r.evidence) ? r.evidence : [];
    if (ev.length) {
      lines.push('');
      lines.push('Evidence:');
      ev.forEach((e) => {
        lines.push(`[${e.id}] (${e.level}) ${e.time || fmtUtc(e.ts)} ${e.source}: ${e.text}`);
      });
    }
    return lines.join('\n');
  }

  // --------------------------------------------------------------------------- Targets Picker

  function renderTargetsPicker() {
    if (!activeRoot) return;
    const box = activeRoot.querySelector('#invPickerArea');
    if (!box) return;

    if (!targetsCache && !targetsError) {
      box.innerHTML = '<div class="skel" style="height:56px;margin-top:8px"></div>';
      return;
    }

    if (targetsError && !targetsCache) {
      box.innerHTML = `
        <div class="inv-err-box" style="margin-top:8px">
          <span>Could not load server targets: ${App.esc(targetsError)}</span>
          <button type="button" id="invRetryTargets">Retry</button>
        </div>`;
      const rb = box.querySelector('#invRetryTargets');
      if (rb) rb.onclick = () => loadTargets(true);
      return;
    }

    const t = targetsCache || {};
    const websites = Array.isArray(t.websites) ? t.websites : [];
    const services = Array.isArray(t.services) ? t.services : [];
    const containers = Array.isArray(t.containers) ? t.containers : [];
    const pm2 = Array.isArray(t.pm2) ? t.pm2 : [];

    const chips = [
      { label: 'Whole server', val: '' },
      ...websites.map((w) => ({ label: w.name, val: w.name })),
    ];

    const chipsHtml = chips.map((c) => {
      const active = targetInput.trim() === c.val;
      return `<button type="button" class="inv-chip ${active ? 'on' : ''}" data-inv-chip="${App.esc(c.val)}">${App.esc(c.label)}</button>`;
    }).join('');

    const combined = [
      ...services.map((s) => ({ kind: 'service', name: s.name, state: s.state, desc: s.description })),
      ...containers.map((c) => ({ kind: 'docker', name: c.name, state: c.state, desc: '' })),
      ...pm2.map((p) => ({ kind: 'pm2', name: p.name, state: p.state, desc: '' })),
    ];

    const q = targetSearch.trim().toLowerCase();
    const filtered = combined.filter((item) => {
      if (!q) return true;
      return item.name.toLowerCase().includes(q)
        || String(item.desc || '').toLowerCase().includes(q)
        || item.kind.toLowerCase().includes(q);
    });

    const listHtml = filtered.length
      ? filtered.slice(0, 80).map((item) => {
        const active = targetInput.trim() === item.name;
        return `
          <button type="button" class="inv-target-btn ${active ? 'on' : ''}" data-inv-pick="${App.esc(item.name)}" title="${App.esc(item.desc || item.kind)}">
            <span class="inv-state-dot ${stateDotClass(item.state)}"></span>
            <span style="overflow:hidden;text-overflow:ellipsis">${App.esc(item.name)}</span>
            <span class="muted" style="font-size:11px">${App.esc(item.state || item.kind)}</span>
          </button>`;
      }).join('')
      : '<span class="muted" style="font-size:12px">No matching services, containers, or PM2 apps.</span>';

    box.innerHTML = `
      <div class="inv-chips" role="group" aria-label="Quick targets">${chipsHtml}</div>
      ${combined.length ? `
        <div class="inv-targets-box">
          <input id="invTargetSearch" placeholder="Search services, Docker containers, PM2 apps…" value="${App.esc(targetSearch)}" style="width:100%;padding:6px 10px;font-size:12px">
          <div class="inv-targets-list">${listHtml}</div>
        </div>` : ''}`;

    box.querySelectorAll('[data-inv-chip]').forEach((btn) => {
      btn.onclick = () => selectTarget(btn.dataset.invChip);
    });
    box.querySelectorAll('[data-inv-pick]').forEach((btn) => {
      btn.onclick = () => selectTarget(btn.dataset.invPick);
    });
    const searchEl = box.querySelector('#invTargetSearch');
    if (searchEl) {
      searchEl.oninput = () => {
        targetSearch = searchEl.value;
        const pos = searchEl.selectionStart;
        renderTargetsPicker();
        const nextEl = activeRoot && activeRoot.querySelector('#invTargetSearch');
        if (nextEl) {
          nextEl.focus();
          if (pos !== null) nextEl.setSelectionRange(pos, pos);
        }
      };
    }
  }

  function selectTarget(val) {
    targetInput = val || '';
    const inp = activeRoot && activeRoot.querySelector('#invTargetIn');
    if (inp) inp.value = targetInput;
    renderTargetsPicker();
  }

  // --------------------------------------------------------------------------- Output Panels

  function renderOutput() {
    if (!activeRoot) return;
    const out = activeRoot.querySelector('#invOut');
    if (!out) return;

    if (running) {
      const msg = PROGRESS_STEPS[stepIndex % PROGRESS_STEPS.length];
      out.innerHTML = `
        <div class="inv-card inv-progress inv-fade">
          <div class="inv-progress-row">
            <span class="inv-spinner" aria-hidden="true"></span>
            <span id="invStepTxt">${App.esc(msg)}</span>
          </div>
          <div class="skel" style="height:14px;width:72%"></div>
          <div class="skel" style="height:14px;width:54%"></div>
        </div>`;
      return;
    }

    if (lastError) {
      out.innerHTML = `
        <div class="inv-err-box inv-fade">
          <span>${App.esc(lastError)}</span>
          <button type="button" id="invRetryRun">Retry</button>
        </div>`;
      const rb = out.querySelector('#invRetryRun');
      if (rb) rb.onclick = () => runInvestigation();
      return;
    }

    if (!lastReport) {
      out.innerHTML = '';
      return;
    }

    const r = lastReport;
    const st = statusMeta(r.status);
    const tookTxt = r.took_ms !== undefined && r.took_ms !== null
      ? (r.took_ms >= 1000 ? `${(r.took_ms / 1000).toFixed(1)} s` : `${Math.round(r.took_ms)} ms`)
      : '';
    const winTxt = r.window && r.window.minutes ? `Last ${r.window.minutes >= 60 ? `${r.window.minutes / 60} h` : `${r.window.minutes} min`}` : '';

    // 1) Answer card
    const answerHtml = `
      <div class="inv-card inv-answer ${st.cls}">
        <div class="inv-status-head">
          <div class="inv-status-badge">
            <span class="inv-status-icon ${st.cls}" aria-hidden="true">${st.icon}</span>
            <span>${App.esc(st.label)}</span>
          </div>
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
            <span class="pill ok">read-only - nothing was changed</span>
            ${tookTxt ? `<span class="pill inv-num">${App.esc(tookTxt)}</span>` : ''}
            <button type="button" id="invCopyBtn">Copy report</button>
          </div>
        </div>
        <div class="inv-summary">${App.esc(r.summary || 'No summary provided.')}</div>
        <div class="muted" style="font-size:12px">
          Target: <b>${App.esc(formatTargetSummary(r.target))}</b>
          ${winTxt ? ` · Window: <b>${App.esc(winTxt)}</b>` : ''}
          ${r.symptom ? ` · Symptom: <b>${App.esc(r.symptom)}</b>` : ''}
        </div>
      </div>`;

    // 2) Likely causes
    const hyps = Array.isArray(r.hypotheses) ? r.hypotheses : [];
    const hypsHtml = hyps.length
      ? hyps.map((h) => {
        const lvl = String(h.level || 'low').toLowerCase();
        const barCls = lvl === 'high' ? 'high' : (lvl === 'medium' ? 'medium' : 'low');
        const conf = Math.max(0, Math.min(100, Number(h.confidence) || 0));
        const cites = (Array.isArray(h.evidence) ? h.evidence : []).map((evId) =>
          `<button type="button" class="inv-cite" data-jump-ev="${App.esc(evId)}">${App.esc(evId)}</button>`
        ).join('');
        const hGaps = (Array.isArray(h.gaps) && h.gaps.length)
          ? `<div class="inv-gaps-italic">Unknown: ${App.esc(h.gaps.join('; '))}</div>`
          : '';
        return `
          <div class="inv-hyp">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
              <div class="sys-title">${App.esc(h.title || 'Hypothesis')}</div>
              <span class="pill ${barCls === 'high' ? 'ok' : (barCls === 'medium' ? 'warn' : '')} inv-num">${conf}% (${App.esc(lvl)})</span>
            </div>
            <div class="inv-conf-bar"><i class="${barCls}" style="width:${conf}%"></i></div>
            ${h.explain ? `<div class="sys-sub" style="color:var(--text);font-size:13px">${App.esc(h.explain)}</div>` : ''}
            ${cites ? `<div class="inv-cite-row"><span class="muted" style="font-size:12px">Based on:</span>${cites}</div>` : ''}
            ${hGaps}
          </div>`;
      }).join('')
      : '<div class="muted">No specific fault hypotheses identified.</div>';

    // 3) Timeline
    const allTl = Array.isArray(r.timeline) ? r.timeline : [];
    const visibleTl = (!showAllTimeline && allTl.length > 25) ? allTl.slice(-25) : allTl;
    const tlHtml = visibleTl.length
      ? `
        <div class="inv-tl">
          ${visibleTl.map((item) => {
            const lvl = levelColorClass(item.level);
            const anchorTag = item.anchor === 'first_anomaly'
              ? '<div class="inv-anchor-tag first_anomaly">First sign of trouble</div>'
              : (item.anchor === 'last_change'
                ? '<div class="inv-anchor-tag last_change">Last change before it</div>'
                : '');
            return `
              <div class="inv-tl-item">
                <span class="inv-tl-dot ${lvl}"></span>
                ${anchorTag}
                <div style="display:flex;flex-wrap:wrap;align-items:center;gap:6px;font-size:12px">
                  <span class="sys-mono">${App.esc(fmtUtc(item.ts, item.time))}</span>
                  ${item.source ? `<span class="pill">${App.esc(item.source)}</span>` : ''}
                  ${item.kind ? `<span class="muted">${App.esc(item.kind)}</span>` : ''}
                </div>
                <div style="margin-top:3px;font-size:13px;word-break:break-word">${App.esc(item.text || '')}</div>
              </div>`;
          }).join('')}
        </div>
        ${allTl.length > 25 ? `
          <div style="margin-top:8px">
            <button type="button" id="invTlToggleBtn">${showAllTimeline ? 'Show last 25' : `Show all (${allTl.length})`}</button>
          </div>` : ''}`
      : '<div class="muted">No timeline events recorded in this window.</div>';

    // 4) Evidence
    const allEv = Array.isArray(r.evidence) ? r.evidence : [];
    const filteredEv = onlyProblems
      ? allEv.filter((e) => e.level === 'warn' || e.level === 'bad')
      : allEv;
    const evHtml = filteredEv.length
      ? filteredEv.map((ev) => {
        const lvl = levelColorClass(ev.level);
        return `
          <div class="inv-ev-row ${lvl}" data-ev-id="${App.esc(ev.id)}">
            <div class="inv-ev-meta">
              <span class="pill ${lvl}">${App.esc(ev.id)}</span>
              <span class="sys-mono">${App.esc(fmtUtc(ev.ts, ev.time))}</span>
              ${ev.source ? `<span class="pill">${App.esc(ev.source)}</span>` : ''}
              ${ev.tag ? `<span class="muted">${App.esc(ev.tag)}</span>` : ''}
            </div>
            <div class="inv-ev-text">${App.esc(ev.text || '')}</div>
          </div>`;
      }).join('')
      : `<div class="muted">${onlyProblems ? 'No warning or error evidence items.' : 'No evidence collected.'}</div>`;

    // Gaps & Next actions
    const gaps = Array.isArray(r.gaps) ? r.gaps : [];
    const gapsHtml = gaps.length
      ? `
        <div class="inv-card">
          <div class="sys-title" style="margin-bottom:6px">What we could not see</div>
          <ul style="margin:0;padding-left:18px;color:var(--muted);font-size:13px">
            ${gaps.map((g) => `<li style="margin-bottom:4px">${App.esc(g)}</li>`).join('')}
          </ul>
        </div>`
      : '';

    const actions = Array.isArray(r.next_actions) ? r.next_actions : [];
    const actionsHtml = actions.length
      ? `
        <div class="inv-card">
          <div class="sys-title" style="margin-bottom:4px">Next steps</div>
          <div class="inv-actions">
            ${actions.map((act, idx) => {
              const kind = act.kind || 'read-only';
              const cls = kind === 'approval' ? 'approval' : (kind === 'preview' ? 'preview' : 'read-only');
              const lockPrefix = kind === 'approval' ? '🔒 ' : '';
              const suffix = kind === 'approval' ? ' <span style="font-weight:400;opacity:0.9">(needs your approval)</span>' : '';
              return `<button type="button" class="inv-act-btn ${cls}" data-next-act="${idx}">${lockPrefix}${App.esc(act.label || 'Open')}${suffix}</button>`;
            }).join('')}
          </div>
        </div>`
      : '';

    out.innerHTML = `
      <div class="inv-fade">
        ${answerHtml}
        <div class="inv-card">
          <div class="sys-head" style="margin-bottom:4px">
            <div class="sys-title">Likely causes</div>
            <span class="pill">${hyps.length}</span>
          </div>
          ${hypsHtml}
        </div>
        <div class="inv-card">
          <div class="sys-head" style="margin-bottom:4px">
            <div class="sys-title">Timeline (UTC)</div>
            <span class="pill">${allTl.length}</span>
          </div>
          ${tlHtml}
        </div>
        <div class="inv-card">
          <div class="sys-head" style="margin-bottom:4px">
            <div class="sys-title">Evidence (facts)</div>
            <div style="display:flex;align-items:center;gap:8px">
              <label class="mon-switch" style="font-size:12px">
                <input id="invOnlyProblems" type="checkbox" ${onlyProblems ? 'checked' : ''}>
                only problems
              </label>
              <span class="pill">${filteredEv.length}/${allEv.length}</span>
            </div>
          </div>
          <div class="inv-ev-list">${evHtml}</div>
        </div>
        ${gapsHtml}
        ${actionsHtml}
      </div>`;

    bindOutputEvents(out, r);
  }

  function bindOutputEvents(out, r) {
    const copyBtn = out.querySelector('#invCopyBtn');
    if (copyBtn) {
      copyBtn.onclick = async () => {
        const txt = buildPlainTextReport(r);
        try {
          await navigator.clipboard.writeText(txt);
          App.toast('Report copied to clipboard');
        } catch (e) {
          App.toast('Clipboard unavailable');
        }
      };
    }

    const tlToggle = out.querySelector('#invTlToggleBtn');
    if (tlToggle) {
      tlToggle.onclick = () => {
        showAllTimeline = !showAllTimeline;
        renderOutput();
      };
    }

    const probChk = out.querySelector('#invOnlyProblems');
    if (probChk) {
      probChk.onchange = () => {
        onlyProblems = probChk.checked;
        renderOutput();
      };
    }

    out.querySelectorAll('[data-jump-ev]').forEach((btn) => {
      btn.onclick = () => {
        const evId = btn.dataset.jumpEv;
        const findRow = () => Array.from((activeRoot || out).querySelectorAll('[data-ev-id]'))
          .find((el) => el.dataset.evId === evId);
        let row = findRow();
        if (!row && onlyProblems) {
          onlyProblems = false;
          renderOutput();
          row = findRow();
        }
        if (row) {
          row.scrollIntoView({ behavior: 'smooth', block: 'center' });
          row.classList.remove('flash');
          void row.offsetWidth;
          row.classList.add('flash');
          setTimeout(() => row.classList.remove('flash'), 1600);
        }
      };
    });

    const actions = Array.isArray(r.next_actions) ? r.next_actions : [];
    out.querySelectorAll('[data-next-act]').forEach((btn) => {
      btn.onclick = () => {
        const act = actions[Number(btn.dataset.nextAct)];
        if (!act) return;
        if (act.tab === 'health') {
          if (window.HostHealth && window.HostHealth.open) {
            window.HostHealth.open(act.sub || 'overview');
          }
        } else if (act.tab === 'sys' || act.tab === 'ports' || act.tab === 'files' || act.tab === 'term') {
          if (typeof window.showTab === 'function') {
            window.showTab(act.tab);
          }
        }
      };
    });
  }

  // --------------------------------------------------------------------------- Actions & Lifecycle

  async function loadTargets(force = false) {
    if (targetsCache && !force) {
      renderTargetsPicker();
      return;
    }
    targetsError = '';
    renderTargetsPicker();
    try {
      targetsCache = await api('api/investigate/targets');
    } catch (e) {
      if (e.cancelled) return;
      targetsError = e.message || 'Failed to load targets';
    }
    renderTargetsPicker();
  }

  async function runInvestigation() {
    const mySeq = ++runSeq;
    running = true;
    lastError = '';
    showAllTimeline = false;
    stepIndex = 0;
    stopProgressTimer();

    const goBtn = activeRoot && activeRoot.querySelector('#invGoBtn');
    if (goBtn) goBtn.disabled = true;

    renderOutput();
    stepTimer = setInterval(() => {
      if (!activeRoot || !activeRoot.isConnected) {
        stopProgressTimer();
        return;
      }
      stepIndex += 1;
      const el = activeRoot.querySelector('#invStepTxt');
      if (el) el.textContent = PROGRESS_STEPS[stepIndex % PROGRESS_STEPS.length];
    }, 1300);

    try {
      const res = await api('api/investigate', {
        method: 'POST',
        body: JSON.stringify({
          target: targetInput.trim(),
          symptom: symptomVal,
          window_minutes: Number(windowMinutes) || 60,
        }),
      });
      if (mySeq !== runSeq) return;
      lastReport = res;
    } catch (e) {
      if (mySeq !== runSeq) return;
      if (!e.cancelled) {
        lastError = e.message || 'Investigation failed';
      }
    } finally {
      if (mySeq === runSeq) {
        running = false;
        stopProgressTimer();
        if (goBtn && goBtn.isConnected) goBtn.disabled = false;
        renderOutput();
      }
    }
  }

  function render(el) {
    if (!el) return;
    activeRoot = el;

    el.innerHTML = `
      <div class="inv-wrap inv-fade">
        <div class="inv-card">
          <div class="inv-header">
            <h2>What is wrong?</h2>
            <div class="muted">Pick a website, service, container, or leave blank for the whole server.</div>
          </div>

          <div id="invPickerArea"></div>

          <form id="invForm" class="inv-controls">
            <div class="mon-field">
              <label for="invTargetIn">Target (domain, service, container, port)</label>
              <input id="invTargetIn" value="${App.esc(targetInput)}" placeholder="Leave blank for whole server, or type e.g. nginx.service" spellcheck="false" autocapitalize="off">
            </div>
            <div class="mon-field">
              <label for="invSymptomIn">Symptom (optional)</label>
              <select id="invSymptomIn">
                <option value="">Any symptom</option>
                <option value="Site will not load" ${symptomVal === 'Site will not load' ? 'selected' : ''}>Site will not load</option>
                <option value="502 / 503 error" ${symptomVal === '502 / 503 error' ? 'selected' : ''}>502 / 503 error</option>
                <option value="Slow" ${symptomVal === 'Slow' ? 'selected' : ''}>Slow</option>
                <option value="App keeps restarting" ${symptomVal === 'App keeps restarting' ? 'selected' : ''}>App keeps restarting</option>
                <option value="Other" ${symptomVal === 'Other' ? 'selected' : ''}>Other</option>
              </select>
            </div>
            <div class="mon-field">
              <label for="invWindowIn">Look back</label>
              <select id="invWindowIn">
                <option value="30" ${windowMinutes === 30 ? 'selected' : ''}>30 min</option>
                <option value="60" ${windowMinutes === 60 ? 'selected' : ''}>1 h</option>
                <option value="360" ${windowMinutes === 360 ? 'selected' : ''}>6 h</option>
                <option value="1440" ${windowMinutes === 1440 ? 'selected' : ''}>24 h</option>
              </select>
            </div>
            <button type="submit" id="invGoBtn" class="primary inv-go-btn" ${running ? 'disabled' : ''}>Investigate</button>
          </form>
        </div>

        <div id="invOut"></div>
      </div>`;

    const targetEl = el.querySelector('#invTargetIn');
    const symEl = el.querySelector('#invSymptomIn');
    const winEl = el.querySelector('#invWindowIn');

    targetEl.oninput = () => {
      targetInput = targetEl.value;
      renderTargetsPicker();
    };
    symEl.onchange = () => { symptomVal = symEl.value; };
    winEl.onchange = () => { windowMinutes = parseInt(winEl.value, 10) || 60; };
    el.querySelector('#invForm').onsubmit = (e) => {
      e.preventDefault();
      targetInput = targetEl.value;
      symptomVal = symEl.value;
      windowMinutes = parseInt(winEl.value, 10) || 60;
      runInvestigation();
    };

    loadTargets(false);
    renderOutput();
  }

  function open(target) {
    targetInput = target ? String(target) : '';
    lastError = '';
    if (window.HostHealth && window.HostHealth.open) {
      window.HostHealth.open('investigate');
    }
    const inp = activeRoot && activeRoot.querySelector('#invTargetIn');
    if (inp) inp.value = targetInput;
    renderTargetsPicker();
    runInvestigation();
  }

  window.HostInvestigate = {
    render,
    open,
  };
})();
