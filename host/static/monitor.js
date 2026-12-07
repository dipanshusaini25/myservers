// Host Monitor & Changes UI: live metrics, SVG charts, alerts, website checks, alert rules, audit ledger.
'use strict';

(() => {
  const REFRESH_MS = 30000;
  const RANGES = ['1h', '6h', '24h', '7d'];

  let currentRange = '1h';
  let refreshTimer = null;
  let activeRoot = null;
  let metricsData = null;
  let statusData = null;
  let changesFilter = '';
  let changesCache = { verify: null, entries: [] };
  let isLoadingMetrics = false;

  const api = (path, options) => App.authedApi(path, options);

  // --------------------------------------------------------------------------- Helpers

  function fmtGB(bytes) {
    if (bytes === null || bytes === undefined || !Number.isFinite(Number(bytes))) return '--';
    return `${(Number(bytes) / (1024 ** 3)).toFixed(1)} GB`;
  }

  function fmtPct(v) {
    if (v === null || v === undefined || !Number.isFinite(Number(v))) return '--';
    return `${Number(v).toFixed(1)}%`;
  }

  function fmtRate(bps) {
    if (bps === null || bps === undefined || !Number.isFinite(Number(bps))) return '--';
    const n = Math.max(0, Number(bps));
    if (n < 1024) return `${Math.round(n)} B/s`;
    const units = ['KB/s', 'MB/s', 'GB/s'];
    let v = n;
    for (const u of units) {
      v /= 1024;
      if (v < 1024 || u === 'GB/s') return `${v >= 100 ? v.toFixed(0) : v.toFixed(1)} ${u}`;
    }
    return `${Math.round(n)} B/s`;
  }

  function fmtCompactRate(bps) {
    if (bps === null || bps === undefined || !Number.isFinite(Number(bps))) return '--';
    const n = Math.max(0, Number(bps));
    if (n < 1024) return `${Math.round(n)} B/s`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB/s`;
    if (n < 1024 ** 3) return `${(n / (1024 * 1024)).toFixed(1)} MB/s`;
    return `${(n / (1024 ** 3)).toFixed(1)} GB/s`;
  }

  function fmtTimeAgo(ts) {
    if (!ts) return '-';
    const sec = Math.max(0, Math.floor(Date.now() / 1000 - Number(ts)));
    if (sec < 60) return `${sec}s ago`;
    if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
    if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
    return `${Math.floor(sec / 86400)}d ago`;
  }

  function fmtAxisTime(ts, range) {
    const d = new Date(Number(ts) * 1000);
    if (range === '7d') {
      return d.toLocaleDateString([], { weekday: 'short' });
    }
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
  }

  function fmtExactTime(ts, range) {
    const d = new Date(Number(ts) * 1000);
    if (range === '7d') {
      return `${d.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' })} ${d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false })}`;
    }
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
  }

  function levelForPct(pct) {
    if (pct === null || pct === undefined || !Number.isFinite(Number(pct))) return 'ok';
    const n = Number(pct);
    if (n >= 90) return 'bad';
    if (n >= 80) return 'warn';
    return 'ok';
  }

  function strokeForPct(pct) {
    const lvl = levelForPct(pct);
    if (lvl === 'bad') return '#ff6b6b';
    if (lvl === 'warn') return '#f0b429';
    return '#3b82f6';
  }

  function fieldIndexMap(fields) {
    const fallback = ['ts', 'cpu', 'iowait', 'steal', 'load1', 'mem', 'swap', 'disk', 'rx', 'tx', 'psi_mem', 'psi_io'];
    const list = Array.isArray(fields) && fields.length ? fields : fallback;
    const map = {};
    list.forEach((name, idx) => { map[name] = idx; });
    return map;
  }

  function valAt(point, idxMap, key) {
    if (!Array.isArray(point)) return null;
    const idx = idxMap[key];
    if (idx === undefined) return null;
    const v = point[idx];
    return v === null || v === undefined || !Number.isFinite(Number(v)) ? null : Number(v);
  }

  function errBannerHtml(msg, retryId) {
    return `
      <div class="mon-err-box">
        <span>${App.esc(msg || 'Request failed')}</span>
        <button type="button" id="${App.esc(retryId)}">Retry</button>
      </div>`;
  }

  function investigateTargetForAlert(alert) {
    const key = String(alert && alert.key ? alert.key : '');
    if (key.startsWith('unit:')) return key.slice(5);
    if (key.startsWith('check:')) {
      const rest = key.slice(6);
      const checks = (statusData && (statusData.checks || (statusData.config && statusData.config.checks))) || [];
      const match = checks.find((c) => String(c.id || '') === rest || String(c.url || '') === rest);
      const rawUrl = (match && match.url) || rest;
      try {
        return new URL(rawUrl).host || rest;
      } catch (e) {
        return rawUrl;
      }
    }
    return '';
  }

  // --------------------------------------------------------------------------- Sparkline & Charts

  function buildPath(coords) {
    let d = '';
    let penDown = false;
    for (let i = 0; i < coords.length; i++) {
      const pt = coords[i];
      if (!pt) {
        penDown = false;
        continue;
      }
      if (!penDown) {
        d += `M${pt.x.toFixed(1)},${pt.y.toFixed(1)}`;
        penDown = true;
      } else {
        d += ` L${pt.x.toFixed(1)},${pt.y.toFixed(1)}`;
      }
    }
    return d;
  }

  function renderSparklineSvg(values, maxY, stroke) {
    const W = 100;
    const H = 26;
    const pad = 2;
    const valid = values.filter((v) => v !== null);
    if (!valid.length) {
      return `<svg class="mon-spark" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none"><line x1="0" y1="${H - 2}" x2="${W}" y2="${H - 2}" stroke="rgba(255,255,255,0.08)" stroke-width="1"/></svg>`;
    }
    const ceiling = maxY > 0 ? maxY : Math.max(1, ...valid) * 1.15;
    const n = values.length;
    const coords = values.map((v, i) => {
      if (v === null) return null;
      const x = n === 1 ? W / 2 : (i / (n - 1)) * W;
      const y = pad + (H - pad * 2) * (1 - Math.min(1, Math.max(0, v / ceiling)));
      return { x, y };
    });
    const d = buildPath(coords);
    const singleDots = coords.filter((pt, i) => pt && !coords[i - 1] && !coords[i + 1])
      .map((pt) => `<circle cx="${pt.x.toFixed(1)}" cy="${pt.y.toFixed(1)}" r="1.6" fill="${stroke}"/>`).join('');
    return `
      <svg class="mon-spark" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" aria-hidden="true">
        <path d="${d}" fill="none" stroke="${stroke}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
        ${singleDots}
      </svg>`;
  }

  function niceCeiling(maxVal) {
    if (!maxVal || maxVal <= 0) return 1024;
    const pow = Math.pow(1024, Math.floor(Math.log(maxVal) / Math.log(1024)));
    const scaled = maxVal / pow;
    const steps = [1, 2, 5, 10, 20, 50, 100, 250, 500, 1024];
    for (const s of steps) {
      if (s >= scaled * 1.1) return s * pow;
    }
    return Math.ceil(scaled * 1.1) * pow;
  }

  function renderChartCard(cfg) {
    const { id, title, currentText, series, maxY, yFormatter, points, idxMap, range } = cfg;
    const W = 360;
    const H = 158;
    const padL = 42;
    const padR = 10;
    const padT = 10;
    const padB = 24;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;

    const tsList = points.map((p) => valAt(p, idxMap, 'ts')).filter((v) => v !== null);
    const minTs = tsList.length ? Math.min(...tsList) : 0;
    const maxTs = tsList.length ? Math.max(...tsList) : 0;
    const spanTs = maxTs - minTs;

    const xFor = (pt, i) => {
      if (points.length <= 1) return padL + plotW / 2;
      const t = valAt(pt, idxMap, 'ts');
      if (t !== null && spanTs > 0) return padL + ((t - minTs) / spanTs) * plotW;
      return padL + (i / (points.length - 1)) * plotW;
    };

    const gridFracs = [0.25, 0.5, 0.75];
    const gridHtml = gridFracs.map((f) => {
      const y = padT + plotH * (1 - f);
      const label = yFormatter(maxY * f);
      return `
        <line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="rgba(255,255,255,0.08)" stroke-dasharray="2,3"/>
        <text x="${padL - 5}" y="${(y + 3).toFixed(1)}" text-anchor="end" fill="#8b96a5" font-size="9.5">${App.esc(label)}</text>`;
    }).join('');

    // X axis labels (up to 4 ticks)
    let xTicksHtml = '';
    if (points.length >= 2) {
      const count = Math.min(4, points.length);
      for (let k = 0; k < count; k++) {
        const idx = count === 1 ? 0 : Math.round((k / (count - 1)) * (points.length - 1));
        const t = valAt(points[idx], idxMap, 'ts');
        if (t === null) continue;
        const x = xFor(points[idx], idx);
        const anchor = k === 0 ? 'start' : (k === count - 1 ? 'end' : 'middle');
        xTicksHtml += `<text x="${x.toFixed(1)}" y="${H - 5}" text-anchor="${anchor}" fill="#8b96a5" font-size="9.5">${App.esc(fmtAxisTime(t, range))}</text>`;
      }
    }

    const pathsHtml = series.map((s) => {
      const coords = points.map((p, i) => {
        const v = valAt(p, idxMap, s.key);
        if (v === null) return null;
        const x = xFor(p, i);
        const clamped = Math.max(0, Math.min(maxY, v));
        const y = padT + plotH * (1 - clamped / maxY);
        return { x, y };
      });
      const d = buildPath(coords);
      const dots = coords.filter((pt, i) => pt && !coords[i - 1] && !coords[i + 1])
        .map((pt) => `<circle cx="${pt.x.toFixed(1)}" cy="${pt.y.toFixed(1)}" r="2" fill="${s.color}" opacity="${s.opacity || 1}"/>`).join('');
      return `
        <path d="${d}" fill="none" stroke="${s.color}" stroke-width="${s.width || 2}" stroke-opacity="${s.opacity || 1}" stroke-linecap="round" stroke-linejoin="round"/>
        ${dots}`;
    }).join('');

    const legendHtml = series.map((s) =>
      `<span><i style="background:${s.color};opacity:${s.opacity || 1}"></i>${App.esc(s.label)}</span>`
    ).join('');

    return `
      <div class="mon-card mon-chart-card" data-chart-id="${App.esc(id)}">
        <div class="mon-chart-head">
          <div class="mon-chart-title">
            <span>${App.esc(title)}</span>
            <span class="mon-legend">${legendHtml}</span>
          </div>
          <div class="mon-chart-cur mon-num">${App.esc(currentText)}</div>
        </div>
        <div class="mon-svg-wrap">
          <div class="mon-tooltip" hidden></div>
          <svg class="mon-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
            <line x1="${padL}" y1="${padT + plotH}" x2="${W - padR}" y2="${padT + plotH}" stroke="rgba(255,255,255,0.12)"/>
            ${gridHtml}
            ${xTicksHtml}
            ${pathsHtml}
            <line class="mon-xhair" x1="0" y1="${padT}" x2="0" y2="${padT + plotH}" stroke="#9ec5ff" stroke-width="1" stroke-dasharray="3,2" hidden/>
            ${series.map((s) => `<circle class="mon-xdot" data-series="${App.esc(s.key)}" cx="0" cy="0" r="3.5" fill="${s.color}" stroke="#0d1014" stroke-width="1.5" hidden/>`).join('')}
          </svg>
        </div>
      </div>`;
  }

  function bindChartInteractions(container, points, idxMap, range, chartDefs) {
    if (!points || !points.length) return;
    const W = 360;
    const H = 158;
    const padL = 42;
    const padR = 10;
    const padT = 10;
    const padB = 24;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;

    const tsList = points.map((p) => valAt(p, idxMap, 'ts')).filter((v) => v !== null);
    const minTs = tsList.length ? Math.min(...tsList) : 0;
    const maxTs = tsList.length ? Math.max(...tsList) : 0;
    const spanTs = maxTs - minTs;

    const xCoords = points.map((pt, i) => {
      if (points.length <= 1) return padL + plotW / 2;
      const t = valAt(pt, idxMap, 'ts');
      if (t !== null && spanTs > 0) return padL + ((t - minTs) / spanTs) * plotW;
      return padL + (i / (points.length - 1)) * plotW;
    });

    chartDefs.forEach((cfg) => {
      const card = container.querySelector(`[data-chart-id="${cfg.id}"]`);
      if (!card) return;
      const wrap = card.querySelector('.mon-svg-wrap');
      const svg = card.querySelector('.mon-svg');
      const xhair = card.querySelector('.mon-xhair');
      const tip = card.querySelector('.mon-tooltip');
      const dots = {};
      cfg.series.forEach((s) => {
        dots[s.key] = card.querySelector(`.mon-xdot[data-series="${s.key}"]`);
      });

      const hide = () => {
        xhair.setAttribute('hidden', '');
        tip.hidden = true;
        Object.values(dots).forEach((d) => d && d.setAttribute('hidden', ''));
      };

      const updateAt = (clientX) => {
        const rect = svg.getBoundingClientRect();
        if (!rect.width) return;
        const svgX = ((clientX - rect.left) / rect.width) * W;
        let bestIdx = 0;
        let bestDist = Infinity;
        for (let i = 0; i < xCoords.length; i++) {
          const dist = Math.abs(xCoords[i] - svgX);
          if (dist < bestDist) {
            bestDist = dist;
            bestIdx = i;
          }
        }
        const px = xCoords[bestIdx];
        const pt = points[bestIdx];
        const ts = valAt(pt, idxMap, 'ts');
        xhair.setAttribute('x1', px.toFixed(1));
        xhair.setAttribute('x2', px.toFixed(1));
        xhair.removeAttribute('hidden');

        const parts = [];
        cfg.series.forEach((s) => {
          const v = valAt(pt, idxMap, s.key);
          const dot = dots[s.key];
          if (v === null) {
            if (dot) dot.setAttribute('hidden', '');
            parts.push(`${s.label}: --`);
          } else {
            const clamped = Math.max(0, Math.min(cfg.maxY, v));
            const py = padT + plotH * (1 - clamped / cfg.maxY);
            if (dot) {
              dot.setAttribute('cx', px.toFixed(1));
              dot.setAttribute('cy', py.toFixed(1));
              dot.removeAttribute('hidden');
            }
            parts.push(`${s.label}: ${cfg.yFormatter(v)}`);
          }
        });

        tip.textContent = `${ts !== null ? fmtExactTime(ts, range) : ''} · ${parts.join(' · ')}`;
        tip.hidden = false;
        const pct = px / W;
        if (pct > 0.55) {
          tip.style.left = 'auto';
          tip.style.right = `${Math.max(4, (1 - pct) * rect.width + 8)}px`;
        } else {
          tip.style.right = 'auto';
          tip.style.left = `${Math.max(4, pct * rect.width + 8)}px`;
        }
      };

      wrap.onpointerdown = (e) => updateAt(e.clientX);
      wrap.onpointermove = (e) => {
        if (e.pointerType === 'mouse' || e.buttons > 0) updateAt(e.clientX);
      };
      wrap.onpointerleave = (e) => {
        if (e.pointerType === 'mouse') hide();
      };
    });
  }

  // --------------------------------------------------------------------------- Render Sections

  function renderMetricsSection() {
    const sec = activeRoot && activeRoot.querySelector('#monMetricsArea');
    if (!sec) return;
    if (!metricsData) {
      sec.innerHTML = `
        <div class="mon-tiles">
          <div class="mon-tile skel" style="height:102px"></div>
          <div class="mon-tile skel" style="height:102px"></div>
          <div class="mon-tile skel" style="height:102px"></div>
          <div class="mon-tile skel" style="height:102px"></div>
        </div>
        <div class="mon-card skel skel-card"></div>`;
      return;
    }
    if (metricsData._error) {
      sec.innerHTML = errBannerHtml(`Metrics error: ${metricsData._error}`, 'monRetryMetrics');
      const btn = sec.querySelector('#monRetryMetrics');
      if (btn) btn.onclick = () => fetchMetrics(true);
      return;
    }

    const idxMap = fieldIndexMap(metricsData.fields);
    const points = Array.isArray(metricsData.points) ? metricsData.points : [];
    const cur = metricsData.current || {};
    const curPt = Array.isArray(cur.point) ? cur.point : (points.length ? points[points.length - 1] : null);

    const cpuVal = valAt(curPt, idxMap, 'cpu');
    const stealVal = valAt(curPt, idxMap, 'steal');
    const load1Val = valAt(curPt, idxMap, 'load1');
    const memVal = valAt(curPt, idxMap, 'mem');
    const swapVal = valAt(curPt, idxMap, 'swap');
    const diskVal = valAt(curPt, idxMap, 'disk');
    const rxVal = valAt(curPt, idxMap, 'rx');
    const txVal = valAt(curPt, idxMap, 'tx');

    const memUsed = (cur.mem_total != null && cur.mem_available != null)
      ? Math.max(0, Number(cur.mem_total) - Number(cur.mem_available))
      : null;
    const memSub = (memUsed !== null && cur.mem_total != null)
      ? `${fmtGB(memUsed)} of ${fmtGB(cur.mem_total)}`
      : 'Memory usage';
    const diskSub = cur.disk_free != null ? `${fmtGB(cur.disk_free)} free` : 'Root disk usage';
    const cpuSub = [
      load1Val !== null ? `load ${load1Val.toFixed(2)}` : null,
      cur.cpu_count ? `${cur.cpu_count} vCPU` : null,
    ].filter(Boolean).join(' · ') || 'CPU usage';

    const cpuSeries = points.map((p) => valAt(p, idxMap, 'cpu'));
    const memSeries = points.map((p) => valAt(p, idxMap, 'mem'));
    const diskSeries = points.map((p) => valAt(p, idxMap, 'disk'));
    const rxSeries = points.map((p) => valAt(p, idxMap, 'rx'));
    const txSeries = points.map((p) => valAt(p, idxMap, 'tx'));
    const netMaxRaw = Math.max(0, ...rxSeries.filter((v) => v !== null), ...txSeries.filter((v) => v !== null));
    const netMax = niceCeiling(netMaxRaw);

    const rangeBtns = RANGES.map((r) =>
      `<button type="button" data-mon-range="${r}" class="${currentRange === r ? 'on' : ''}">${r}</button>`
    ).join('');

    const sinceNote = metricsData.collecting_since
      ? `Collecting since ${new Date(Number(metricsData.collecting_since) * 1000).toLocaleString()}`
      : 'Auto-refresh 30s';

    let chartsHtml = '';
    let chartDefs = [];
    if (!points.length) {
      chartsHtml = `
        <div class="mon-card mon-empty-charts">
          <div style="font-size:15px;font-weight:600;color:var(--text);margin-bottom:4px">Collecting the first samples - charts appear within a few minutes.</div>
          <div class="muted">Metrics are sampled in the background and refresh automatically every 30 seconds.</div>
        </div>`;
    } else {
      chartDefs = [
        {
          id: 'cpu',
          title: 'CPU %',
          currentText: stealVal !== null ? `${fmtPct(cpuVal)} (steal ${fmtPct(stealVal)})` : fmtPct(cpuVal),
          maxY: 100,
          yFormatter: (v) => `${Math.round(v)}%`,
          series: [
            { key: 'cpu', label: 'CPU', color: '#3b82f6', width: 2 },
            { key: 'steal', label: 'Steal', color: '#a78bfa', width: 1.4, opacity: 0.65 },
          ],
          points,
          idxMap,
          range: currentRange,
        },
        {
          id: 'mem',
          title: 'Memory & Swap %',
          currentText: swapVal !== null ? `${fmtPct(memVal)} · swap ${fmtPct(swapVal)}` : fmtPct(memVal),
          maxY: 100,
          yFormatter: (v) => `${Math.round(v)}%`,
          series: [
            { key: 'mem', label: 'RAM', color: '#3ccf7a', width: 2 },
            { key: 'swap', label: 'Swap', color: '#f0b429', width: 1.5, opacity: 0.75 },
          ],
          points,
          idxMap,
          range: currentRange,
        },
        {
          id: 'disk',
          title: 'Disk %',
          currentText: fmtPct(diskVal),
          maxY: 100,
          yFormatter: (v) => `${Math.round(v)}%`,
          series: [
            { key: 'disk', label: 'Disk', color: '#38bdf8', width: 2 },
          ],
          points,
          idxMap,
          range: currentRange,
        },
        {
          id: 'net',
          title: 'Network I/O',
          currentText: `↓ ${fmtCompactRate(rxVal)} · ↑ ${fmtCompactRate(txVal)}`,
          maxY: netMax,
          yFormatter: (v) => fmtCompactRate(v),
          series: [
            { key: 'rx', label: 'In', color: '#3ccf7a', width: 2 },
            { key: 'tx', label: 'Out', color: '#58a6ff', width: 1.8, opacity: 0.85 },
          ],
          points,
          idxMap,
          range: currentRange,
        },
      ];
      chartsHtml = `<div class="mon-charts">${chartDefs.map(renderChartCard).join('')}</div>`;
    }

    sec.innerHTML = `
      <div class="mon-tiles">
        <div class="mon-tile ${levelForPct(cpuVal)}">
          <div class="mon-tile-top"><span class="mon-tile-label">CPU</span></div>
          <div class="mon-tile-val mon-num">${fmtPct(cpuVal)}</div>
          <div class="mon-tile-sub">${App.esc(cpuSub)}</div>
          ${renderSparklineSvg(cpuSeries, 100, strokeForPct(cpuVal))}
        </div>
        <div class="mon-tile ${levelForPct(memVal)}">
          <div class="mon-tile-top"><span class="mon-tile-label">Memory</span></div>
          <div class="mon-tile-val mon-num">${fmtPct(memVal)}</div>
          <div class="mon-tile-sub">${App.esc(memSub)}</div>
          ${renderSparklineSvg(memSeries, 100, strokeForPct(memVal))}
        </div>
        <div class="mon-tile ${levelForPct(diskVal)}">
          <div class="mon-tile-top"><span class="mon-tile-label">Disk</span></div>
          <div class="mon-tile-val mon-num">${fmtPct(diskVal)}</div>
          <div class="mon-tile-sub">${App.esc(diskSub)}</div>
          ${renderSparklineSvg(diskSeries, 100, strokeForPct(diskVal))}
        </div>
        <div class="mon-tile">
          <div class="mon-tile-top"><span class="mon-tile-label">Network</span></div>
          <div class="mon-tile-val net mon-num">↓ ${App.esc(fmtRate(rxVal))}<br>↑ ${App.esc(fmtRate(txVal))}</div>
          <div class="mon-tile-sub">In / Out per sec</div>
          ${renderSparklineSvg(rxSeries, netMax, '#3ccf7a')}
        </div>
      </div>

      <div class="mon-toolbar">
        <div class="mon-range" role="group" aria-label="Time range">${rangeBtns}</div>
        <span class="mon-meta-note">${isLoadingMetrics ? 'Updating…' : App.esc(sinceNote)}</span>
      </div>

      ${chartsHtml}`;

    sec.querySelectorAll('[data-mon-range]').forEach((btn) => {
      btn.onclick = () => {
        const next = btn.dataset.monRange;
        if (next && next !== currentRange) {
          currentRange = next;
          fetchMetrics(true);
        }
      };
    });

    if (points.length && chartDefs.length) {
      bindChartInteractions(sec, points, idxMap, currentRange, chartDefs);
    }
  }

  function renderStatusSections() {
    const sec = activeRoot && activeRoot.querySelector('#monStatusArea');
    if (!sec) return;
    if (!statusData) {
      sec.innerHTML = `<div class="mon-card skel skel-card"></div><div class="mon-card skel skel-card"></div>`;
      return;
    }
    if (statusData._error) {
      sec.innerHTML = errBannerHtml(`Monitoring status error: ${statusData._error}`, 'monRetryStatus');
      const btn = sec.querySelector('#monRetryStatus');
      if (btn) btn.onclick = () => fetchStatus(true);
      return;
    }

    // Only build the full status DOM once, or rebuild dynamic lists while preserving form input values if user is editing
    const existingFormUrl = sec.querySelector('#monChkUrl');
    const histOpen = !!(sec.querySelector('.mon-details') && sec.querySelector('.mon-details').open);
    const draftCheck = existingFormUrl ? {
      url: existingFormUrl.value,
      name: (sec.querySelector('#monChkName') || {}).value || '',
      interval: (sec.querySelector('#monChkInterval') || {}).value || '60',
      keyword: (sec.querySelector('#monChkKeyword') || {}).value || '',
      testOut: (sec.querySelector('#monChkTestOut') || {}).innerHTML || '',
    } : null;

    const active = Array.isArray(statusData.active) ? statusData.active : [];
    const checks = Array.isArray(statusData.checks) ? statusData.checks : [];
    const history = Array.isArray(statusData.history) ? statusData.history.slice(0, 30) : [];
    const cfg = statusData.config || {};

    // (d) Active alerts
    const activeHtml = active.length
      ? active.map((a, idx) => {
        const sev = String(a.severity || 'warn').toLowerCase();
        const pillCls = sev === 'critical' || sev === 'bad' || sev === 'error' ? 'bad' : (sev === 'info' ? 'info' : 'warn');
        return `
          <div class="mon-alert-item">
            <div class="mon-alert-main">
              <div style="display:flex;flex-wrap:wrap;align-items:center;gap:6px">
                <span class="pill ${pillCls}">${App.esc(a.severity || 'alert')}</span>
                <b>${App.esc(a.title || a.key || 'Alert')}</b>
                <span class="muted" style="font-size:12px">${App.esc(fmtTimeAgo(a.ts))}</span>
              </div>
              ${a.body ? `<div class="sys-sub" style="margin-top:4px">${App.esc(a.body)}</div>` : ''}
              ${a.detail ? `<div class="sys-mono" style="margin-top:3px">${App.esc(a.detail)}</div>` : ''}
            </div>
            <button type="button" data-inv-alert="${idx}">Investigate</button>
          </div>`;
      }).join('')
      : '<div class="muted">All clear — no active alerts right now.</div>';

    // (e) Website checks
    const checksHtml = checks.length
      ? checks.map((c) => {
        const st = c.paused ? 'paused' : (c.state || 'unknown');
        const dotCls = st === 'up' ? 'up' : (st === 'down' ? 'down' : 'paused');
        const uptimeTxt = c.uptime_24h !== null && c.uptime_24h !== undefined ? `${Number(c.uptime_24h).toFixed(1)}%` : '--';
        const avgTxt = c.avg_ms_24h !== null && c.avg_ms_24h !== undefined ? `${Math.round(Number(c.avg_ms_24h))} ms` : '--';
        const recent = Array.isArray(c.recent) ? c.recent.slice(-48) : [];
        const validMs = recent.filter((x) => typeof x === 'number' && x >= 0);
        const maxMs = Math.max(200, ...validMs);
        const padded = Array(Math.max(0, 48 - recent.length)).fill(null).concat(recent);
        const barsHtml = padded.map((ms) => {
          if (ms === null || ms === undefined) return '<span class="mon-bar" style="height:20%"></span>';
          if (ms < 0) return '<span class="mon-bar down" style="height:100%" title="Down"></span>';
          const h = Math.max(18, Math.min(100, Math.round((ms / maxMs) * 100)));
          return `<span class="mon-bar up" style="height:${h}%" title="${Math.round(ms)} ms"></span>`;
        }).join('');
        const lastErr = c.last && !c.last.ok && c.last.error ? `<div class="error" style="margin-top:0">${App.esc(c.last.error)}</div>` : '';

        return `
          <div class="mon-check-row" data-chk-id="${App.esc(c.id || '')}">
            <div class="mon-check-top">
              <div class="mon-check-info">
                <span class="mon-dot ${dotCls}" title="${App.esc(st)}"></span>
                <div style="min-width:0">
                  <div class="sys-title">${App.esc(c.name || c.url)}</div>
                  <div class="sys-mono">${App.esc(c.url)}</div>
                </div>
              </div>
              <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                <span class="pill ${st === 'up' ? 'ok' : (st === 'down' ? 'bad' : '')}">${App.esc(uptimeTxt)} · ${App.esc(avgTxt)}</span>
                <button type="button" data-chk-toggle="${App.esc(c.id || '')}">${c.paused ? 'Resume' : 'Pause'}</button>
                <button type="button" class="danger" data-chk-del="${App.esc(c.id || '')}">Delete</button>
              </div>
            </div>
            ${lastErr}
            <div class="mon-bars48" aria-label="Last 48 checks">${barsHtml}</div>
          </div>`;
      }).join('')
      : '<div class="muted" style="margin-bottom:8px">No website checks configured yet.</div>';

    // (g) History
    const histHtml = history.length
      ? history.map((h) => {
        const state = String(h.state || 'event').toLowerCase();
        const stCls = state === 'firing' ? 'bad' : (state === 'resolved' ? 'ok' : 'info');
        return `
          <div class="hl-row">
            <div style="flex:1;min-width:0">
              <span class="pill ${stCls}">${App.esc(h.state || 'event')}</span>
              <b style="margin-left:4px">${App.esc(h.title || h.key || 'Alert')}</b>
              ${h.body ? `<div class="sys-sub" style="margin-top:2px">${App.esc(h.body)}</div>` : ''}
            </div>
            <span class="muted" style="font-size:12px">${App.esc(fmtTimeAgo(h.ts))}</span>
          </div>`;
      }).join('')
      : '<div class="muted">No recent alert history.</div>';

    sec.innerHTML = `
      <div class="mon-card">
        <div class="sys-head" style="margin-bottom:6px">
          <div class="sys-title">Active Alerts</div>
          <span class="pill ${active.length ? 'bad' : 'ok'}">${active.length} active</span>
        </div>
        ${activeHtml}
      </div>

      <div class="mon-card">
        <div class="sys-head" style="margin-bottom:8px">
          <div>
            <div class="sys-title">Website Checks</div>
            <div class="sys-sub">HTTP/HTTPS uptime and response speed</div>
          </div>
          <span class="pill">${checks.length} configured</span>
        </div>
        <div>${checksHtml}</div>
        <form id="monAddCheckForm" style="margin-top:12px;padding-top:12px;border-top:1px solid var(--line)">
          <div class="sys-title" style="font-size:13px;margin-bottom:6px">Add Website Check</div>
          <div class="mon-form-grid">
            <div class="mon-field">
              <label for="monChkUrl">URL *</label>
              <input id="monChkUrl" type="url" required placeholder="https://example.com" value="${App.esc(draftCheck ? draftCheck.url : '')}">
            </div>
            <div class="mon-field">
              <label for="monChkName">Name (optional)</label>
              <input id="monChkName" placeholder="Main site" value="${App.esc(draftCheck ? draftCheck.name : '')}">
            </div>
            <div class="mon-field">
              <label for="monChkInterval">Check interval</label>
              <select id="monChkInterval">
                <option value="60" ${!draftCheck || draftCheck.interval === '60' ? 'selected' : ''}>1 min</option>
                <option value="300" ${draftCheck && draftCheck.interval === '300' ? 'selected' : ''}>5 min</option>
                <option value="900" ${draftCheck && draftCheck.interval === '900' ? 'selected' : ''}>15 min</option>
              </select>
            </div>
            <div class="mon-field">
              <label for="monChkKeyword">Page must contain text (optional)</label>
              <input id="monChkKeyword" placeholder="e.g. Welcome" value="${App.esc(draftCheck ? draftCheck.keyword : '')}">
            </div>
          </div>
          <div id="monChkTestOut" class="muted" style="margin-top:8px;font-size:12px">${draftCheck ? draftCheck.testOut : ''}</div>
          <div style="display:flex;flex-wrap:wrap;gap:8px;margin-top:10px">
            <button type="button" id="monChkTestBtn">Test</button>
            <button type="submit" id="monChkSaveBtn" class="primary">Save Check</button>
          </div>
        </form>
      </div>

      <div class="mon-card">
        <div class="sys-head" style="margin-bottom:6px">
          <div>
            <div class="sys-title">Alert Rules</div>
            <div class="sys-sub">Alerts reach your phone when notifications are on in the app</div>
          </div>
          <span class="pill ${statusData.hub_connected ? 'ok' : 'warn'}">${statusData.hub_connected ? 'Hub connected' : 'Hub offline'}</span>
        </div>
        <form id="monRulesForm">
          <div class="mon-toggle-row">
            <label class="mon-switch"><input id="ruleEnabled" type="checkbox" ${cfg.enabled ? 'checked' : ''}> <b>Enable monitoring alerts</b></label>
          </div>
          <div class="mon-toggle-row">
            <span>High CPU threshold</span>
            <span class="mon-inline-pair">
              <input id="ruleCpuPct" type="number" min="1" max="100" value="${App.esc(cfg.cpu_pct ?? 90)}"> % for
              <input id="ruleCpuMin" type="number" min="1" max="1440" value="${App.esc(cfg.cpu_minutes ?? 5)}"> min
            </span>
          </div>
          <div class="mon-toggle-row">
            <span>High Memory threshold</span>
            <span class="mon-inline-pair">
              <input id="ruleMemPct" type="number" min="1" max="100" value="${App.esc(cfg.mem_pct ?? 90)}"> % for
              <input id="ruleMemMin" type="number" min="1" max="1440" value="${App.esc(cfg.mem_minutes ?? 5)}"> min
            </span>
          </div>
          <div class="mon-toggle-row">
            <span>Disk usage threshold</span>
            <span class="mon-inline-pair">
              <input id="ruleDiskPct" type="number" min="1" max="100" value="${App.esc(cfg.disk_pct ?? 85)}"> %
            </span>
          </div>
          <div class="mon-toggle-row">
            <label class="mon-switch"><input id="ruleFailedUnits" type="checkbox" ${cfg.failed_units ? 'checked' : ''}> Alert on failed systemd units</label>
          </div>
          <div class="mon-toggle-row">
            <label class="mon-switch"><input id="ruleOom" type="checkbox" ${cfg.oom ? 'checked' : ''}> Alert on kernel OOM killer events</label>
          </div>
          <div class="mon-toggle-row">
            <span>SSL certificate expiry warning</span>
            <span class="mon-inline-pair">
              <input id="ruleCertDays" type="number" min="1" max="365" value="${App.esc(cfg.cert_days ?? 14)}"> days
            </span>
          </div>
          <div style="display:flex;flex-wrap:wrap;gap:8px;margin-top:12px">
            <button type="submit" id="monRulesSaveBtn" class="primary">Save Rules</button>
            <button type="button" id="monTestAlertBtn">Send test alert</button>
          </div>
        </form>
      </div>

      <div class="mon-card">
        <details class="mon-details"${histOpen ? ' open' : ''}>
          <summary>Recent alert history (${history.length})</summary>
          <div style="margin-top:8px">${histHtml}</div>
        </details>
      </div>`;

    bindStatusEvents(sec, active);
  }

  function cloneConfigFromStatus() {
    const c = (statusData && statusData.config) || {};
    return {
      enabled: !!c.enabled,
      cpu_pct: Number(c.cpu_pct ?? 90),
      cpu_minutes: Number(c.cpu_minutes ?? 5),
      mem_pct: Number(c.mem_pct ?? 90),
      mem_minutes: Number(c.mem_minutes ?? 5),
      disk_pct: Number(c.disk_pct ?? 85),
      failed_units: !!c.failed_units,
      oom: !!c.oom,
      cert_days: Number(c.cert_days ?? 14),
      checks: Array.isArray(c.checks) ? c.checks.map((ch) => ({ ...ch })) : [],
    };
  }

  async function saveConfig(nextConfig) {
    const res = await api('api/mon/config', {
      method: 'PUT',
      body: JSON.stringify(nextConfig),
    });
    if (res && res.config && statusData) {
      statusData.config = res.config;
    }
    await fetchStatus(true);
    return res;
  }

  function bindStatusEvents(sec, active) {
    sec.querySelectorAll('[data-inv-alert]').forEach((btn) => {
      btn.onclick = () => {
        const item = active[Number(btn.dataset.invAlert)];
        const target = investigateTargetForAlert(item);
        if (window.HostInvestigate && window.HostInvestigate.open) {
          window.HostInvestigate.open(target);
        }
      };
    });

    sec.querySelectorAll('[data-chk-toggle]').forEach((btn) => {
      btn.onclick = async () => {
        const cid = btn.dataset.chkToggle;
        const nextCfg = cloneConfigFromStatus();
        const ch = nextCfg.checks.find((x) => String(x.id || '') === cid);
        if (!ch) return;
        ch.paused = !ch.paused;
        btn.disabled = true;
        try {
          await saveConfig(nextCfg);
          App.toast(ch.paused ? 'Check paused' : 'Check resumed');
        } catch (e) {
          if (!e.cancelled) App.toast(e.message || 'Failed to update check');
        } finally {
          btn.disabled = false;
        }
      };
    });

    sec.querySelectorAll('[data-chk-del]').forEach((btn) => {
      btn.onclick = async () => {
        const cid = btn.dataset.chkDel;
        const nextCfg = cloneConfigFromStatus();
        const ch = nextCfg.checks.find((x) => String(x.id || '') === cid);
        if (!ch) return;
        const ok = await App.confirmAction('Delete check', `Remove website check for ${ch.name || ch.url}?`, 'Delete', true);
        if (!ok) return;
        nextCfg.checks = nextCfg.checks.filter((x) => String(x.id || '') !== cid);
        try {
          await saveConfig(nextCfg);
          App.toast('Website check deleted');
        } catch (e) {
          if (!e.cancelled) App.toast(e.message || 'Failed to delete check');
        }
      };
    });

    const testBtn = sec.querySelector('#monChkTestBtn');
    const testOut = sec.querySelector('#monChkTestOut');
    if (testBtn) {
      testBtn.onclick = async () => {
        const url = sec.querySelector('#monChkUrl').value.trim();
        const keyword = sec.querySelector('#monChkKeyword').value.trim();
        if (!url) {
          testOut.innerHTML = '<span class="error">Enter a URL first.</span>';
          return;
        }
        testBtn.disabled = true;
        testOut.textContent = 'Testing URL…';
        try {
          const r = await api('api/mon/check-now', {
            method: 'POST',
            body: JSON.stringify({ url, keyword }),
          });
          if (r.ok) {
            testOut.innerHTML = `<span class="pill ok">OK · HTTP ${App.esc(r.status)} · ${Math.round(r.ms || 0)} ms</span>`;
          } else {
            testOut.innerHTML = `<span class="pill bad">Failed${r.status ? ` · HTTP ${App.esc(r.status)}` : ''}</span> <span class="error">${App.esc(r.error || '')}</span>`;
          }
        } catch (e) {
          if (!e.cancelled) testOut.innerHTML = `<span class="error">${App.esc(e.message)}</span>`;
        } finally {
          testBtn.disabled = false;
        }
      };
    }

    const addForm = sec.querySelector('#monAddCheckForm');
    if (addForm) {
      addForm.onsubmit = async (e) => {
        e.preventDefault();
        const url = sec.querySelector('#monChkUrl').value.trim();
        const name = sec.querySelector('#monChkName').value.trim();
        const interval = parseInt(sec.querySelector('#monChkInterval').value, 10) || 60;
        const keyword = sec.querySelector('#monChkKeyword').value.trim();
        if (!url) return;

        const saveBtn = sec.querySelector('#monChkSaveBtn');
        saveBtn.disabled = true;
        try {
          const nextCfg = cloneConfigFromStatus();
          nextCfg.checks.push({
            name: name || url,
            url,
            interval,
            timeout: 10,
            keyword,
            paused: false,
          });
          sec.querySelector('#monChkUrl').value = '';
          sec.querySelector('#monChkName').value = '';
          sec.querySelector('#monChkKeyword').value = '';
          sec.querySelector('#monChkTestOut').innerHTML = '';
          await saveConfig(nextCfg);
          App.toast('Website check saved');
        } catch (ex) {
          if (!ex.cancelled) App.toast(ex.message || 'Failed to save check');
        } finally {
          if (saveBtn) saveBtn.disabled = false;
        }
      };
    }

    const rulesForm = sec.querySelector('#monRulesForm');
    if (rulesForm) {
      rulesForm.onsubmit = async (e) => {
        e.preventDefault();
        const btn = sec.querySelector('#monRulesSaveBtn');
        btn.disabled = true;
        try {
          const nextCfg = cloneConfigFromStatus();
          nextCfg.enabled = sec.querySelector('#ruleEnabled').checked;
          nextCfg.cpu_pct = Number(sec.querySelector('#ruleCpuPct').value) || 90;
          nextCfg.cpu_minutes = Number(sec.querySelector('#ruleCpuMin').value) || 5;
          nextCfg.mem_pct = Number(sec.querySelector('#ruleMemPct').value) || 90;
          nextCfg.mem_minutes = Number(sec.querySelector('#ruleMemMin').value) || 5;
          nextCfg.disk_pct = Number(sec.querySelector('#ruleDiskPct').value) || 85;
          nextCfg.failed_units = sec.querySelector('#ruleFailedUnits').checked;
          nextCfg.oom = sec.querySelector('#ruleOom').checked;
          nextCfg.cert_days = Number(sec.querySelector('#ruleCertDays').value) || 14;
          await saveConfig(nextCfg);
          App.toast('Alert rules saved');
        } catch (ex) {
          if (!ex.cancelled) App.toast(ex.message || 'Failed to save rules');
        } finally {
          if (btn) btn.disabled = false;
        }
      };
    }

    const testAlertBtn = sec.querySelector('#monTestAlertBtn');
    if (testAlertBtn) {
      testAlertBtn.onclick = async () => {
        testAlertBtn.disabled = true;
        try {
          const res = await api('api/mon/test-alert', { method: 'POST', body: '{}' });
          App.toast(res && res.hub_connected ? 'Test alert sent to your devices' : 'Test alert queued (hub currently offline)');
        } catch (e) {
          if (!e.cancelled) App.toast(e.message || 'Failed to send test alert');
        } finally {
          testAlertBtn.disabled = false;
        }
      };
    }
  }

  // --------------------------------------------------------------------------- Data Fetching & Lifecycle

  async function fetchMetrics(showLoading = false) {
    if (showLoading) {
      isLoadingMetrics = true;
      renderMetricsSection();
    }
    try {
      metricsData = await api(`api/mon/metrics?range=${encodeURIComponent(currentRange)}`);
    } catch (e) {
      if (e.cancelled) return;
      metricsData = { _error: e.message || 'Could not load metrics' };
    } finally {
      isLoadingMetrics = false;
      renderMetricsSection();
    }
  }

  async function fetchStatus(silent = false) {
    if (!silent) renderStatusSections();
    try {
      const next = await api('api/mon/status');
      const sec = activeRoot && activeRoot.querySelector('#monStatusArea');
      if (silent && sec && sec.contains(document.activeElement)
          && /^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement.tagName)) {
        statusData = next;
        return;
      }
      statusData = next;
    } catch (e) {
      if (e.cancelled) return;
      statusData = { _error: e.message || 'Could not load monitor status' };
    }
    renderStatusSections();
  }

  function stop() {
    if (refreshTimer) {
      clearInterval(refreshTimer);
      refreshTimer = null;
    }
  }

  function render(el) {
    if (!el) return;
    stop();
    activeRoot = el;
    metricsData = null;
    statusData = null;

    el.innerHTML = `
      <div class="mon-wrap mon-fade">
        <div id="monMetricsArea"></div>
        <div id="monStatusArea"></div>
      </div>`;

    renderMetricsSection();
    renderStatusSections();
    fetchMetrics(false);
    fetchStatus(true);

    refreshTimer = setInterval(() => {
      if (document.hidden) return;
      if (!activeRoot || !activeRoot.isConnected) {
        stop();
        return;
      }
      fetchMetrics(false);
      fetchStatus(true);
    }, REFRESH_MS);
  }

  // --------------------------------------------------------------------------- Changes (Audit Ledger)

  function actorBadgeClass(actor) {
    const a = String(actor || '').toLowerCase();
    if (a === 'owner') return 'owner';
    if (a.startsWith('ai:')) return 'ai';
    if (a === 'hub') return 'hub';
    return 'system';
  }

  function statusBadgeClass(status) {
    const s = String(status || '').toLowerCase();
    if (s.startsWith('http')) return 'bad';
    if (s === 'ok' || s === 'success') return 'ok';
    if (s === 'error' || s === 'failed' || s === 'denied') return 'bad';
    return '';
  }

  function renderChangesList(el) {
    const listEl = el.querySelector('#monChangesList');
    if (!listEl) return;
    const q = changesFilter.trim().toLowerCase();
    const entries = (changesCache.entries || []).filter((e) => {
      if (!q) return true;
      const hay = `${e.actor || ''} ${e.action || ''} ${e.target || ''} ${e.detail || ''} ${e.status || ''}`.toLowerCase();
      return hay.includes(q);
    });

    if (!entries.length) {
      listEl.innerHTML = '<div class="muted" style="padding:8px 0">No matching change history entries.</div>';
      return;
    }

    listEl.innerHTML = entries.map((e) => {
      const timeTxt = e.ts ? new Date(Number(e.ts) * 1000).toLocaleString() : '-';
      const aCls = actorBadgeClass(e.actor);
      const sCls = statusBadgeClass(e.status);
      return `
        <div class="mon-ledger-item">
          <div style="display:flex;flex-wrap:wrap;align-items:center;gap:6px;justify-content:space-between">
            <div style="display:flex;flex-wrap:wrap;align-items:center;gap:6px">
              <span class="mon-actor ${aCls}">${App.esc(e.actor || 'system')}</span>
              <b>${App.esc(e.action || '')}</b>
              ${e.target ? `<span class="sys-mono">${App.esc(e.target)}</span>` : ''}
            </div>
            <div style="display:flex;align-items:center;gap:6px">
              ${e.status ? `<span class="pill ${sCls}">${App.esc(e.status)}</span>` : ''}
              <span class="muted" style="font-size:12px">${App.esc(timeTxt)}</span>
            </div>
          </div>
          ${e.detail ? `<div class="sys-sub">${App.esc(e.detail)}</div>` : ''}
        </div>`;
    }).join('');
  }

  async function renderChanges(el) {
    if (!el) return;
    stop();
    activeRoot = el;

    el.innerHTML = `
      <div class="mon-wrap mon-fade">
        <div class="mon-verify-banner skel" style="height:42px"></div>
        <div class="mon-card">
          <div class="skel" style="height:36px;margin-bottom:10px"></div>
          <div class="skel" style="height:120px"></div>
        </div>
      </div>`;

    let verify = null;
    let ledger = null;
    let errMsg = '';
    try {
      [verify, ledger] = await Promise.all([
        api('api/mon/ledger/verify'),
        api('api/mon/ledger?limit=200'),
      ]);
    } catch (e) {
      if (e.cancelled) return;
      errMsg = e.message || 'Failed to load change history';
    }

    if (errMsg) {
      el.innerHTML = `<div class="mon-wrap mon-fade">${errBannerHtml(errMsg, 'monRetryChanges')}</div>`;
      const btn = el.querySelector('#monRetryChanges');
      if (btn) btn.onclick = () => renderChanges(el);
      return;
    }

    changesCache = {
      verify: verify || { ok: false, error: 'Verification unavailable' },
      entries: (ledger && Array.isArray(ledger.entries)) ? ledger.entries : [],
    };

    const v = changesCache.verify;
    const bannerHtml = v.ok
      ? `<div class="mon-verify-banner ok"><span>Change history is intact (${App.esc(v.checked ?? changesCache.entries.length)} entries verified)</span><span class="pill ok">Verified</span></div>`
      : `<div class="mon-verify-banner bad"><span>Verification failed: ${App.esc(v.error || 'Hash chain mismatch')}${v.seq !== undefined ? ` (seq ${App.esc(v.seq)})` : ''}</span><span class="pill bad">Tamper / Error</span></div>`;

    el.innerHTML = `
      <div class="mon-wrap mon-fade">
        ${bannerHtml}
        <div class="mon-card">
          <div class="sys-head" style="margin-bottom:8px">
            <div class="sys-title">Change History (${changesCache.entries.length})</div>
          </div>
          <input id="monChangesFilter" placeholder="Filter by actor, action, target, status…" value="${App.esc(changesFilter)}" style="width:100%;margin-bottom:8px">
          <div id="monChangesList"></div>
        </div>
      </div>`;

    const flt = el.querySelector('#monChangesFilter');
    flt.oninput = () => {
      changesFilter = flt.value;
      renderChangesList(el);
    };
    renderChangesList(el);
  }

  window.HostMonitor = {
    render,
    renderChanges,
    stop,
  };
})();
