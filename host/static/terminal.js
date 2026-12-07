// Host terminal frontend: multi-tab tmux-backed xterm.js + mobile key bar + auto-reconnect.
'use strict';

(() => {
  const enc = new TextEncoder();
  const mount = $('termMount');
  const emptyEl = $('termEmpty');
  const tabsEl = $('termTabs');

  let sessions = [];
  let activeId = null;
  let term = null;
  let fitAddon = null;
  let ws = null;
  let reconnectTimer = null;
  let backoffMs = 1000;
  let ctrlArmed = false;
  let manualClose = false;

  function ensureTerm() {
    if (term) return;
    term = new window.Terminal({
      cursorBlink: true,
      fontSize: 14,
      scrollback: 5000,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
      theme: { background: '#0b0e12', foreground: '#e8ecf1' },
    });
    if (window.FitAddon && window.FitAddon.FitAddon) {
      fitAddon = new window.FitAddon.FitAddon();
      term.loadAddon(fitAddon);
    }
    term.open(mount);
    fitAndNotify();
    term.onData((data) => {
      let out = data;
      if (ctrlArmed && data.length === 1) {
        const code = data.toUpperCase().charCodeAt(0);
        if (code >= 64 && code <= 95) {
          out = String.fromCharCode(code - 64);
        }
        setCtrlArmed(false);
      }
      sendBytes(enc.encode(out));
    });
  }

  function setCtrlArmed(on) {
    ctrlArmed = !!on;
    $('ctrlModBtn').classList.toggle('on', ctrlArmed);
  }

  function fitAndNotify() {
    if (!term) return;
    try {
      if (fitAddon) fitAddon.fit();
    } catch (e) { /* ignore zero-size while hidden */ }
    if (ws && ws.readyState === WebSocket.OPEN && term.cols && term.rows) {
      ws.send(JSON.stringify({ op: 'resize', cols: term.cols, rows: term.rows }));
    }
  }

  function sendBytes(bytes) {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(bytes);
    }
  }

  function renderTabs() {
    tabsEl.querySelectorAll('.ttab').forEach((n) => n.remove());
    const newBtn = $('newTabBtn');
    for (const s of sessions) {
      const tab = document.createElement('div');
      tab.className = 'ttab' + (s.id === activeId ? ' active' : '');
      tab.innerHTML = `<span class="tlabel">${App.esc(s.name)} <span class="muted">(${App.esc(s.user)})</span></span>
        <button class="x" title="Close session">×</button>`;
      tab.querySelector('.tlabel').onclick = () => selectSession(s.id);
      tab.querySelector('.tlabel').ondblclick = () => renameSession(s);
      tab.querySelector('.x').onclick = (e) => { e.stopPropagation(); closeSession(s); };
      tabsEl.insertBefore(tab, newBtn);
    }
    emptyEl.hidden = sessions.length > 0;
  }

  async function renameSession(s) {
    const next = prompt('Rename terminal tab', s.name);
    if (!next || !next.trim()) return;
    try {
      const updated = await App.api('api/term/sessions/' + encodeURIComponent(s.id), {
        method: 'PATCH',
        body: JSON.stringify({ name: next }),
      });
      s.name = updated.name;
      renderTabs();
    } catch (e) {
      App.toast(e.message);
    }
  }

  async function closeSession(s) {
    if (!confirm(`Close terminal "${s.name}" (${s.user}) and stop its tmux session?`)) return;
    try {
      await App.api('api/term/sessions/' + encodeURIComponent(s.id), { method: 'DELETE' });
    } catch (e) {
      if (e.code === 'reauth_required') {
        const ok = await App.requireReauth();
        if (ok) return closeSession(s);
        return;
      }
      App.toast(e.message);
      return;
    }
    sessions = sessions.filter((x) => x.id !== s.id);
    if (activeId === s.id) {
      disconnectWs();
      activeId = sessions.length ? sessions[0].id : null;
      if (activeId) attach(activeId);
    }
    renderTabs();
  }

  function disconnectWs() {
    clearTimeout(reconnectTimer);
    if (ws) {
      manualClose = true;
      ws.close();
      ws = null;
    }
  }

  function selectSession(tid) {
    if (activeId === tid && ws && ws.readyState === WebSocket.OPEN) return;
    activeId = tid;
    renderTabs();
    attach(tid);
  }

  function attach(tid) {
    disconnectWs();
    ensureTerm();
    fitAndNotify();
    term.reset();
    manualClose = false;

    const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
    const cols = term.cols || 80;
    const rows = term.rows || 24;
    const url = `${proto}${location.host}${App.BASE}api/term/${encodeURIComponent(tid)}/ws?cols=${cols}&rows=${rows}`;
    App.setStatus(false, 'connecting…');
    const sock = new WebSocket(url);
    sock.binaryType = 'arraybuffer';
    ws = sock;

    sock.onopen = () => {
      if (ws !== sock) return;
      backoffMs = 1000;
      App.setStatus(true, 'terminal live');
      fitAndNotify();
      term.focus();
    };
    sock.onmessage = (ev) => {
      if (ws !== sock) return;
      if (ev.data instanceof ArrayBuffer) {
        term.write(new Uint8Array(ev.data));
      } else if (typeof ev.data === 'string') {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.op === 'ready') {
            App.setStatus(true, `${msg.user} · live`);
          } else if (msg.op === 'unlock_warning') {
            App.toast(`Root unlock ends in ${msg.left}s. The terminal will lock; your session keeps running.`);
          } else if (msg.op === 'unlock_expired') {
            sock.unlockExpired = true;
            term.write('\r\n\x1b[33m[Unlock expired - re-enter your password to continue. Your session is still running.]\x1b[0m\r\n');
          } else if (msg.op === 'exit') {
            App.toast('Shell exited');
            loadSessions();
          }
        } catch (e) { /* ignore */ }
      }
    };
    sock.onclose = async () => {
      if (ws !== sock) return;
      ws = null;
      if (manualClose) return;
      if (sock.unlockExpired) {
        // The host closed this root terminal because the 15-minute unlock ran out (code 4401).
        App.setStatus(false, 'root locked');
        App.updateReauthUI(false);
        const ok = await App.requireReauth();
        if (ok && activeId === tid) attach(tid);
        return;
      }
      // Check if root re-auth is required before endlessly spinning.
      const sess = sessions.find((x) => x.id === tid);
      if (sess && sess.user === 'root') {
        await App.refreshMe();
        if (!App.reauthActive) {
          App.setStatus(false, 'root locked');
          const ok = await App.requireReauth();
          if (ok) attach(tid);
          return;
        }
      }
      App.setStatus(false, `reconnecting in ${Math.round(backoffMs / 1000)}s…`);
      reconnectTimer = setTimeout(() => {
        if (activeId === tid) attach(tid);
      }, backoffMs);
      backoffMs = Math.min(backoffMs * 2, 10000);
    };
  }

  async function openNewTabModal() {
    let info;
    try {
      info = await App.api('api/term/users');
      App.updateReauthUI(info.reauth_active);
    } catch (e) {
      App.toast(e.message);
      return;
    }
    const opts = info.users.map((u) => {
      const lock = u.uid === 0 && !info.reauth_active ? ' 🔒 (requires password)' : '';
      const sel = u.name === info.default_user ? 'selected' : '';
      return `<option value="${App.esc(u.name)}" ${sel}>${App.esc(u.name)}${lock}</option>`;
    }).join('');
    const s = App.sheet(`
      <h2>Open terminal tab</h2>
      <p class="muted">Choose a host user. Sessions run inside <code>tmux</code> and stay alive if you close the browser.</p>
      <label class="muted">User</label>
      <select id="ntUser" style="width:100%;margin:6px 0 10px">${opts}</select>
      <label class="muted">Tab name (optional)</label>
      <input id="ntName" placeholder="e.g. deploy, logs" maxlength="40" style="width:100%;margin-top:6px">
      <div class="row">
        <button id="ntCancel">Cancel</button>
        <button id="ntGo" class="primary">Open</button>
      </div>`);
    s.querySelector('#ntCancel').onclick = () => s.close();
    s.querySelector('#ntGo').onclick = async () => {
      const user = s.querySelector('#ntUser').value;
      const name = s.querySelector('#ntName').value;
      if (user === 'root' && !App.reauthActive) {
        const ok = await App.requireReauth();
        if (!ok) return;
      }
      s.close();
      await createSession(user, name);
    };
  }

  async function createSession(user, name) {
    ensureTerm();
    fitAndNotify();
    try {
      const created = await App.api('api/term/sessions', {
        method: 'POST',
        body: JSON.stringify({
          user,
          name,
          cols: term.cols || 80,
          rows: term.rows || 24,
        }),
      });
      sessions.push(created);
      activeId = created.id;
      renderTabs();
      attach(created.id);
    } catch (e) {
      if (e.code === 'reauth_required') {
        const ok = await App.requireReauth();
        if (ok) return createSession(user, name);
        return;
      }
      App.toast(e.message);
    }
  }

  async function loadSessions() {
    try {
      const data = await App.api('api/term/sessions');
      App.updateReauthUI(data.reauth_active);
      sessions = data.sessions || [];
      renderTabs();
      if (sessions.length) {
        const keep = sessions.find((s) => s.id === activeId);
        activeId = keep ? keep.id : sessions[0].id;
        renderTabs();
        if (!ws || ws.readyState !== WebSocket.OPEN) {
          if (sessions.find((s) => s.id === activeId).user === 'root' && !App.reauthActive) {
            App.setStatus(false, 'root locked');
          } else {
            attach(activeId);
          }
        }
      } else {
        activeId = null;
        disconnectWs();
        App.setStatus(true, 'ready');
      }
    } catch (e) {
      App.toast(e.message);
    }
  }

  // Mobile keybar bindings
  $('keybar').onclick = async (e) => {
    const btn = e.target.closest('button');
    if (!btn) return;
    if (btn.id === 'ctrlModBtn') {
      setCtrlArmed(!ctrlArmed);
      if (term) term.focus();
      return;
    }
    if (btn.id === 'pasteBtn') {
      try {
        const text = await navigator.clipboard.readText();
        if (text) sendBytes(enc.encode(text));
      } catch (err) {
        const fallback = prompt('Paste text to send to terminal:');
        if (fallback) sendBytes(enc.encode(fallback));
      }
      if (term) term.focus();
      return;
    }
    const rawSeq = btn.dataset.seq;
    if (rawSeq) {
      const decoded = rawSeq.replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
        .replace(/\\t/g, '\t');
      sendBytes(enc.encode(decoded));
      if (term) term.focus();
    }
  };

  $('newTabBtn').onclick = openNewTabModal;
  $('emptyNewBtn').onclick = openNewTabModal;

  window.addEventListener('resize', fitAndNotify);
  if (window.visualViewport) {
    window.visualViewport.addEventListener('resize', fitAndNotify);
  }
  if (window.ResizeObserver) {
    new ResizeObserver(fitAndNotify).observe($('termStage'));
  }

  window.HostTerminal = {
    onShow() {
      setTimeout(() => { fitAndNotify(); if (term) term.focus(); }, 30);
    },
  };

  loadSessions();
})();
