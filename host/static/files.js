// Host file manager frontend: browse, download, archive .tar.gz, chunked upload, copy, chmod, chown, multi-select, editor.
'use strict';

(() => {
  let currentPath = '/';
  let currentEntries = [];
  let showHidden = true;
  let initialized = false;
  let uploadAbort = null;
  const selected = new Set();

  const fsApi = (path, options) => App.authedApi(path, options);

  async function ensureReauthReady() {
    await App.refreshMe();
    if (App.reauthActive) return true;
    return App.ensureReauth({ status: 403, code: 'reauth_required' });
  }

  async function downloadFile(full) {
    if (!(await ensureReauthReady())) return;
    location.href = `${App.BASE}api/fs/download?path=${encodeURIComponent(full)}`;
  }

  async function downloadArchive(paths) {
    if (!paths.length) return;
    if (!(await ensureReauthReady())) return;
    const param = paths.length === 1
      ? `path=${encodeURIComponent(paths[0])}`
      : `paths=${encodeURIComponent(JSON.stringify(paths))}`;
    location.href = `${App.BASE}api/fs/archive?${param}`;
  }

  function joinPath(dir, name) {
    return (dir === '/' ? '' : dir.replace(/\/+$/, '')) + '/' + name;
  }

  function updateSelBar() {
    const bar = $('fsSelBar');
    const count = selected.size;
    bar.hidden = count === 0;
    $('fsSelCount').textContent = `${count} selected`;
  }

  async function loadDir(path) {
    try {
      const data = await fsApi(`api/fs/list?path=${encodeURIComponent(path)}&hidden=${showHidden ? '1' : '0'}`);
      initialized = true;
      currentPath = data.path;
      currentEntries = data.entries || [];
      selected.clear();
      updateSelBar();
      $('fsPathInput').value = currentPath;
      $('fsUpBtn').disabled = !data.parent;
      $('fsUpBtn').dataset.parent = data.parent || '/';
      $('fsDiskFree').textContent = `${App.fmtBytes(data.free_bytes)} free`;
      renderEntries(currentEntries);
    } catch (e) {
      if (!e.cancelled) App.toast(e.message);
    }
  }

  function renderEntries(entries) {
    const list = $('fsList');
    if (!entries.length) {
      list.innerHTML = '<div class="muted" style="padding:18px 6px">Folder is empty.</div>';
      return;
    }
    list.innerHTML = entries.map((e) => {
      const icon = e.is_dir ? '📁' : (e.type === 'link' ? '🔗' : '📄');
      const full = joinPath(currentPath, e.name);
      const sz = e.is_dir ? '-' : App.fmtBytes(e.size);
      const linkInfo = e.link_target ? ` → ${e.link_target}` : '';
      const checked = selected.has(full);
      return `
        <div class="fs-row ${checked ? 'selected' : ''}" data-path="${App.esc(full)}" data-name="${App.esc(e.name)}" data-dir="${e.is_dir ? '1' : '0'}" data-mode="${App.esc(e.mode_octal)}" data-owner="${App.esc(e.owner)}" data-group="${App.esc(e.gid_name)}">
          <input type="checkbox" class="fs-chk" ${checked ? 'checked' : ''} aria-label="Select ${App.esc(e.name)}">
          <div class="fs-main">
            <div class="fs-name">${icon} ${App.esc(e.name)}<span class="muted">${App.esc(linkInfo)}</span></div>
            <div class="fs-meta">${App.esc(e.mode_str)} · ${App.esc(e.owner)}:${App.esc(e.gid_name)} · ${sz}</div>
          </div>
          <div class="fs-acts">
            ${e.is_dir ? '<button data-act="archive" title="Download .tar.gz">↓ .tgz</button>' : '<button data-act="edit">Edit</button><button data-act="dl" title="Download">↓</button>'}
            <button data-act="more" aria-label="More actions">⋯</button>
          </div>
        </div>`;
    }).join('');
  }

  function openRowMenu(row) {
    const full = row.dataset.path;
    const name = row.dataset.name;
    const isDir = row.dataset.dir === '1';
    const mode = row.dataset.mode || '0644';
    const owner = row.dataset.owner || '';
    const group = row.dataset.group || '';
    const s = App.sheet(`
      <h2 style="word-break:break-all">${App.esc(name)}</h2>
      <div class="muted" style="word-break:break-all">${App.esc(full)}</div>
      <div class="menu-col">
        ${isDir ? '' : '<button data-m="edit">✏️ Edit text</button>'}
        ${isDir ? '<button data-m="archive">📦 Download .tar.gz</button>' : '<button data-m="dl">⬇ Download file</button><button data-m="archive">📦 Download .tar.gz</button>'}
        <button data-m="copy">📋 Copy to…</button>
        <button data-m="rename">↪️ Rename / Move</button>
        <button data-m="chmod">🔐 Permissions (chmod ${App.esc(mode)})</button>
        <button data-m="chown">👤 Owner (chown ${App.esc(owner)}:${App.esc(group)})</button>
        <button data-m="del" class="danger">🗑 Delete</button>
        <button data-m="cancel">Cancel</button>
      </div>`);
    s.querySelector('.menu-col').onclick = async (ev) => {
      const btn = ev.target.closest('[data-m]');
      if (!btn) return;
      const act = btn.dataset.m;
      s.close();
      if (act === 'edit') openEditor(full, false);
      else if (act === 'dl') downloadFile(full);
      else if (act === 'archive') downloadArchive([full]);
      else if (act === 'copy') copyItems([full]);
      else if (act === 'rename') renameItem(full);
      else if (act === 'chmod') openChmodSheet([full], isDir, mode);
      else if (act === 'chown') openChownSheet([full], isDir, owner, group);
      else if (act === 'del') deleteItems([full], name);
    };
  }

  async function renameItem(full) {
    const next = prompt('New path or name', full);
    if (!next || next === full) return;
    const dst = next.includes('/') ? next : joinPath(currentPath, next);
    try {
      await fsApi(`api/fs/rename?path=${encodeURIComponent(dst)}`, {
        method: 'POST',
        body: JSON.stringify({ src: full, dst }),
      });
      loadDir(currentPath);
    } catch (e) {
      if (!e.cancelled) App.toast(e.message);
    }
  }

  async function copyItems(paths) {
    if (!paths.length) return;
    if (paths.length === 1) {
      const src = paths[0];
      const next = prompt('Copy destination path', src + '.copy');
      if (!next || next === src) return;
      const dst = next.includes('/') ? next : joinPath(currentPath, next);
      try {
        try {
          await fsApi(`api/fs/copy?path=${encodeURIComponent(dst)}`, {
            method: 'POST',
            body: JSON.stringify({ src, dst, overwrite: false }),
          });
        } catch (e) {
          if (e.status === 409 && await App.confirmAction('Overwrite?', `${dst} already exists. Overwrite it?`, 'Overwrite', true)) {
            await fsApi(`api/fs/copy?path=${encodeURIComponent(dst)}`, {
              method: 'POST',
              body: JSON.stringify({ src, dst, overwrite: true }),
            });
          } else {
            throw e;
          }
        }
        App.toast('Copied');
        loadDir(currentPath);
      } catch (e) {
        if (!e.cancelled) App.toast(e.message);
      }
      return;
    }

    const dstDir = prompt(`Copy ${paths.length} items into folder:`, currentPath);
    if (!dstDir || !dstDir.trim()) return;
    let okCount = 0;
    for (const src of paths) {
      const name = src.split('/').pop();
      const dst = joinPath(dstDir.trim(), name);
      try {
        await fsApi(`api/fs/copy?path=${encodeURIComponent(dst)}`, {
          method: 'POST',
          body: JSON.stringify({ src, dst, overwrite: false }),
        });
        okCount++;
      } catch (e) {
        if (e.cancelled) return;
        App.toast(`${name}: ${e.message}`);
      }
    }
    if (okCount) App.toast(`Copied ${okCount} item(s)`);
    loadDir(currentPath);
  }

  async function moveItems(paths) {
    if (!paths.length) return;
    if (paths.length === 1) return renameItem(paths[0]);
    const dstDir = prompt(`Move ${paths.length} items into folder:`, currentPath);
    if (!dstDir || !dstDir.trim()) return;
    let okCount = 0;
    for (const src of paths) {
      const name = src.split('/').pop();
      const dst = joinPath(dstDir.trim(), name);
      try {
        await fsApi(`api/fs/rename?path=${encodeURIComponent(dst)}`, {
          method: 'POST',
          body: JSON.stringify({ src, dst }),
        });
        okCount++;
      } catch (e) {
        if (e.cancelled) return;
        App.toast(`${name}: ${e.message}`);
      }
    }
    if (okCount) App.toast(`Moved ${okCount} item(s)`);
    loadDir(currentPath);
  }

  function openChmodSheet(paths, hasDir, defaultMode = '0644') {
    const targetLabel = paths.length === 1 ? paths[0] : `${paths.length} selected items`;
    const s = App.sheet(`
      <h2>Permissions (chmod)</h2>
      <div class="muted" style="word-break:break-all">${App.esc(targetLabel)}</div>
      <form id="cmForm">
        <label class="muted" style="display:block;margin-top:10px">Octal mode (e.g. 755, 644, 0600)</label>
        <input id="cmMode" value="${App.esc(defaultMode)}" pattern="0?[0-7]{3,4}" style="width:100%;margin-top:4px" required>
        ${hasDir ? '<label style="display:flex;align-items:center;gap:8px;margin-top:10px"><input type="checkbox" id="cmRec" style="width:auto"> Apply recursively inside folders</label>' : ''}
        <div class="error" id="cmErr"></div>
        <div class="row">
          <button type="button" id="cmCancel">Cancel</button>
          <button type="submit" class="primary" id="cmGo">Apply</button>
        </div>
      </form>`);
    s.querySelector('#cmCancel').onclick = () => s.close();
    s.querySelector('#cmMode').select();
    s.querySelector('#cmForm').onsubmit = async (e) => {
      e.preventDefault();
      const err = s.querySelector('#cmErr');
      const go = s.querySelector('#cmGo');
      const mode = s.querySelector('#cmMode').value.trim();
      const recEl = s.querySelector('#cmRec');
      const recursive = recEl ? recEl.checked : false;
      err.textContent = '';
      go.disabled = true;
      try {
        const res = await fsApi(`api/fs/chmod?path=${encodeURIComponent(targetLabel)}`, {
          method: 'POST',
          body: JSON.stringify({ paths, mode, recursive }),
        });
        s.close();
        App.toast(`Updated mode ${res.mode_octal} (${res.count})`);
        loadDir(currentPath);
      } catch (ex) {
        if (!ex.cancelled) err.textContent = ex.message;
      } finally {
        go.disabled = false;
      }
    };
  }

  function openChownSheet(paths, hasDir, defaultOwner = '', defaultGroup = '') {
    const targetLabel = paths.length === 1 ? paths[0] : `${paths.length} selected items`;
    const s = App.sheet(`
      <h2>Owner &amp; Group (chown)</h2>
      <div class="muted" style="word-break:break-all">${App.esc(targetLabel)}</div>
      <form id="coForm">
        <label class="muted" style="display:block;margin-top:10px">Owner (username or UID, blank = keep)</label>
        <input id="coOwner" value="${App.esc(defaultOwner)}" placeholder="e.g. root or 1000" style="width:100%;margin-top:4px">
        <label class="muted" style="display:block;margin-top:10px">Group (group name or GID, blank = keep)</label>
        <input id="coGroup" value="${App.esc(defaultGroup)}" placeholder="e.g. www-data or 1000" style="width:100%;margin-top:4px">
        ${hasDir ? '<label style="display:flex;align-items:center;gap:8px;margin-top:10px"><input type="checkbox" id="coRec" style="width:auto"> Apply recursively inside folders</label>' : ''}
        <div class="error" id="coErr"></div>
        <div class="row">
          <button type="button" id="coCancel">Cancel</button>
          <button type="submit" class="primary" id="coGo">Apply</button>
        </div>
      </form>`);
    s.querySelector('#coCancel').onclick = () => s.close();
    s.querySelector('#coForm').onsubmit = async (e) => {
      e.preventDefault();
      const err = s.querySelector('#coErr');
      const go = s.querySelector('#coGo');
      const owner = s.querySelector('#coOwner').value.trim();
      const group = s.querySelector('#coGroup').value.trim();
      const recEl = s.querySelector('#coRec');
      const recursive = recEl ? recEl.checked : false;
      err.textContent = '';
      go.disabled = true;
      try {
        const res = await fsApi(`api/fs/chown?path=${encodeURIComponent(targetLabel)}`, {
          method: 'POST',
          body: JSON.stringify({ paths, owner, group, recursive }),
        });
        s.close();
        App.toast(`Updated owner (${res.count})`);
        loadDir(currentPath);
      } catch (ex) {
        if (!ex.cancelled) err.textContent = ex.message;
      } finally {
        go.disabled = false;
      }
    };
  }

  async function deleteItems(paths, label) {
    if (!paths.length) return;
    const msg = paths.length === 1
      ? `Delete "${label || paths[0]}" (${paths[0]})?`
      : `Delete ${paths.length} selected items?`;
    if (!(await App.confirmAction('Delete', msg, 'Delete', true))) return;
    const target = paths.length === 1 ? paths[0] : `${paths.length} items in ${currentPath}`;
    try {
      await fsApi(`api/fs/delete?path=${encodeURIComponent(target)}`, {
        method: 'POST',
        body: JSON.stringify({ paths }),
      });
      loadDir(currentPath);
    } catch (e) {
      if (!e.cancelled) App.toast(e.message);
    }
  }

  $('fsList').onclick = async (ev) => {
    const row = ev.target.closest('.fs-row');
    if (!row) return;
    const full = row.dataset.path;
    const isDir = row.dataset.dir === '1';

    if (ev.target.classList.contains('fs-chk')) {
      if (ev.target.checked) selected.add(full);
      else selected.delete(full);
      row.classList.toggle('selected', ev.target.checked);
      updateSelBar();
      return;
    }

    const actBtn = ev.target.closest('[data-act]');
    if (!actBtn) {
      if (isDir) loadDir(full);
      else openEditor(full, false);
      return;
    }
    const act = actBtn.dataset.act;
    if (act === 'dl') downloadFile(full);
    else if (act === 'archive') downloadArchive([full]);
    else if (act === 'edit') openEditor(full, false);
    else if (act === 'more') openRowMenu(row);
  };

  $('fsSelAllBtn').onclick = () => {
    if (selected.size === currentEntries.length) {
      selected.clear();
    } else {
      for (const e of currentEntries) selected.add(joinPath(currentPath, e.name));
    }
    renderEntries(currentEntries);
    updateSelBar();
  };
  $('fsSelClearBtn').onclick = () => {
    selected.clear();
    renderEntries(currentEntries);
    updateSelBar();
  };
  $('fsSelArchiveBtn').onclick = () => downloadArchive(Array.from(selected));
  $('fsSelCopyBtn').onclick = () => copyItems(Array.from(selected));
  $('fsSelMoveBtn').onclick = () => moveItems(Array.from(selected));
  $('fsSelChmodBtn').onclick = () => {
    const paths = Array.from(selected);
    const hasDir = currentEntries.some((e) => e.is_dir && selected.has(joinPath(currentPath, e.name)));
    openChmodSheet(paths, hasDir);
  };
  $('fsSelChownBtn').onclick = () => {
    const paths = Array.from(selected);
    const hasDir = currentEntries.some((e) => e.is_dir && selected.has(joinPath(currentPath, e.name)));
    openChownSheet(paths, hasDir);
  };
  $('fsSelDelBtn').onclick = () => deleteItems(Array.from(selected));

  async function openEditor(path, createMode) {
    let content = '';
    let modeOctal = '0644';
    let truncated = false;
    let sizeBytes = 0;
    if (!createMode) {
      try {
        const res = await fsApi(`api/fs/read?path=${encodeURIComponent(path)}`);
        content = res.content;
        modeOctal = res.mode_octal;
        truncated = res.truncated;
        sizeBytes = res.size;
      } catch (e) {
        if (!e.cancelled) App.toast(e.message);
        return;
      }
    }
    const s = App.sheet(`
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
        <h2 style="margin:0;word-break:break-all"><span id="edDirtyDot" hidden>● </span>${App.esc(path)}</h2>
        <span class="muted" id="edModeBadge">mode ${App.esc(modeOctal)}</span>
      </div>
      <div id="edTools">
        <button type="button" id="edWrapBtn">Wrap: Off</button>
        <button type="button" id="edFindToggle">Find</button>
        <span class="muted" id="edStats" style="margin-left:auto"></span>
      </div>
      <div id="edFindBar" hidden>
        <input id="edFindInput" placeholder="Find text…" spellcheck="false">
        <button type="button" id="edFindNext">Next</button>
      </div>
      ${truncated ? '<div class="error">File truncated at 2 MB preview limit; saving will overwrite with shown text.</div>' : ''}
      <textarea id="editorArea" spellcheck="false"></textarea>
      <div class="error" id="edErr"></div>
      <div class="row">
        <button id="edClose">Close</button>
        <button id="edSave" class="primary">Save (Ctrl+S)</button>
      </div>`, true);
    const area = s.querySelector('#editorArea');
    const dirtyDot = s.querySelector('#edDirtyDot');
    const statsEl = s.querySelector('#edStats');
    const wrapBtn = s.querySelector('#edWrapBtn');
    const findBar = s.querySelector('#edFindBar');
    const findInput = s.querySelector('#edFindInput');
    area.value = content;
    let dirty = false;
    let wrapOn = false;

    function updateStats() {
      const val = area.value;
      const lines = val ? val.split('\n').length : 1;
      const pos = area.selectionStart || 0;
      const before = val.slice(0, pos);
      const ln = before.split('\n').length;
      const col = pos - before.lastIndexOf('\n');
      statsEl.textContent = `Ln ${ln}, Col ${col} · ${lines} lines · ${App.fmtBytes(sizeBytes || val.length)}`;
    }
    function setDirty(v) {
      dirty = v;
      dirtyDot.hidden = !v;
    }
    updateStats();

    area.oninput = () => {
      setDirty(true);
      sizeBytes = new Blob([area.value]).size;
      updateStats();
    };
    area.onclick = updateStats;
    area.onkeyup = updateStats;

    wrapBtn.onclick = () => {
      wrapOn = !wrapOn;
      area.classList.toggle('wrap', wrapOn);
      wrapBtn.classList.toggle('on', wrapOn);
      wrapBtn.textContent = wrapOn ? 'Wrap: On' : 'Wrap: Off';
    };

    s.querySelector('#edFindToggle').onclick = () => {
      findBar.hidden = !findBar.hidden;
      if (!findBar.hidden) findInput.focus();
    };
    function findNext() {
      const q = findInput.value;
      if (!q) return;
      const hay = area.value.toLowerCase();
      const needle = q.toLowerCase();
      let idx = hay.indexOf(needle, area.selectionEnd || 0);
      if (idx === -1) idx = hay.indexOf(needle, 0);
      if (idx === -1) {
        App.toast('Not found');
        return;
      }
      area.focus();
      area.setSelectionRange(idx, idx + q.length);
      updateStats();
    }
    s.querySelector('#edFindNext').onclick = findNext;
    findInput.onkeydown = (e) => {
      if (e.key === 'Enter') { e.preventDefault(); findNext(); }
    };

    async function save() {
      const saveBtn = s.querySelector('#edSave');
      const errEl = s.querySelector('#edErr');
      errEl.textContent = '';
      saveBtn.disabled = true;
      try {
        const res = await fsApi(`api/fs/write?path=${encodeURIComponent(path)}`, {
          method: 'PUT',
          body: JSON.stringify({ path, content: area.value, create: createMode }),
        });
        sizeBytes = res.size || sizeBytes;
        s.querySelector('#edModeBadge').textContent = `mode ${res.mode_octal || modeOctal}`;
        setDirty(false);
        updateStats();
        App.toast('Saved');
        loadDir(currentPath);
      } catch (e) {
        if (!e.cancelled) errEl.textContent = e.message;
      } finally {
        saveBtn.disabled = false;
      }
    }

    function tryClose() {
      if (!dirty || confirm('Discard unsaved changes?')) s.close();
    }
    s.onclick = (e) => { if (e.target === s) tryClose(); };
    s.querySelector('#edSave').onclick = save;
    s.querySelector('#edClose').onclick = tryClose;
    area.onkeydown = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
        e.preventDefault();
        save();
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'f') {
        e.preventDefault();
        findBar.hidden = false;
        findInput.focus();
      } else if (e.key === 'Tab') {
        e.preventDefault();
        const start = area.selectionStart;
        const end = area.selectionEnd;
        area.value = area.value.slice(0, start) + '  ' + area.value.slice(end);
        area.selectionStart = area.selectionEnd = start + 2;
        setDirty(true);
        updateStats();
      }
    };
  }

  async function uploadFiles(fileList) {
    const files = Array.from(fileList || []);
    if (!files.length) return;
    const bar = $('fsUploadBar');
    const label = $('fsUploadLabel');
    const prog = $('fsUploadProg');
    bar.hidden = false;
    let reauthCancelled = false;

    for (const file of files) {
      let uploadId = null;
      const ac = new AbortController();
      uploadAbort = () => ac.abort();
      try {
        label.textContent = `Init ${file.name}…`;
        prog.value = 0;
        const targetHint = joinPath(currentPath, file.name);
        let init;
        try {
          init = await fsApi(`api/fs/upload/init?path=${encodeURIComponent(targetHint)}`, {
            method: 'POST',
            body: JSON.stringify({ dir: currentPath, name: file.name, size: file.size, overwrite: false }),
          });
        } catch (e) {
          if (e.status === 409 && confirm(`Overwrite existing "${file.name}"?`)) {
            init = await fsApi(`api/fs/upload/init?path=${encodeURIComponent(targetHint)}`, {
              method: 'POST',
              body: JSON.stringify({ dir: currentPath, name: file.name, size: file.size, overwrite: true }),
            });
          } else {
            throw e;
          }
        }
        uploadId = init.upload_id;
        const chunkSize = init.chunk_size || 2097152;
        let offset = 0;
        while (offset < file.size || (file.size === 0 && offset === 0)) {
          const slice = file.slice(offset, offset + chunkSize);
          let sent = false;
          for (let attempt = 0; attempt < 3 && !sent; attempt++) {
            try {
              const res = await fetch(`${App.BASE}api/fs/upload/${encodeURIComponent(uploadId)}?offset=${offset}`, {
                method: 'PUT',
                body: slice,
                signal: ac.signal,
              });
              if (!res.ok) {
                const d = await res.json().catch(() => ({}));
                const err = new Error(d.message || d.error || `Chunk failed (${res.status})`);
                err.status = res.status;
                err.code = d.error;
                if (await App.ensureReauth(err)) {
                  attempt--;
                  continue;
                }
                throw err;
              }
              sent = true;
            } catch (err) {
              if (err.cancelled || ac.signal.aborted || attempt === 2) throw err;
              await new Promise((r) => setTimeout(r, 1000 * (attempt + 1)));
            }
          }
          offset += slice.size;
          const pct = file.size ? Math.round((offset / file.size) * 100) : 100;
          prog.value = pct;
          label.textContent = `${file.name}: ${pct}%`;
          if (file.size === 0) break;
        }
        await fsApi(`api/fs/upload/${encodeURIComponent(uploadId)}/finish`, { method: 'POST' });
        App.toast(`Uploaded ${file.name}`);
      } catch (e) {
        if (uploadId) {
          App.api(`api/fs/upload/${encodeURIComponent(uploadId)}`, { method: 'DELETE' }).catch(() => {});
        }
        if (e.cancelled) {
          reauthCancelled = true;
        } else {
          App.toast(e.name === 'AbortError' ? 'Upload cancelled' : e.message);
        }
        break;
      } finally {
        uploadAbort = null;
      }
    }
    bar.hidden = true;
    if (!reauthCancelled) loadDir(currentPath);
  }

  $('fsUploadCancel').onclick = () => { if (uploadAbort) uploadAbort(); };
  $('fsUpBtn').onclick = () => loadDir($('fsUpBtn').dataset.parent || '/');
  $('fsPathForm').onsubmit = (e) => { e.preventDefault(); loadDir($('fsPathInput').value.trim() || '/'); };
  $('fsHiddenBtn').onclick = () => {
    showHidden = !showHidden;
    $('fsHiddenBtn').classList.toggle('on', showHidden);
    loadDir(currentPath);
  };
  $('fsHiddenBtn').classList.toggle('on', showHidden);

  $('fsBookmarks').onclick = (e) => {
    const btn = e.target.closest('[data-dir]');
    if (btn) loadDir(btn.dataset.dir);
  };

  $('fsMkdirBtn').onclick = async () => {
    const name = prompt('New folder name');
    if (!name || !name.trim()) return;
    const target = name.startsWith('/') ? name : joinPath(currentPath, name.trim());
    try {
      await fsApi(`api/fs/mkdir?path=${encodeURIComponent(target)}`, {
        method: 'POST',
        body: JSON.stringify({ path: target }),
      });
      loadDir(currentPath);
    } catch (e) {
      if (!e.cancelled) App.toast(e.message);
    }
  };

  $('fsNewFileBtn').onclick = () => {
    const name = prompt('New file name');
    if (!name || !name.trim()) return;
    const target = name.startsWith('/') ? name : joinPath(currentPath, name.trim());
    openEditor(target, true);
  };

  $('fsUploadBtn').onclick = () => { $('fsFilePick').value = ''; $('fsFilePick').click(); };
  $('fsFilePick').onchange = (e) => uploadFiles(e.target.files);

  const dropWrap = $('fsListWrap');
  dropWrap.ondragover = (e) => { e.preventDefault(); dropWrap.classList.add('dragover'); };
  dropWrap.ondragleave = () => dropWrap.classList.remove('dragover');
  dropWrap.ondrop = (e) => {
    e.preventDefault();
    dropWrap.classList.remove('dragover');
    if (e.dataTransfer && e.dataTransfer.files.length) uploadFiles(e.dataTransfer.files);
  };

  window.HostFiles = {
    onShow() {
      if (!initialized) {
        loadDir(currentPath);
      }
    },
  };
})();
