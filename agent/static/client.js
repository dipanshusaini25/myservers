// Workspace browser client, Phase 0 prototype.
// Video: H.264 over WebSocket, decoded with WebCodecs (low-latency mode) onto a canvas.
// Input: mouse/keyboard on laptops; trackpad or direct-touch mode on phones.
'use strict';

const $ = (id) => document.getElementById(id);
// Where the app is served from: "/workspace/" behind nginx, "/" through the SSH tunnel.
const BASE = location.pathname.replace(/[^/]*$/, '');
const canvas = $('screen');
const ctx = canvas.getContext('2d', { alpha: false, desynchronized: true });
const patchCanvas = $('patch');
const patchCtx = patchCanvas.getContext('2d');
const stage = $('stage');
const cursorEl = $('cursor');
const wrap = $('screenWrap');
const video = $('rtcVideo');
const isTouch = matchMedia('(pointer: coarse)').matches;

let ws = null;
let decoder = null;
let waitingKey = true;
let lastKfAsk = 0;
let W = 1280, H = 720;
let frames = 0, patches = 0, bytes = 0, rtt = 0, decodeMs = 0;
let patchesEnabled = (() => {
  try {
    const q = new URLSearchParams(location.search).get('patches');
    if (q === 'on' || q === 'off') localStorage.setItem('patches', q);
    return localStorage.getItem('patches') !== 'off';
  } catch (e) { return true; }
})();
// Phones: touch works like a phone (tap = click where you touch, swipe = scroll).
let mode = isTouch ? 'direct' : 'mouse';
const latched = new Set(); // sticky modifiers from the Keys bar

// ------------------------------------------------------------------ connection

function canTryRtc() {
  if (!('RTCPeerConnection' in window)) return false;
  try { if (localStorage.getItem('transport') === 'tcp') return false; } catch (e) { /* storage blocked */ }
  return true;
}

function canPatch(usingRtc = canTryRtc()) {
  return patchesEnabled && 'DecompressionStream' in window && (directFrames || !usingRtc);
}

function sendHello(usingRtc = canTryRtc()) {
  if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ t: 'hello', patches: canPatch(usingRtc) }));
}

function connect() {
  const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
  ws = new WebSocket(proto + location.host + BASE + 'ws');
  ws.binaryType = 'arraybuffer';
  let opened = false;
  ws.onopen = () => {
    opened = true;
    setStatus(true, 'connected');
    sendHello();
    if (document.hidden) sendVisibility();
  };
  ws.onclose = () => {
    setStatus(false, opened ? 'reconnecting…' : 'Not signed in or unreachable. Open your workspace link again.');
    closeRtc();
    closeDecoder();
    setTimeout(connect, 1000);
  };
  ws.onmessage = (event) => {
    if (typeof event.data === 'string') onControl(JSON.parse(event.data));
    else onVideo(event.data);
  };
}

// Click-to-screen measurement: every press/key/scroll/text gets a sequence number; the server
// tags the first frame showing its result, and we time it from send to on-screen.
let inputSeq = 0;
const sentAt = new Map();
const clickSamples = []; // { total, server }

// Input goes over the UDP data channel when it is open. Each click/key/scroll is sent three
// times (0, 12, 40 ms) with the same id; the server applies it once. A lost packet then costs
// at most 12 ms instead of a TCP resend. Pointer moves go once: the next move replaces them.
const INPUT_TYPES = new Set(['m', 'b', 'k', 'w', 'text', 'release']);
let inputChannel = null;
let eventId = 0;

function sendOnChannel(text) {
  if (inputChannel && inputChannel.readyState === 'open') inputChannel.send(text);
}

// Keep the radio awake: mobile networks (4G/5G, hotspots) put the radio into a power-saving
// sleep within milliseconds of silence, so the next key press waits for it to wake and the
// reply waits for its next listening slot. Games feel fast partly because they never go
// quiet. While the user is active (and for 3 s after), exchange a tiny ping every 50 ms over
// the UDP channel (20/s: the measured gain at ~60/s was only a few ms, and each ping costs
// server CPU). The echo also measures the real round trip and syncs the clocks.
let lastActivity = 0;
let warmMode = (() => { try { return localStorage.getItem('warm') !== 'off'; } catch (e) { return true; } })();
const channelRtt = [];
setInterval(() => {
  if (!warmMode || !inputChannel || inputChannel.readyState !== 'open') return;
  if (performance.now() - lastActivity > 3000) return;
  inputChannel.send(`{"t":"p","c":${performance.now()}}`);
}, 50);

// Session keep-alive: mobile networks fully release the radio connection after ~5-20 s of
// silence (RRC release); the next key then waits 60-800 ms for it to reconnect. A tiny ping
// every 3 s keeps the connection up while the page is visible and used in the last 5 min.
// Stops when hidden or idle, so a phone's battery is not drained.
setInterval(() => {
  if (!warmMode || document.hidden || !inputChannel || inputChannel.readyState !== 'open') return;
  if (performance.now() - lastActivity > 5 * 60 * 1000) return;
  inputChannel.send(`{"t":"p","c":${performance.now()}}`);
}, 3000);

// While the page is hidden (phone locked, tab in background) the server stops sending
// frames entirely; on return it sends one fresh keyframe.
// Resume is sent on every sign that the page is back in view, not only on visibilitychange
// (some browsers and app panes skip it); the server also resumes on any input or ping.
let sentHidden = false;
function sendVisibility() {
  if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ t: document.hidden ? 'pause' : 'resume' }));
  // Only a real hidden -> visible change makes the server send a fresh keyframe; waiting for
  // one on a mere focus event froze the picture (deltas dropped, no keyframe coming).
  if (!document.hidden && sentHidden) waitingKey = true;
  sentHidden = document.hidden;
}
document.addEventListener('visibilitychange', sendVisibility);
window.addEventListener('focus', () => { if (!document.hidden) sendVisibility(); });
window.addEventListener('pageshow', () => { if (!document.hidden) sendVisibility(); });

// Clock sync (NTP-style): from the ping with the smallest round trip, assume the server
// stamped it halfway. serverMs - offset = the same instant on this browser's clock.
const clockSamples = [];
let clockOffset = null;

function onChannelMessage(event) {
  try {
    const m = JSON.parse(event.data);
    if (m.t === 'p') {
      const now = performance.now();
      channelRtt.push(now - m.c);
      if (channelRtt.length > 300) channelRtt.shift();
      if (m.s !== undefined) {
        clockSamples.push({ rtt: now - m.c, offset: m.s - (m.c + (now - m.c) / 2) });
        if (clockSamples.length > 300) clockSamples.shift();
        clockOffset = clockSamples.reduce((a, b) => (b.rtt < a.rtt ? b : a)).offset;
      }
    }
  } catch (e) { /* ignore */ }
}

// ------------------------------------------------------------------ latency breakdown
// Every stage between the key event and the pixel, from real key presses:
// browser → network up → server receive → inject → app redraw → capture → convert → encode
// → packetize → encrypt/send → network down → browser receive → decode → draw → screen.
let lastEventTime = null;
// The event's own timestamp is when the OS delivered it, so "event → sent" includes the
// browser's input handling. Capture phase runs before every other handler.
for (const type of ['keydown', 'mousedown', 'wheel', 'touchstart', 'touchend', 'beforeinput']) {
  addEventListener(type, (e) => { lastEventTime = e.timeStamp; }, { capture: true, passive: true });
}
const inputInfo = new Map();   // input seq -> { event, sent }
const clientFrames = new Map(); // RTP ts -> { recv, decoded, drawn, raf }
const frameMetaByRtp = new Map();
const breakdowns = [];

function tryBreakdown(rtp) {
  const cf = clientFrames.get(rtp), m = frameMetaByRtp.get(rtp);
  if (!cf || !m || !m.st || clockOffset === null) return;
  const inp = inputInfo.get(m.seq);
  clientFrames.delete(rtp); frameMetaByRtp.delete(rtp);
  if (!inp) return;
  const st = m.st, c = (serverMs) => serverMs - clockOffset;
  const row = {
    'browser: key event → sent': inp.sent - inp.event,
    'network up (you → server)': c(st.recv) - inp.sent,
    'server: UDP → input handler': st.handle - st.recv,
    'server: inject into X': st.injected - st.handle,
    // With XDamage the server knows exactly when the app drew; otherwise bound it by the
    // last screen check before the change.
    'app redraw': st.damaged !== undefined ? st.damaged - st.injected : Math.max(0, st.prev_check - st.injected),
    'screen check wait + grab': st.captured - (st.damaged !== undefined ? st.damaged : Math.max(st.prev_check, st.injected)),
    'convert RGB → YUV': st.converted - st.captured,
    'encode H.264': st.encoded - st.converted,
    'packetize RTP': st.payloaded - st.encoded,
    'encrypt + hand to network': st.sent !== undefined ? st.sent - st.payloaded : NaN,
    'network down (server → you)': st.sent !== undefined ? cf.recv - c(st.sent) : NaN,
    'browser: frame → decoded': cf.decoded - cf.recv,
    'draw on canvas': cf.drawn - cf.decoded,
    'TOTAL key → drawn': cf.drawn - inp.event,
    // + up to one screen refresh (≤16.7 ms at 60 Hz) until the pixel is lit; browsers
    // don't expose it, and hidden pages pause refreshes, so it is not measured here.
  };
  breakdowns.push(row);
  if (breakdowns.length > 500) breakdowns.shift();
}

window.breakdownTable = (last = 200) => {
  const rows = breakdowns.slice(-last);
  if (!rows.length) return 'no samples yet';
  const pct = (a, q) => { const t = a.filter((x) => !Number.isNaN(x)).sort((x, y) => x - y); return t.length ? t[Math.min(t.length - 1, Math.floor(q * t.length))] : NaN; };
  const lines = [`n=${rows.length}   (ms)            p50     p90`];
  for (const key of Object.keys(rows[0])) {
    const vals = rows.map((r) => r[key]);
    lines.push(`${key.padEnd(30)} ${pct(vals, 0.5).toFixed(1).padStart(7)} ${pct(vals, 0.9).toFixed(1).padStart(7)}`);
  }
  return lines.join('\n');
};

function send(message) {
  const t = message.t;
  if ((t === 'b' && message.d) || (t === 'k' && message.d) || t === 'w' || t === 'text') {
    message.s = ++inputSeq;
    const now = performance.now();
    sentAt.set(inputSeq, now);
    if (sentAt.size > 64) sentAt.delete(sentAt.keys().next().value);
    inputInfo.set(inputSeq, { event: lastEventTime !== null && lastEventTime <= now ? lastEventTime : now, sent: now });
    if (inputInfo.size > 128) inputInfo.delete(inputInfo.keys().next().value);
    lastEventTime = null;
  }
  if (INPUT_TYPES.has(t)) {
    message.i = ++eventId;
    lastActivity = performance.now();
  }
  const text = JSON.stringify(message);
  if (INPUT_TYPES.has(t) && inputChannel && inputChannel.readyState === 'open') {
    inputChannel.send(text);
    if (t !== 'm') {
      setTimeout(sendOnChannel, 12, text);
      setTimeout(sendOnChannel, 40, text);
    }
    return;
  }
  if (ws && ws.readyState === WebSocket.OPEN) ws.send(text);
}

function recordClick(seq, serverMs, shownAt = performance.now()) {
  const start = sentAt.get(seq);
  if (start === undefined) return;
  sentAt.delete(seq);
  clickSamples.push({ total: shownAt - start, server: serverMs });
  if (clickSamples.length > 20) clickSamples.shift();
}

// Instant local feedback where you clicked, while the real result travels from the server.
function ripple(clientX, clientY) {
  const dot = document.createElement('div');
  dot.className = 'ripple';
  dot.style.left = clientX + 'px';
  dot.style.top = clientY + 'px';
  document.body.appendChild(dot);
  setTimeout(() => dot.remove(), 400);
}

function onControl(msg) {
  if (msg.t === 'hello') {
    if (msg.w !== W || msg.h !== H) {
      // New screen size: the next frame is a keyframe at the new size.
      closeDecoder();
      waitingKey = true;
    }
    W = msg.w; H = msg.h;
    canvas.width = W; canvas.height = H;
    patchCanvas.width = W; patchCanvas.height = H;
    fit();
    if (mode === 'trackpad') { pad.x = W / 2; pad.y = H / 2; drawCursor(); }
    startRtc();
    requestScreenSize();
  } else if (msg.t === 'rtc-offer') {
    clearOverlay();
    onRtcOffer(msg.sdp).catch((error) => { console.error(error); fallbackToTcp('UDP setup error'); });
  } else if (msg.t === 'rtc-ice') {
    if (pc) pc.addIceCandidate({ candidate: msg.candidate, sdpMLineIndex: msg.sdpMLineIndex }).catch(() => {});
  } else if (msg.t === 'rtc-unavailable') {
    closeRtc();
    sendHello(false);
  } else if (msg.t === 'fm') {
    onFrameMeta(msg);
  } else if (msg.t === 'pong') {
    rtt = performance.now() - msg.c;
  } else if (msg.t === 'clip') {
    $('clipText').value = msg.s;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(msg.s).then(() => toast('Copied to this device'), () => {});
    }
  }
}

// ------------------------------------------------------------------ video

const pendingDecode = new Map();

// Smooth playback: frames leave the server at uneven moments (capture timing, encode time)
// and cross the network with uneven delay. Drawn the instant they decode, motion judders
// even when nothing is slow. Instead each frame is shown at its capture time plus one
// steady delay: the fastest recent delivery plus just enough margin to absorb the jitter
// seen in the last ~2 s (0-80 ms, usually a few ms). Motion then keeps its original
// rhythm. localStorage 'smooth' = 'off' restores draw-on-arrival.
// ?smooth=off / ?smooth=on in the address switches it (and is remembered) for easy comparing.
let smoothMode = (() => {
  try {
    const q = new URLSearchParams(location.search).get('smooth');
    if (q === 'on' || q === 'off') localStorage.setItem('smooth', q);
    return localStorage.getItem('smooth') !== 'off';
  } catch (e) { return true; }
})();
const SMOOTH_MAX_MARGIN = 80;   // ms: never hold a frame longer than this for smoothness
const SMOOTH_WINDOW = 2000;     // ms of recent deliveries used to size the margin
const SMOOTH_OUTLIER = 300;     // ms: a one-off stall (lost packet, resend) doesn't set the margin
const playQueue = [];           // copies of decoded frames waiting for their moment, oldest first
// Waiting frames are copied into these canvases and the decoder's frame is released at once:
// the decoder hands out frames from a small fixed pool, and holding them made it stall.
const canvasPool = [];

function holdCopy(frame) {
  const c = canvasPool.pop() || document.createElement('canvas');
  if (c.width !== canvas.width || c.height !== canvas.height) { c.width = canvas.width; c.height = canvas.height; }
  c.getContext('2d').drawImage(frame, 0, 0, c.width, c.height);
  frame.close();
  return c;
}

function releaseCopy(img) {
  if (img instanceof HTMLCanvasElement) { if (canvasPool.length < 10) canvasPool.push(img); }
  else { try { img.close(); } catch (e) { /* closed */ } }
}
const recentDelays = [];        // { at, d } arrival delay relative to capture time
let srcUnwrap = null;           // continuous source clock (ms) from RTP or server stamps
let smoothMargin = 0;           // current smoothed margin (ms)
let playFrame = 0;

function sourceMs(info) {
  // TCP frames carry the server's capture time in ms; UDP frames carry RTP timestamps
  // (90 kHz, 32 bit, wrapping), which are unwrapped into a continuous clock.
  if (info.capturedMs !== undefined) return info.capturedMs;
  let raw, period, scale;
  if (info.rtp !== undefined) { raw = info.rtp >>> 0; period = 4294967296; scale = 90; }
  else return null;
  if (!srcUnwrap || srcUnwrap.period !== period) srcUnwrap = { period, raw, base: 0 };
  let step = raw - srcUnwrap.raw;
  if (step < -period / 2) step += period;
  else if (step > period / 2) step -= period;
  srcUnwrap.raw = raw;
  srcUnwrap.base += step;
  return srcUnwrap.base / scale;
}

let patchEpoch = 0;
let maxCoversDrawn = 0;
let hasVideoFrame = false;
const activePatches = []; // sorted by id ascending: { id, rects: [{ x, y, img }] | null }
const pendingPatches = [];
let patchDrawChain = Promise.resolve();

function clearOverlay() {
  patchEpoch++;
  maxCoversDrawn = 0;
  hasVideoFrame = false;
  activePatches.length = 0;
  pendingPatches.length = 0;
  patchCtx.clearRect(0, 0, patchCanvas.width, patchCanvas.height);
}

function drawPatch(p) {
  if (p.id <= maxCoversDrawn) {
    if (p.seq) recordClick(p.seq, p.serverMs, performance.now());
    return;
  }
  const drawnRects = [];
  for (const r of p.rects) {
    const px = r.data;
    for (let i = 0; i < px.length; i += 4) {
      const b = px[i];
      px[i] = px[i + 2];
      px[i + 2] = b;
      px[i + 3] = 255;
    }
    const img = new ImageData(new Uint8ClampedArray(px.buffer, px.byteOffset, r.w * r.h * 4), r.w, r.h);
    patchCtx.putImageData(img, r.x, r.y);
    drawnRects.push({ x: r.x, y: r.y, img });
  }
  activePatches.push({ id: p.id, rects: drawnRects });
  if (activePatches.length > 128) activePatches[activePatches.length - 129].rects = null;
  patches++;
  if (p.seq) recordClick(p.seq, p.serverMs, performance.now());
}

function clearOverlayUpTo(covers) {
  if (covers > maxCoversDrawn) maxCoversDrawn = covers;
  if (!activePatches.length || activePatches[0].id > covers) return;
  let split = 0;
  while (split < activePatches.length && activePatches[split].id <= covers) split++;
  patchCtx.clearRect(0, 0, patchCanvas.width, patchCanvas.height);
  if (split < activePatches.length) {
    for (let i = split; i < activePatches.length; i++) {
      const rects = activePatches[i].rects;
      if (!rects) continue;
      for (const r of rects) patchCtx.putImageData(r.img, r.x, r.y);
    }
    activePatches.splice(0, split);
  } else {
    activePatches.length = 0;
  }
}

async function inflateBytes(compressed) {
  const ds = new DecompressionStream('deflate');
  const outPromise = new Response(ds.readable).arrayBuffer();
  const writer = ds.writable.getWriter();
  await writer.write(compressed);
  await writer.close();
  return new Uint8Array(await outPromise);
}

function onPatch(buffer, view) {
  const id = view.getUint32(1);
  const captureMs = view.getFloat64(5);
  const seq = view.getUint32(13);
  const serverMs = view.getUint16(17);
  const nrects = view.getUint16(19);
  const rects = [];
  let off = 21;
  for (let i = 0; i < nrects; i++) {
    const x = view.getUint16(off);
    const y = view.getUint16(off + 2);
    const w = view.getUint16(off + 4);
    const h = view.getUint16(off + 6);
    const len = view.getUint32(off + 8);
    off += 12;
    rects.push({ x, y, w, h, compressed: new Uint8Array(buffer, off, len) });
    off += len;
  }
  const epoch = patchEpoch;
  const decompPromise = Promise.all(rects.map((r) => inflateBytes(r.compressed)));
  patchDrawChain = patchDrawChain.then(async () => {
    const rawRects = await decompPromise;
    if (epoch !== patchEpoch) return;
    if (id <= maxCoversDrawn) {
      if (seq) recordClick(seq, serverMs, performance.now());
      return;
    }
    const decoded = {
      id, seq, serverMs, captureMs,
      rects: rects.map((r, i) => ({ x: r.x, y: r.y, w: r.w, h: r.h, data: rawRects[i] })),
    };
    if (!hasVideoFrame) {
      pendingPatches.push(decoded);
      return;
    }
    drawPatch(decoded);
  }).catch((err) => { console.error('patch error', err); });
}

function showFrame(frame, info, decodedAt) {
  ctx.drawImage(frame, 0, 0, canvas.width, canvas.height);
  releaseCopy(frame);
  frames++;
  if (!hasVideoFrame) hasVideoFrame = true;
  if (info && info.covers !== undefined) clearOverlayUpTo(info.covers);
  const shownAt = performance.now();
  if (info && info.rtp !== undefined && info.recv !== undefined) {
    const cf = { recv: info.recv, decoded: decodedAt, drawn: shownAt };
    clientFrames.set(info.rtp, cf);
    if (clientFrames.size > 200) clientFrames.delete(clientFrames.keys().next().value);
    tryBreakdown(info.rtp);
  }
  if (info) {
    if (info.seq) recordClick(info.seq, info.serverMs, shownAt);
    if (info.rtp !== undefined) onRtpShown(info.rtp, shownAt);
  }
  if (pendingPatches.length) {
    for (const p of pendingPatches) drawPatch(p);
    pendingPatches.length = 0;
  }
}

function dropQueue() {
  for (const q of playQueue) releaseCopy(q.frame);
  playQueue.length = 0;
  if (playFrame) { clearTimeout(playFrame); playFrame = 0; }
  srcUnwrap = null;
  recentDelays.length = 0;
}

// A plain timer, not requestAnimationFrame: it fires at the frame's moment (the canvas is
// composited at the next display refresh anyway) and keeps working where rAF is paused.
function armTimer() {
  if (playFrame || !playQueue.length) return;
  const wait = Math.max(0, playQueue[0].at - performance.now() - 2);
  playFrame = setTimeout(playTick, wait);
}

function playTick() {
  playFrame = 0;
  const now = performance.now();
  // Show the newest frame that is due (half a display refresh early is fine); frames that
  // were overtaken are skipped. A queue that grows (tab was hidden) is flushed.
  let due = -1;
  for (let i = 0; i < playQueue.length; i++) if (playQueue[i].at <= now + 4) due = i;
  if (playQueue.length > 8) due = playQueue.length - 1;
  for (let i = 0; i < due; i++) releaseCopy(playQueue[i].frame);
  if (due >= 0) {
    const q = playQueue[due];
    playQueue.splice(0, due + 1);
    showFrame(q.frame, q.info, q.decodedAt);
  }
  armTimer();
}

function scheduleFrame(frame, info, decodedAt) {
  const src = info ? sourceMs(info) : null;
  if (!smoothMode || src === null || document.hidden) { showFrame(frame, info, decodedAt); return; }
  const delay = decodedAt - src;  // includes the clock offset; only differences matter
  recentDelays.push({ at: decodedAt, d: delay });
  while (recentDelays.length && decodedAt - recentDelays[0].at > SMOOTH_WINDOW) recentDelays.shift();
  const all = recentDelays.map((x) => x.d).sort((a, b) => a - b);
  const fastest = all[0];
  const sorted = all.filter((d) => d - fastest <= SMOOTH_OUTLIER);
  const p90 = sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.9))];
  const want = Math.min(SMOOTH_MAX_MARGIN, Math.max(0, p90 - fastest));
  // Grow quickly when jitter appears, shrink slowly so the delay doesn't wobble.
  smoothMargin = want > smoothMargin ? want : smoothMargin * 0.97 + want * 0.03;
  const at = src + fastest + smoothMargin;
  if (at <= decodedAt + 1 && !playQueue.length) { showFrame(frame, info, decodedAt); return; }
  playQueue.push({ frame: holdCopy(frame), info, decodedAt, at });
  armTimer();
}

function makeDecoder() {
  decoder = new VideoDecoder({
    output: (frame) => {
      const info = pendingDecode.get(frame.timestamp);
      const decodedAt = performance.now();
      if (info) {
        decodeMs = decodedAt - info.start;
        pendingDecode.delete(frame.timestamp);
      }
      scheduleFrame(frame, info, decodedAt);
    },
    error: (error) => { console.error(error); closeDecoder(); send({ t: 'kf' }); },
  });
  decoder.configure({ codec: 'avc1.42E01F', optimizeForLatency: true });
  waitingKey = true;
}

function closeDecoder() {
  if (decoder && decoder.state !== 'closed') { try { decoder.close(); } catch (e) { /* already closed */ } }
  decoder = null;
  pendingDecode.clear();
  dropQueue();
  clearOverlay();
}

// Binary messages from the WebSocket: type 1 = H.264 video frame, type 2 = lossless patch.
function onVideo(buffer) {
  bytes += buffer.byteLength;
  const view = new DataView(buffer);
  const type = view.getUint8(0);
  if (type === 2) {
    onPatch(buffer, view);
    return;
  }
  if (type !== 1) return;
  const key = (view.getUint8(1) & 1) === 1;
  const sendMs = view.getFloat64(2);
  const seq = view.getUint32(10);
  const serverMs = view.getUint16(14);
  const covers = view.getUint32(16);
  // Capture time on the server's clock = send time - the server's capture-to-send time.
  decodeFrame(new Uint8Array(buffer, 20), key,
    { seq, serverMs, capturedMs: sendMs - serverMs, covers });
}

// Decode as soon as a frame arrives, from either path; scheduleFrame decides when to draw.
function decodeFrame(data, key, info) {
  if (!decoder || decoder.state === 'closed') makeDecoder();
  if (waitingKey) {
    if (!key) {
      // Never wait silently: if deltas keep coming, ask for the keyframe we need.
      const t = performance.now();
      if (t - lastKfAsk > 500) { lastKfAsk = t; send({ t: 'kf' }); }
      return;
    }
    waitingKey = false;
  }
  if (decoder.decodeQueueSize > 2) {
    // This device can't keep up: skip ahead to a fresh keyframe instead of lagging behind.
    waitingKey = true;
    send({ t: 'kf' });
    return;
  }
  const timestamp = Math.round(performance.now() * 1000);
  pendingDecode.set(timestamp, { start: performance.now(), ...info });
  decoder.decode(new EncodedVideoChunk({ type: key ? 'key' : 'delta', timestamp, data }));
}

// Size the canvas to fit the window while keeping the desktop's shape.
function fit() {
  const scale = Math.min(stage.clientWidth / W, stage.clientHeight / H);
  wrap.style.width = Math.floor(W * scale) + 'px';
  wrap.style.height = Math.floor(H * scale) + 'px';
  drawCursor();
}

// ------------------------------------------------------------------ WebRTC (UDP) video
// The WebSocket keeps carrying input and control; only the video moves to UDP, where a lost
// packet costs one frame instead of freezing the connection until TCP resends it.

let pc = null;
let rtcTimer = 0;
let transport = 'TCP';
const rtpShown = new Map(); // RTP timestamp -> when the frame was shown
const rtpMeta = new Map();  // RTP timestamp -> { seq, srv } from the server
let lastRtcStats = null;

// Chrome/Edge: take each encoded frame as soon as it is reassembled from UDP packets, before
// the browser's own video player (which holds frames back to smooth playback), and decode it
// ourselves. Elsewhere, fall back to a <video> element.
const directFrames = 'createEncodedStreams' in RTCRtpReceiver.prototype && 'VideoDecoder' in window;

async function pumpEncodedFrames(receiver) {
  const { readable, writable } = receiver.createEncodedStreams();
  const reader = readable.getReader();
  const writer = writable.getWriter();
  waitingKey = true;
  for (;;) {
    let result;
    try { result = await reader.read(); } catch (e) { return; }
    if (result.done) return;
    const frame = result.value;
    const receivedAt = performance.now();
    bytes += frame.data.byteLength;
    decodeFrame(new Uint8Array(frame.data.slice(0)), frame.type === 'key', { rtp: frame.timestamp, recv: receivedAt });
    // Hand the frame back so the browser's receiver stays healthy (it is not displayed).
    writer.write(frame).catch(() => {});
  }
}

function startRtc() {
  if (!('RTCPeerConnection' in window) || pc) return;
  try { if (localStorage.getItem('transport') === 'tcp') return; } catch (e) { /* storage blocked */ }
  pc = new RTCPeerConnection(directFrames ? { iceServers: [], encodedInsertableStreams: true } : { iceServers: [] });
  pc.ontrack = (e) => {
    // Without smooth mode, ask the browser's own player (non-Chrome path) to show frames at
    // once; with it, leave its adaptive jitter buffer on so motion keeps an even rhythm.
    if (!smoothMode) {
      try { e.receiver.jitterBufferTarget = 0; } catch (err) { /* older browser */ }
      try { e.receiver.playoutDelayHint = 0; } catch (err) { /* older browser */ }
    }
    if (directFrames) {
      pumpEncodedFrames(e.receiver);
    } else {
      video.srcObject = e.streams[0] || new MediaStream([e.track]);
    }
  };
  pc.ondatachannel = (e) => {
    if (e.channel.label === 'input') {
      inputChannel = e.channel;
      inputChannel.onmessage = onChannelMessage;
    }
  };
  pc.onicecandidate = (e) => {
    if (e.candidate && e.candidate.candidate) {
      send({ t: 'rtc-ice', candidate: e.candidate.candidate, sdpMLineIndex: e.candidate.sdpMLineIndex });
    }
  };
  pc.onconnectionstatechange = () => {
    if (!pc) return;
    if (pc.connectionState === 'connected') {
      clearTimeout(rtcTimer);
      transport = 'UDP';
      if (!directFrames) video.style.display = 'block'; // direct frames are drawn on the canvas
    } else if (pc.connectionState === 'failed') {
      fallbackToTcp('UDP failed');
    }
  };
  send({ t: 'rtc-start' });
  rtcTimer = setTimeout(() => {
    if (pc && pc.connectionState !== 'connected') fallbackToTcp('UDP blocked');
  }, 8000);
}

async function onRtcOffer(sdp) {
  if (!pc) return;
  await pc.setRemoteDescription({ type: 'offer', sdp });
  const answer = await pc.createAnswer();
  await pc.setLocalDescription(answer);
  send({ t: 'rtc-answer', sdp: answer.sdp });
}

function closeRtc() {
  clearTimeout(rtcTimer);
  if (pc) { try { pc.close(); } catch (e) { /* already closed */ } }
  pc = null;
  inputChannel = null;
  lastRtcStats = null;
  video.srcObject = null;
  video.style.display = 'none';
  transport = 'TCP';
  clearOverlay();
}

function fallbackToTcp(reason) {
  closeRtc();
  transport = `TCP (${reason})`;
  waitingKey = true;
  send({ t: 'rtc-stop' }); // server switches back to sending frames over the WebSocket
  sendHello(false);
}

function trimMap(map) { while (map.size > 200) map.delete(map.keys().next().value); }

// The server tells us which RTP frame answers which input; the browser tells us when it
// showed that frame. Either can arrive first.
function onFrameMeta(m) {
  if (m.st) {
    frameMetaByRtp.set(m.ts, m);
    if (frameMetaByRtp.size > 200) frameMetaByRtp.delete(frameMetaByRtp.keys().next().value);
    tryBreakdown(m.ts);
  }
  const shownAt = rtpShown.get(m.ts);
  if (shownAt !== undefined) {
    rtpShown.delete(m.ts);
    if (m.covers !== undefined) clearOverlayUpTo(m.covers);
    if (m.seq) recordClick(m.seq, m.srv, shownAt);
  } else {
    rtpMeta.set(m.ts, m);
    trimMap(rtpMeta);
  }
}

function onRtpShown(rtpTimestamp, shownAt) {
  const m = rtpMeta.get(rtpTimestamp);
  if (m) {
    rtpMeta.delete(rtpTimestamp);
    if (m.covers !== undefined) clearOverlayUpTo(m.covers);
    if (m.seq) recordClick(m.seq, m.srv, shownAt);
  } else {
    rtpShown.set(rtpTimestamp, shownAt);
    trimMap(rtpShown);
  }
}

function onVideoFrame(now, md) {
  frames++;
  if (md.rtpTimestamp !== undefined) onRtpShown(md.rtpTimestamp, md.expectedDisplayTime || now);
  video.requestVideoFrameCallback(onVideoFrame);
}
if ('requestVideoFrameCallback' in HTMLVideoElement.prototype) video.requestVideoFrameCallback(onVideoFrame);

async function rtcStatsText() {
  if (!pc || transport !== 'UDP') return '';
  const stats = await pc.getStats();
  let inbound = null, pair = null;
  stats.forEach((s) => {
    if (s.type === 'inbound-rtp' && s.kind === 'video') inbound = s;
    if (s.type === 'candidate-pair' && s.nominated && s.state === 'succeeded') pair = s;
  });
  if (!inbound) return '';
  const prev = lastRtcStats;
  lastRtcStats = inbound;
  let text = '';
  if (pair && pair.currentRoundTripTime !== undefined) text += ` · UDP rtt ${Math.round(pair.currentRoundTripTime * 1000)} ms`;
  if (prev) {
    const frames = inbound.framesDecoded - prev.framesDecoded;
    const emitted = inbound.jitterBufferEmittedCount - prev.jitterBufferEmittedCount;
    if (frames > 0) text += ` · decode ${((inbound.totalDecodeTime - prev.totalDecodeTime) / frames * 1000).toFixed(1)} ms`;
    if (emitted > 0) text += ` · buffer ${Math.round((inbound.jitterBufferDelay - prev.jitterBufferDelay) / emitted * 1000)} ms`;
    text += ` · lost ${inbound.packetsLost - prev.packetsLost}`;
    if (smoothMode) text += ` · smooth +${Math.round(smoothMargin)} ms`;
    if (!directFrames) bytes += inbound.bytesReceived - prev.bytesReceived; // else counted per frame
  }
  return text;
}
addEventListener('resize', () => { fit(); scheduleScreenSize(); });

// Ask the server for a screen of this device's shape. Phones: 1.5x the visible area (sharp,
// yet ~1 megapixel at most, so no more CPU than a 720p desktop) with text scaled 1.5x so it
// is readable. Computers: the usual 1280x720.
const SCREEN_SCALE = 1.5;
let screenTimer = 0;
let lastAsked = '';

function desiredScreen() {
  if (!isTouch) return { w: 1280, h: 720, dpi: 96 };
  const vw = Math.round((window.visualViewport ? window.visualViewport.width : innerWidth));
  const vh = Math.round(stage.clientHeight || innerHeight);
  return { w: Math.round(vw * SCREEN_SCALE), h: Math.round(vh * SCREEN_SCALE), dpi: Math.round(96 * SCREEN_SCALE) };
}

function requestScreenSize() {
  const want = desiredScreen();
  const key = `${want.w}x${want.h}@${want.dpi}`;
  if (key === lastAsked) return; // the server rounds sizes; don't keep re-asking
  lastAsked = key;
  send({ t: 'resize', ...want });
}

function scheduleScreenSize() {
  // Wait until rotation/keyboard animations settle before resizing the server screen.
  // The on-screen keyboard shrinking the page is not a reason to resize.
  if (document.activeElement === kbd) return;
  clearTimeout(screenTimer);
  screenTimer = setTimeout(requestScreenSize, 400);
}
if (screen.orientation) screen.orientation.addEventListener('change', scheduleScreenSize);

function toRemote(clientX, clientY) {
  const rect = canvas.getBoundingClientRect();
  return {
    x: Math.round(((clientX - rect.left) / rect.width) * W),
    y: Math.round(((clientY - rect.top) / rect.height) * H),
  };
}

// ------------------------------------------------------------------ mouse (laptop)

const BUTTONS = { 0: 1, 1: 2, 2: 3 };

canvas.addEventListener('mousemove', (e) => {
  if (mode !== 'mouse') return;
  const p = toRemote(e.clientX, e.clientY);
  send({ t: 'm', x: p.x, y: p.y });
});
canvas.addEventListener('mousedown', (e) => {
  if (mode !== 'mouse' || !(e.button in BUTTONS)) return;
  e.preventDefault();
  canvas.focus();
  const p = toRemote(e.clientX, e.clientY);
  send({ t: 'b', b: BUTTONS[e.button], d: 1, x: p.x, y: p.y });
  ripple(e.clientX, e.clientY);
});
addEventListener('mouseup', (e) => {
  if (mode !== 'mouse' || !(e.button in BUTTONS)) return;
  send({ t: 'b', b: BUTTONS[e.button], d: 0 });
});
canvas.addEventListener('contextmenu', (e) => e.preventDefault());

let wheelAcc = 0;
canvas.addEventListener('wheel', (e) => {
  e.preventDefault();
  wheelAcc += e.deltaMode === 1 ? e.deltaY * 33 : e.deltaY;
  const steps = Math.trunc(wheelAcc / 100);
  if (steps) { wheelAcc -= steps * 100; send({ t: 'w', dy: steps }); }
}, { passive: false });

// ------------------------------------------------------------------ keyboard (physical)

function inTextField(target) {
  return target && (target.tagName === 'INPUT' || (target.tagName === 'TEXTAREA' && target.id !== 'kbd'));
}

addEventListener('keydown', (e) => {
  if (inTextField(e.target) || e.target === kbd) return;
  e.preventDefault();
  send({ t: 'k', c: e.code, d: 1 });
});
addEventListener('keyup', (e) => {
  if (inTextField(e.target) || e.target === kbd) return;
  e.preventDefault();
  send({ t: 'k', c: e.code, d: 0 });
});
addEventListener('blur', () => send({ t: 'release' }));
document.addEventListener('visibilitychange', () => { if (document.hidden) send({ t: 'release' }); });

// ------------------------------------------------------------------ keyboard (phone)

const kbd = $('kbd');
const SENTINEL = '  '; // keeps Backspace working even when the box looks empty

function resetKbd() { kbd.value = SENTINEL; kbd.setSelectionRange(SENTINEL.length, SENTINEL.length); }

function tapKey(sym) {
  const mods = [...latched];
  mods.forEach((m) => send({ t: 'k', sym: m, d: 1 }));
  send({ t: 'k', sym, d: 1 });
  send({ t: 'k', sym, d: 0 });
  mods.reverse().forEach((m) => send({ t: 'k', sym: m, d: 0 }));
  clearLatched();
}

function sendText(text) {
  if (!text) return;
  if (latched.size && text.length === 1) { tapKey(text.toLowerCase()); return; }
  send({ t: 'text', text }); // not "s": that field carries the latency sequence number
}

function syncKbd() {
  const value = kbd.value;
  if (value.length < SENTINEL.length) {
    for (let i = 0; i < SENTINEL.length - value.length; i++) tapKey('BackSpace');
  } else if (value.length > SENTINEL.length) {
    sendText(value.slice(SENTINEL.length));
  }
  resetKbd();
}

kbd.addEventListener('input', (e) => { if (!e.isComposing) syncKbd(); });
kbd.addEventListener('compositionend', syncKbd);
kbd.addEventListener('keydown', (e) => {
  // Hardware keys and keyboards that do send real key codes.
  const special = { Enter: 'Return', Tab: 'Tab', Escape: 'Escape', ArrowLeft: 'Left', ArrowRight: 'Right', ArrowUp: 'Up', ArrowDown: 'Down' };
  if (special[e.key]) { e.preventDefault(); tapKey(special[e.key]); }
});

$('bKbd').onclick = () => { resetKbd(); kbd.focus(); };

// ------------------------------------------------------------------ special keys bar

function clearLatched() {
  latched.clear();
  document.querySelectorAll('#keys [data-mod]').forEach((b) => b.classList.remove('on'));
}

$('bKeys').onclick = () => { $('keys').hidden = !$('keys').hidden; $('bKeys').classList.toggle('on'); fit(); };
$('keys').addEventListener('click', (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  if (b.dataset.mod) {
    const m = b.dataset.mod;
    if (latched.has(m)) { latched.delete(m); b.classList.remove('on'); } else { latched.add(m); b.classList.add('on'); }
  } else if (b.dataset.sym) {
    tapKey(b.dataset.sym);
  } else if (b.dataset.combo) {
    const parts = b.dataset.combo.split('+');
    const key = parts.pop();
    parts.forEach((m) => latched.add(m));
    tapKey(key);
  }
});

// ------------------------------------------------------------------ touch (phone)

const pad = { x: W / 2, y: H / 2 };
let touchState = null;
let lastTapEnd = 0;
let dragging = false;
let scrollAcc = 0;

function drawCursor() {
  if (mode !== 'trackpad') { cursorEl.style.display = 'none'; return; }
  const rect = canvas.getBoundingClientRect();
  const stageRect = stage.getBoundingClientRect();
  cursorEl.style.display = 'block';
  cursorEl.style.transform =
    `translate(${rect.left - stageRect.left + (pad.x / W) * rect.width - 2}px, ${rect.top - stageRect.top + (pad.y / H) * rect.height - 1}px)`;
}

function setMode(next) {
  mode = next;
  $('bMode').textContent = mode === 'trackpad' ? 'Trackpad' : 'Touch';
  canvas.style.cursor = mode === 'mouse' ? 'default' : 'none';
  drawCursor();
}

if (isTouch) {
  $('bMode').hidden = false;
  $('bMode').onclick = () => setMode(mode === 'trackpad' ? 'direct' : 'trackpad');
}

// ------------------------------------------------------------------ phone-style touch
// Tap = click where you touch. Swipe = scroll that spot, with momentum after a flick.
// Long-press = right-click menu; long-press then move = drag (select text, move windows).
const LONG_PRESS_MS = 500;
const MOVE_SLOP = 10;       // px a finger may wobble and still count as a tap
const SCROLL_STEP_PX = 30;  // finger travel per scroll-wheel step
let gesture = null;
let flingFrame = 0;

function wheelBy(acc) {
  // Finger moving up scrolls the content down, like a phone.
  const stepsY = Math.trunc(-acc.y / SCROLL_STEP_PX);
  const stepsX = Math.trunc(-acc.x / SCROLL_STEP_PX);
  if (stepsY || stepsX) {
    acc.y += stepsY * SCROLL_STEP_PX;
    acc.x += stepsX * SCROLL_STEP_PX;
    send({ t: 'w', dy: stepsY, dx: stepsX });
  }
}

function stopFling() { cancelAnimationFrame(flingFrame); flingFrame = 0; }

function startFling(vx, vy) {
  const acc = { x: 0, y: 0 };
  let last = performance.now();
  const step = (now) => {
    const dt = Math.min(50, now - last); last = now;
    acc.x += vx * dt; acc.y += vy * dt;
    wheelBy(acc);
    const decay = Math.pow(0.95, dt / 16);
    vx *= decay; vy *= decay;
    flingFrame = Math.hypot(vx, vy) > 0.05 ? requestAnimationFrame(step) : 0;
  };
  flingFrame = requestAnimationFrame(step);
}

function phoneTouchStart(e) {
  stopFling();
  if (e.touches.length !== 1) { if (gesture) clearTimeout(gesture.timer); gesture = null; return; }
  const t = e.touches[0];
  const now = performance.now();
  const p = toRemote(t.clientX, t.clientY);
  gesture = { sx: t.clientX, sy: t.clientY, x: t.clientX, y: t.clientY, last: now, p,
              kind: 'tap', acc: { x: 0, y: 0 }, vx: 0, vy: 0, dragging: false };
  send({ t: 'm', x: p.x, y: p.y }); // point at the touched spot (hover, scroll target)
  gesture.timer = setTimeout(() => {
    if (gesture && gesture.kind === 'tap') {
      gesture.kind = 'hold';
      if (navigator.vibrate) navigator.vibrate(15);
    }
  }, LONG_PRESS_MS);
}

function phoneTouchMove(e) {
  if (!gesture || e.touches.length !== 1) return;
  const t = e.touches[0];
  const now = performance.now();
  const dx = t.clientX - gesture.x, dy = t.clientY - gesture.y;
  const far = Math.hypot(t.clientX - gesture.sx, t.clientY - gesture.sy) > MOVE_SLOP;
  if (gesture.kind === 'tap' && far) { gesture.kind = 'scroll'; clearTimeout(gesture.timer); }
  if (gesture.kind === 'scroll') {
    gesture.acc.x += dx; gesture.acc.y += dy;
    wheelBy(gesture.acc);
    const dt = Math.max(1, now - gesture.last);
    gesture.vx = 0.7 * gesture.vx + 0.3 * (dx / dt);
    gesture.vy = 0.7 * gesture.vy + 0.3 * (dy / dt);
  } else if (gesture.kind === 'hold' && (far || gesture.dragging)) {
    if (!gesture.dragging) {
      send({ t: 'b', b: 1, d: 1, x: gesture.p.x, y: gesture.p.y });
      gesture.dragging = true;
    }
    const p = toRemote(t.clientX, t.clientY);
    send({ t: 'm', x: p.x, y: p.y });
  }
  gesture.x = t.clientX; gesture.y = t.clientY; gesture.last = now;
}

function phoneTouchEnd(e) {
  if (!gesture || e.touches.length) return;
  clearTimeout(gesture.timer);
  const g = gesture;
  gesture = null;
  if (g.kind === 'tap') {
    send({ t: 'b', b: 1, d: 1, x: g.p.x, y: g.p.y });
    send({ t: 'b', b: 1, d: 0 });
    ripple(g.sx, g.sy);
  } else if (g.kind === 'scroll') {
    if (performance.now() - g.last < 80 && Math.hypot(g.vx, g.vy) > 0.3) startFling(g.vx, g.vy);
  } else if (g.kind === 'hold') {
    if (g.dragging) {
      send({ t: 'b', b: 1, d: 0 });
    } else { // long-press = right-click menu
      send({ t: 'b', b: 3, d: 1, x: g.p.x, y: g.p.y });
      send({ t: 'b', b: 3, d: 0 });
      ripple(g.sx, g.sy);
    }
  }
}

canvas.addEventListener('touchcancel', () => {
  // The OS took the touch (notification shade, gesture nav): never leave a button held.
  if (gesture) {
    clearTimeout(gesture.timer);
    if (gesture.dragging) send({ t: 'b', b: 1, d: 0 });
    gesture = null;
  }
});

canvas.addEventListener('touchstart', (e) => {
  e.preventDefault();
  if (mode === 'direct') { phoneTouchStart(e); return; }
  if (mode === 'mouse') setMode('trackpad');
  const t = e.touches;
  const now = performance.now();
  if (t.length === 1) {
    touchState = { x: t[0].clientX, y: t[0].clientY, startX: t[0].clientX, startY: t[0].clientY, time: now, lastTime: now, fingers: 1, moved: false };
    if (mode === 'direct') {
      const p = toRemote(t[0].clientX, t[0].clientY);
      send({ t: 'b', b: 1, d: 1, x: p.x, y: p.y });
      ripple(t[0].clientX, t[0].clientY);
      dragging = true;
    } else if (now - lastTapEnd < 300) {
      // Double-tap and hold = drag (e.g. move a window or select text).
      send({ t: 'b', b: 1, d: 1, x: Math.round(pad.x), y: Math.round(pad.y) });
      dragging = true;
    }
  } else if (t.length === 2) {
    if (dragging && mode === 'direct') { send({ t: 'b', b: 1, d: 0 }); dragging = false; }
    touchState = { y: (t[0].clientY + t[1].clientY) / 2, time: now, fingers: 2, moved: false };
    scrollAcc = 0;
  }
}, { passive: false });

canvas.addEventListener('touchmove', (e) => {
  e.preventDefault();
  if (mode === 'direct') { phoneTouchMove(e); return; }
  if (!touchState) return;
  const t = e.touches;
  const now = performance.now();
  if (touchState.fingers === 2 && t.length >= 2) {
    const y = (t[0].clientY + t[1].clientY) / 2;
    scrollAcc += touchState.y - y;
    touchState.y = y;
    const steps = Math.trunc(scrollAcc / 25);
    if (steps) { scrollAcc -= steps * 25; send({ t: 'w', dy: steps }); touchState.moved = true; }
    return;
  }
  if (t.length !== 1) return;
  const dx = t[0].clientX - touchState.x;
  const dy = t[0].clientY - touchState.y;
  if (Math.hypot(t[0].clientX - touchState.startX, t[0].clientY - touchState.startY) > 8) touchState.moved = true;
  if (mode === 'direct') {
    const p = toRemote(t[0].clientX, t[0].clientY);
    send({ t: 'm', x: p.x, y: p.y });
  } else {
    const rect = canvas.getBoundingClientRect();
    const speed = Math.hypot(dx, dy) / Math.max(1, now - touchState.lastTime); // px per ms
    const gain = (W / rect.width) * Math.min(3, 0.8 + speed * 1.2);
    pad.x = Math.max(0, Math.min(W - 1, pad.x + dx * gain));
    pad.y = Math.max(0, Math.min(H - 1, pad.y + dy * gain));
    drawCursor();
    send({ t: 'm', x: Math.round(pad.x), y: Math.round(pad.y) });
  }
  touchState.x = t[0].clientX;
  touchState.y = t[0].clientY;
  touchState.lastTime = now;
}, { passive: false });

canvas.addEventListener('touchend', (e) => {
  e.preventDefault();
  if (mode === 'direct') { phoneTouchEnd(e); return; }
  if (!touchState || e.touches.length) return;
  const now = performance.now();
  const quick = now - touchState.time < 250 && !touchState.moved;
  if (touchState.fingers === 2) {
    if (quick) { // two-finger tap = right click
      send({ t: 'b', b: 3, d: 1, x: Math.round(pad.x), y: Math.round(pad.y) });
      send({ t: 'b', b: 3, d: 0 });
    }
  } else if (dragging) {
    send({ t: 'b', b: 1, d: 0 });
    dragging = false;
  } else if (quick && mode === 'trackpad') { // tap = left click
    send({ t: 'b', b: 1, d: 1, x: Math.round(pad.x), y: Math.round(pad.y) });
    const tip = cursorEl.getBoundingClientRect();
    ripple(tip.left + 2, tip.top + 1);
    send({ t: 'b', b: 1, d: 0 });
    lastTapEnd = now;
  }
  touchState = null;
}, { passive: false });

// ------------------------------------------------------------------ panels: send, inbox, clipboard

function openPanel(id) {
  document.querySelectorAll('.panel').forEach((p) => { p.hidden = p.id !== id; });
  if (id === 'filesPanel') refreshFiles();
}
document.querySelectorAll('[data-close]').forEach((b) => { b.onclick = () => { b.closest('.panel').hidden = true; }; });

let toastTimer = 0;
function toast(text) {
  const el = $('toast');
  el.textContent = text;
  el.style.display = 'block';
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.style.display = 'none'; }, 3000);
}

$('bSend').onclick = () => openPanel('sendPanel');
$('linkGo').onclick = async () => {
  const url = $('linkInput').value.trim();
  if (!url) return;
  const response = await fetch(BASE + 'api/jobs', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url }) });
  const job = await response.json();
  if (!response.ok) { toast(job.error || 'Could not start the download'); return; }
  $('linkInput').value = '';
  toast('Accepted — the server is downloading it. You can close this page.');
  openPanel('filesPanel');
};

$('fileGo').onclick = () => $('filePick').click();
$('filePick').onchange = () => {
  const files = [...$('filePick').files];
  if (!files.length) return;
  const form = new FormData();
  files.forEach((f) => form.append('file', f, f.name));
  const xhr = new XMLHttpRequest();
  xhr.open('POST', BASE + 'api/upload');
  xhr.upload.onprogress = (e) => {
    if (e.lengthComputable) $('uploadProgress').textContent = `Uploading… ${Math.round((e.loaded / e.total) * 100)}%`;
  };
  xhr.onload = () => {
    $('uploadProgress').textContent = '';
    $('filePick').value = '';
    if (xhr.status === 200) { toast('Saved to Inbox on the server'); openPanel('filesPanel'); } else toast('Upload failed');
  };
  xhr.onerror = () => { $('uploadProgress').textContent = ''; toast('Upload failed — check the connection'); };
  xhr.send(form);
};

function formatSize(n) {
  if (n == null) return '?';
  const units = ['B', 'KB', 'MB', 'GB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${units[i]}`;
}

function escapeHtml(text) {
  return String(text).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

let filesTimer = 0;
async function refreshFiles() {
  clearTimeout(filesTimer);
  if ($('filesPanel').hidden) return;
  const data = await (await fetch(BASE + 'api/files')).json();
  const active = data.jobs.filter((j) => j.kind === 'link').slice(0, 10);
  $('jobsList').innerHTML = active.length ? '<div class="muted">Downloads</div>' + active.map((j) => {
    const progress = j.status === 'downloading'
      ? `${formatSize(j.bytes)}${j.total ? ' of ' + formatSize(j.total) : ''}`
      : j.status === 'failed' ? escapeHtml(j.error || 'failed') : j.status;
    return `<div class="item"><span>${escapeHtml(j.name || j.url)}</span><span class="${j.status}">${progress}</span></div>`;
  }).join('') : '';
  $('filesList').innerHTML = '<div class="muted" style="margin-top:8px">Files · ' + formatSize(data.free) + ' free on server</div>' +
    (data.files.length ? data.files.map((f) =>
      `<div class="item"><a href="${BASE}files/${encodeURIComponent(f.name)}">${escapeHtml(f.name)}</a><span class="muted">${formatSize(f.size)}</span></div>`).join('')
      : '<div class="muted">Empty. Send a link or a file.</div>');
  filesTimer = setTimeout(refreshFiles, active.some((j) => j.status === 'downloading' || j.status === 'queued') ? 1000 : 4000);
}
$('bFiles').onclick = () => openPanel('filesPanel');

$('bClip').onclick = async () => {
  openPanel('clipPanel');
  if (navigator.clipboard && navigator.clipboard.readText) {
    try { $('clipText').value = await navigator.clipboard.readText(); } catch (e) { /* permission denied: user can paste manually */ }
  }
};
$('clipSend').onclick = () => { send({ t: 'clip-set', s: $('clipText').value }); toast('Sent — press Ctrl+V on the server'); };
$('clipGet').onclick = () => send({ t: 'clip-get' });

$('bFull').onclick = async () => {
  try {
    await document.documentElement.requestFullscreen();
    if (screen.orientation && screen.orientation.lock) await screen.orientation.lock('landscape');
  } catch (e) { /* not supported on this device */ }
  setTimeout(fit, 300);
};

// ------------------------------------------------------------------ status line

function setStatus(live, text) {
  $('stat').classList.toggle('live', live);
  $('statText').textContent = text;
}

setInterval(async () => {
  send({ t: 'ping', c: performance.now() });
  const rtcText = await rtcStatsText().catch(() => '');
  if (ws && ws.readyState === WebSocket.OPEN) {
    let click = '';
    if (clickSamples.length) {
      const median = (xs) => xs.slice().sort((a, b) => a - b)[Math.floor(xs.length / 2)];
      click = ` · click→screen ${Math.round(median(clickSamples.map((c) => c.total)))} ms` +
        ` (server ${Math.round(median(clickSamples.map((c) => c.server)))})`;
    }
    const detail = rtcText || ` · ${decodeMs.toFixed(1)} ms decode`;
    const inputPath = inputChannel && inputChannel.readyState === 'open' ? 'UDP' : 'TCP';
    setStatus(true, `video ${transport} · input ${inputPath} · ${frames} fps · patches ${patches}/s · ${Math.round(rtt)} ms ping${click}${detail} · ${(bytes * 8 / 1e6).toFixed(1)} Mbps`);
  }
  frames = 0;
  patches = 0;
  bytes = 0;
}, 1000);

// ------------------------------------------------------------------ start

if (!('VideoDecoder' in window)) {
  setStatus(false, 'This browser is too old (needs WebCodecs). Use Chrome, Edge or Safari 16.4+.');
} else {
  setMode(mode);
  resetKbd();
  fit();
  signIn().then(connect);
}

// The workspace link carries the access key after '#' (never sent to any server or log).
// Trade it once for a secure cookie, then remove it from the address bar and history.
// Opened from the app's server list (/hub/s/<id>/): show a way back to the list.
{
  const fromHub = BASE.match(/^(.*\/)s\/[^/]+\/$/);
  const button = document.getElementById('serversBtn');
  if (fromHub && button) {
    button.hidden = false;
    button.onclick = () => { location.href = fromHub[1]; };
    watchAiRequests(fromHub[1]);
  }
}

// While you are inside a server, an AI's request to change something still pops up here.
function watchAiRequests(hubBase) {
  const box = document.createElement('div');
  box.style.cssText = 'position:fixed;left:8px;right:8px;top:52px;z-index:40;max-width:480px;margin:0 auto;'
    + 'background:#1b2027;border:2px solid #2f6fed;border-radius:14px;padding:14px;box-shadow:0 10px 40px #000c;display:none';
  document.body.appendChild(box);
  let shownId = null;
  const esc = (t) => String(t).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  setInterval(async () => {
    if (document.hidden) return;
    let pending;
    try { pending = await (await fetch(hubBase + 'api/approvals')).json(); } catch (e) { return; }
    if (!Array.isArray(pending)) return;
    if (shownId && !pending.some((a) => a.id === shownId)) { box.style.display = 'none'; shownId = null; }
    if (shownId || !pending.length) return;
    const a = pending[0];
    shownId = a.id;
    const labels = {
      run_command: 'run this command', shell_open: 'open a shell session',
      command_input: 'send input to a job', command_kill: 'stop a running job',
      read_file: 'read a protected file', write_file: 'change a file',
      manage_file: 'manage files', service_control: 'control a service',
      docker_control: 'control a container', signal_process: 'signal a process',
      use_screen: 'use the screen',
    };
    const what = labels[a.tool] || a.tool;
    const btn = 'border:0;border-radius:10px;padding:11px;font:inherit;color:#e8ecf1;flex:1;cursor:pointer;';
    const protBadge = a.protected
      ? `<div style="margin-top:6px;font-size:13px;color:#ffb3b3"><span style="background:#452026;color:#ffb3b3;padding:2px 8px;border-radius:12px;font-size:12px;font-weight:600">protected</span> ${esc(a.reason || 'Requires explicit Allow.')}</div>`
      : '';
    const allow10Btn = a.protected
      ? ''
      : `<button data-d="allow10" style="${btn}background:#262d36">Allow 10 min</button>`;
    box.style.borderColor = a.protected ? '#ff6b6b' : '#2f6fed';
    box.innerHTML = `<b>🤖 ${esc(a.key_name)} wants to ${esc(what)}</b> <span style="color:#9aa5b1">on ${esc(a.server_name)}</span>
      ${protBadge}
      <div style="background:#0d1014;border-radius:10px;padding:10px;margin:10px 0;font:13px/1.5 ui-monospace,monospace;white-space:pre-wrap;word-break:break-word;max-height:30vh;overflow:auto">${esc(a.detail || a.summary)}</div>
      <div style="display:flex;gap:8px"><button data-d="deny" style="${btn}background:#3a2228;color:#ffb3b3">Deny</button>
      <button data-d="allow" style="${btn}background:#2f6fed;font-weight:600">Allow</button>
      ${allow10Btn}</div>`;
    box.style.display = 'block';
    if (navigator.vibrate) navigator.vibrate([150, 80, 150]);
    box.onclick = async (event) => {
      const d = event.target.dataset.d;
      if (!d) return;
      box.style.display = 'none';
      await fetch(hubBase + 'api/approvals/' + a.id, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ decision: d }) }).catch(() => {});
    };
  }, 2000);
}

async function signIn() {
  const match = location.hash.match(/(?:^#|&)k=([^&]+)/);
  if (!match) return;
  history.replaceState(null, '', location.pathname);
  try {
    const response = await fetch(BASE + 'auth', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key: decodeURIComponent(match[1]) }),
    });
    if (!response.ok) setStatus(false, (await response.json()).error || 'Sign-in failed');
  } catch (e) {
    setStatus(false, 'Could not reach the server');
  }
}
