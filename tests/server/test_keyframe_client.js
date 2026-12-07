#!/usr/bin/env node
'use strict';

/**
 * Verifies the client-side keyframe fix in agent/static/client.js by executing
 * the real client.js code inside a Node vm context with minimal DOM/WebCodecs stubs.
 *
 * Checks:
 * 1. A window focus event when document.hidden === false and sentHidden === false
 *    does NOT set waitingKey = true (prevents spurious picture freeze).
 * 2. A real hidden -> visible transition DOES set waitingKey = true.
 * 3. decodeFrame() while waitingKey === true with delta frames sends {t: 'kf'}
 *    at most once every 500 ms, and clears waitingKey when a keyframe arrives.
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const clientJsPath = process.argv[2] || path.join(__dirname, '..', '..', 'agent', 'static', 'client.js');
const src = fs.readFileSync(clientJsPath, 'utf8');

function makeElement(id) {
  const listeners = {};
  const classSet = new Set();
  return {
    id,
    width: 1280,
    height: 720,
    hidden: false,
    value: '',
    textContent: '',
    style: {},
    dataset: {},
    clientWidth: 1280,
    clientHeight: 720,
    classList: {
      toggle: (c, force) => {
        if (force === undefined) {
          if (classSet.has(c)) classSet.delete(c); else classSet.add(c);
        } else if (force) classSet.add(c); else classSet.delete(c);
      },
      add: (c) => classSet.add(c),
      remove: (c) => classSet.delete(c),
    },
    getContext: () => ({
      clearRect: () => {},
      drawImage: () => {},
      putImageData: () => {},
    }),
    getBoundingClientRect: () => ({ left: 0, top: 0, width: 1280, height: 720 }),
    addEventListener: (ev, fn) => {
      (listeners[ev] = listeners[ev] || []).push(fn);
    },
    setSelectionRange: () => {},
    focus: () => {},
    closest: () => null,
    _listeners: listeners,
  };
}

const elements = new Map();
const getEl = (id) => {
  if (!elements.has(id)) elements.set(id, makeElement(id));
  return elements.get(id);
};

let fakeNow = 10000;
const sentMessages = [];
const decodedChunks = [];
const windowListeners = {};
const docListeners = {};
const intervals = [];

class FakeWebSocket {
  constructor(url) {
    this.url = url;
    this.readyState = FakeWebSocket.OPEN;
    this.binaryType = 'arraybuffer';
    FakeWebSocket.last = this;
  }
  send(data) {
    sentMessages.push(JSON.parse(data));
  }
}
FakeWebSocket.OPEN = 1;
FakeWebSocket.CONNECTING = 0;

class FakeVideoDecoder {
  constructor(opts) {
    this._opts = opts;
    this.state = 'configured';
    this.decodeQueueSize = 0;
  }
  configure() {}
  decode(chunk) { decodedChunks.push(chunk); }
  close() { this.state = 'closed'; }
}

class FakeEncodedVideoChunk {
  constructor(opts) { Object.assign(this, opts); }
}

const sandbox = {
  console,
  Math,
  Date,
  JSON,
  Map,
  Set,
  Array,
  Uint8Array,
  Uint8ClampedArray,
  DataView,
  URLSearchParams,
  Promise,
  Error,
  ImageData: function (arr, w, h) { this.data = arr; this.width = w; this.height = h; },
  HTMLCanvasElement: function () {},
  HTMLVideoElement: { prototype: {} },
  RTCRtpReceiver: { prototype: {} },
  VideoDecoder: FakeVideoDecoder,
  EncodedVideoChunk: FakeEncodedVideoChunk,
  WebSocket: FakeWebSocket,
  fetch: () => Promise.resolve({ ok: true, json: () => Promise.resolve({}) }),
  history: { replaceState: () => {} },
  location: { pathname: '/', search: '', hash: '', protocol: 'http:', host: '127.0.0.1:8090' },
  localStorage: { getItem: () => null, setItem: () => {} },
  matchMedia: () => ({ matches: false }),
  navigator: {},
  screen: {},
  innerWidth: 1280,
  innerHeight: 720,
  performance: { now: () => fakeNow },
  setInterval: (fn, ms) => { const id = intervals.length + 1; intervals.push(id); return id; },
  clearInterval: () => {},
  setTimeout: () => 1,
  clearTimeout: () => {},
  requestAnimationFrame: () => 1,
  cancelAnimationFrame: () => {},
  addEventListener: (ev, fn) => {
    (windowListeners[ev] = windowListeners[ev] || []).push(fn);
  },
  document: {
    hidden: false,
    activeElement: null,
    documentElement: makeElement('html'),
    body: { appendChild: () => {} },
    getElementById: getEl,
    createElement: (tag) => makeElement(tag),
    querySelectorAll: () => [],
    addEventListener: (ev, fn) => {
      (docListeners[ev] = docListeners[ev] || []).push(fn);
    },
  },
};
sandbox.window = sandbox;

vm.createContext(sandbox);
// Expose `let` bindings inside vm by appending an accessor helper at the bottom of the evaluated copy.
const instrumented = src + `
;this.__testApi = {
  getWaitingKey: () => waitingKey,
  setWaitingKey: (v) => { waitingKey = v; },
  getLastKfAsk: () => lastKfAsk,
  setLastKfAsk: (v) => { lastKfAsk = v; },
  sendVisibility,
  decodeFrame,
  makeDecoder,
};
`;
vm.runInContext(instrumented, sandbox, { filename: 'client.js' });

// Wait one microtask tick for signIn().then(connect) to create FakeWebSocket
setImmediate(() => {
  const api = sandbox.__testApi;
  assert.ok(FakeWebSocket.last, 'connect() should open WebSocket');

  // 1. Simulate initial keyframe cleared waitingKey = false
  api.setWaitingKey(false);
  sentMessages.length = 0;

  // Trigger focus while never hidden -> waitingKey MUST stay false
  sandbox.document.hidden = false;
  for (const fn of (windowListeners.focus || [])) fn();
  assert.strictEqual(api.getWaitingKey(), false, 'focus without prior hidden must NOT set waitingKey=true');

  // 2. Real hidden -> visible transition MUST set waitingKey = true
  sandbox.document.hidden = true;
  for (const fn of (docListeners.visibilitychange || [])) fn();
  assert.strictEqual(api.getWaitingKey(), false, 'hiding does not set waitingKey=true');

  sandbox.document.hidden = false;
  for (const fn of (docListeners.visibilitychange || [])) fn();
  assert.strictEqual(api.getWaitingKey(), true, 'hidden -> visible must set waitingKey=true');

  // 3. Delta frames while waitingKey=true must send {t:'kf'} at most every 500 ms
  sentMessages.length = 0;
  decodedChunks.length = 0;
  api.setLastKfAsk(0);
  fakeNow = 20000;
  api.decodeFrame(new Uint8Array([1, 2, 3]), false, { seq: 0, serverMs: 1, capturedMs: 1, covers: 0 });
  assert.strictEqual(sentMessages.filter((m) => m.t === 'kf').length, 1, 'first delta while waitingKey sends 1 kf');
  assert.strictEqual(decodedChunks.length, 0, 'delta while waitingKey is not decoded');

  // 100 ms later: suppressed
  fakeNow = 20100;
  api.decodeFrame(new Uint8Array([1, 2, 3]), false, { seq: 0, serverMs: 1, capturedMs: 1, covers: 0 });
  assert.strictEqual(sentMessages.filter((m) => m.t === 'kf').length, 1, 'delta within 500 ms must not send extra kf');

  // 550 ms later: sends 1 more kf
  fakeNow = 20550;
  api.decodeFrame(new Uint8Array([1, 2, 3]), false, { seq: 0, serverMs: 1, capturedMs: 1, covers: 0 });
  assert.strictEqual(sentMessages.filter((m) => m.t === 'kf').length, 2, 'delta after >500 ms sends next kf');

  // Keyframe arrives: waitingKey clears and frame decodes
  fakeNow = 20600;
  api.decodeFrame(new Uint8Array([4, 5, 6]), true, { seq: 0, serverMs: 1, capturedMs: 1, covers: 0 });
  assert.strictEqual(api.getWaitingKey(), false, 'keyframe clears waitingKey');
  assert.strictEqual(decodedChunks.length, 1, 'keyframe is decoded');

  console.log('keyframe_fix_ok: focus-safe, visible->waitingKey, kf throttled >500ms');
});
