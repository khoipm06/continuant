import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

const repoRoot = process.argv[2] || path.resolve(import.meta.dirname, "../../..");

function readRepoFile(...parts) {
  return fs.readFileSync(path.join(repoRoot, ...parts), "utf8");
}

// --- Part 1: Service Worker privacy, cache isolation, and closed-tab private push ---
async function testServiceWorker() {
  const swSource = readRepoFile("web", "sw.js");
  const listeners = new Map();
  const shownNotifications = [];
  const openedUrls = [];
  const cachedEntries = new Map();
  let skipWaitingCalled = false;
  let claimCalled = false;

  const cacheObj = {
    async addAll(urls) {
      for (const u of urls) cachedEntries.set(u, { status: 200, url: u });
    },
    async put(req, res) {
      const key = typeof req === "string" ? req : req.url;
      cachedEntries.set(key, res);
    },
    async match(req) {
      const key = typeof req === "string" ? req : req.url;
      return cachedEntries.get(key) || undefined;
    },
  };

  const sandbox = {
    URL,
    Headers,
    Response,
    Request,
    console,
    setTimeout,
    clearTimeout,
    caches: {
      async open() {
        return cacheObj;
      },
      async keys() {
        return ["continuant-shell-old"];
      },
      async delete() {
        return true;
      },
      async match(req) {
        return cacheObj.match(req);
      },
    },
    fetch: async (req) => {
      const url = typeof req === "string" ? req : req.url;
      return {
        ok: true,
        status: 200,
        type: "basic",
        url,
        clone() {
          return { ...this };
        },
      };
    },
  };
  sandbox.self = {
    location: new URL("https://console.example.invalid/sw.js"),
    addEventListener(type, fn) {
      listeners.set(type, fn);
    },
    skipWaiting() {
      skipWaitingCalled = true;
      return Promise.resolve();
    },
    clients: {
      async claim() {
        claimCalled = true;
      },
      async matchAll() {
        // Console is closed (no open window clients).
        return [];
      },
      async openWindow(u) {
        openedUrls.push(u);
        return { focused: true };
      },
    },
    registration: {
      async showNotification(title, options) {
        shownNotifications.push({ title, options });
      },
    },
  };
  sandbox.globalThis = sandbox;

  vm.runInNewContext(swSource, sandbox, { filename: "web/sw.js" });

  // Install & activate
  const waitPromises = [];
  assert.ok(listeners.has("install"), "sw.js must listen for install");
  listeners.get("install")({ waitUntil: (p) => waitPromises.push(p) });
  await Promise.all(waitPromises.splice(0));
  assert.ok(skipWaitingCalled, "install should call skipWaiting");

  assert.ok(listeners.has("activate"), "sw.js must listen for activate");
  listeners.get("activate")({ waitUntil: (p) => waitPromises.push(p) });
  await Promise.all(waitPromises.splice(0));
  assert.ok(claimCalled, "activate should claim clients");

  // Fetch must NEVER cache /api/* or Authorization requests
  let responded = null;
  listeners.get("fetch")({
    request: {
      method: "GET",
      url: "https://console.example.invalid/api/goals",
      mode: "cors",
      headers: new Headers({ Authorization: "Bearer super-secret-owner-token-123456" }),
    },
    respondWith(p) {
      responded = p;
    },
  });
  if (responded) await responded;
  for (const key of cachedEntries.keys()) {
    assert.ok(!key.includes("/api/"), `sw.js cached private API route: ${key}`);
  }

  // Closed-tab push event MUST deliver private lock-screen-safe notification without exposing private body
  assert.ok(listeners.has("push"), "sw.js must listen for push");
  const secretText = "PRIVATE_MEDICAL_NOTE_DO_NOT_LEAK";
  listeners.get("push")({
    data: {
      json() {
        return {
          title: "Continuant",
          body: secretText,
          urgency: "critical",
          tag: "thread-42",
          view: "inbox",
          private: true,
        };
      },
      text() {
        return JSON.stringify({ body: secretText });
      },
    },
    waitUntil: (p) => waitPromises.push(p),
  });
  await Promise.all(waitPromises.splice(0));

  assert.equal(shownNotifications.length, 1, "push while closed should show one notification");
  const notif = shownNotifications[0];
  assert.ok(!notif.title.includes(secretText), "lock-screen title must not leak private text");
  assert.ok(
    !(notif.options && String(notif.options.body || "").includes(secretText)),
    "lock-screen body must not leak private text by default"
  );
  assert.equal(notif.options.tag, "thread-42");

  // Notification click must open same-origin console path and reject external URLs
  let closed = false;
  listeners.get("notificationclick")({
    notification: {
      data: { url: "https://evil.example.org/phish", view: "activity" },
      close() {
        closed = true;
      },
    },
    waitUntil: (p) => waitPromises.push(p),
  });
  await Promise.all(waitPromises.splice(0));
  assert.ok(closed, "notificationclick must close notification");
  assert.equal(openedUrls.length, 1);
  assert.ok(openedUrls[0].startsWith("/"), `notificationclick must stay same-origin, got ${openedUrls[0]}`);
}

// --- Part 2: Lightweight DOM environment to execute real index.html script for SC-8 ---
class FakeElement {
  constructor(tag, id = "") {
    this.tagName = tag.toUpperCase();
    this.id = id;
    this.className = "";
    this.hidden = false;
    this.disabled = false;
    this.required = false;
    this.open = false;
    this.checked = false;
    this.value = "";
    this.type = "";
    this.name = "";
    this.placeholder = "";
    this.href = "";
    this.title = "";
    this.srcObject = null;
    this.files = [];
    this.children = [];
    this.parentNode = null;
    this.attributes = new Map();
    this.listeners = new Map();
    this.style = {};
    this._textContent = "";
    if (id) this.attributes.set("id", id);
  }
  get textContent() {
    if (this.children.length === 0) return this._textContent;
    return this.children.map((c) => (typeof c === "string" ? c : c.textContent)).join("");
  }
  set textContent(v) {
    this.children = [];
    this._textContent = v == null ? "" : String(v);
  }
  setAttribute(k, v) {
    const s = String(v);
    this.attributes.set(k, s);
    if (k === "id") this.id = s;
    if (k === "class") this.className = s;
    if (k === "hidden") this.hidden = true;
    if (k === "type") this.type = s;
    if (k === "value") this.value = s;
    if (k === "name") this.name = s;
  }
  getAttribute(k) {
    if (k === "id" && this.id) return this.id;
    return this.attributes.has(k) ? this.attributes.get(k) : null;
  }
  hasAttribute(k) {
    return this.attributes.has(k);
  }
  removeAttribute(k) {
    this.attributes.delete(k);
    if (k === "hidden") this.hidden = false;
  }
  appendChild(child) {
    if (child && typeof child === "object") {
      if (child.parentNode && child.parentNode !== this) {
        child.parentNode.removeChild(child);
      }
      child.parentNode = this;
    }
    this.children.push(child);
    return child;
  }
  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx !== -1) {
      this.children.splice(idx, 1);
      if (child && typeof child === "object") child.parentNode = null;
    }
    return child;
  }
  insertBefore(node, ref) {
    if (node.parentNode) node.parentNode.removeChild(node);
    node.parentNode = this;
    if (!ref) {
      this.children.push(node);
      return node;
    }
    const idx = this.children.indexOf(ref);
    if (idx === -1) this.children.push(node);
    else this.children.splice(idx, 0, node);
    return node;
  }
  replaceChildren(...nodes) {
    for (const c of this.children) {
      if (c && typeof c === "object") c.parentNode = null;
    }
    this.children = [];
    this._textContent = "";
    for (const n of nodes) this.appendChild(n);
  }
  remove() {
    if (this.parentNode) this.parentNode.removeChild(this);
  }
  addEventListener(ev, fn) {
    if (!this.listeners.has(ev)) this.listeners.set(ev, []);
    this.listeners.get(ev).push(fn);
  }
  dispatchEvent(ev) {
    const event = {
      type: typeof ev === "string" ? ev : ev.type,
      target: this,
      currentTarget: this,
      defaultPrevented: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
      stopPropagation() {},
      ...(typeof ev === "object" ? ev : {}),
    };
    const fns = this.listeners.get(event.type) || [];
    for (const fn of fns.slice()) {
      fn.call(this, event);
    }
    return !event.defaultPrevented;
  }
  click() {
    if (this.disabled) return;
    this.dispatchEvent({ type: "click" });
  }
  focus() {
    if (this._doc) this._doc.activeElement = this;
  }
  reset() {
    const walk = (n) => {
      if (!n || typeof n !== "object") return;
      if (n.tagName === "INPUT" || n.tagName === "TEXTAREA") {
        n.value = "";
        n.checked = false;
      }
      for (const c of n.children || []) walk(c);
    };
    walk(this);
  }
  contains(other) {
    if (other === this) return true;
    for (const c of this.children) {
      if (c && typeof c === "object" && c.contains && c.contains(other)) return true;
    }
    return false;
  }
  closest(sel) {
    let cur = this;
    while (cur) {
      if (sel.startsWith(".") && cur.className.split(/\s+/).includes(sel.slice(1))) return cur;
      cur = cur.parentNode;
    }
    return null;
  }
  querySelectorAll(sel) {
    const results = [];
    const attrMatch = /^\[([a-zA-Z0-9_-]+)(?:="([^"]*)")?\]$/.exec(sel);
    const walk = (node) => {
      for (const c of node.children || []) {
        if (!(c instanceof FakeElement)) continue;
        if (attrMatch) {
          const [, k, v] = attrMatch;
          if (v === undefined ? c.hasAttribute(k) : c.getAttribute(k) === v) results.push(c);
        } else if (sel.startsWith(".") && c.className.split(/\s+/).includes(sel.slice(1))) {
          results.push(c);
        } else if (c.tagName === sel.toUpperCase()) {
          results.push(c);
        }
        walk(c);
      }
    };
    walk(this);
    return results;
  }
  querySelector(sel) {
    return this.querySelectorAll(sel)[0] || null;
  }
  get nextElementSibling() {
    if (!this.parentNode) return null;
    const idx = this.parentNode.children.indexOf(this);
    return this.parentNode.children[idx + 1] || null;
  }
  get previousElementSibling() {
    if (!this.parentNode) return null;
    const idx = this.parentNode.children.indexOf(this);
    return idx > 0 ? this.parentNode.children[idx - 1] : null;
  }
}

function buildFakeDOMFromHTML(html) {
  const byId = new Map();
  const root = new FakeElement("body");
  const doc = {
    body: root,
    hidden: false,
    activeElement: null,
    listeners: new Map(),
    getElementById(id) {
      return byId.get(id) || null;
    },
    createElement(tag) {
      const el = new FakeElement(tag);
      el._doc = doc;
      return el;
    },
    createTextNode(text) {
      return { textContent: String(text), parentNode: null };
    },
    querySelectorAll(sel) {
      return root.querySelectorAll(sel);
    },
    querySelector(sel) {
      return root.querySelector(sel);
    },
    contains(node) {
      return root.contains(node) || (node && node.id && byId.has(node.id));
    },
    addEventListener(ev, fn) {
      if (!this.listeners.has(ev)) this.listeners.set(ev, []);
      this.listeners.get(ev).push(fn);
    },
    dispatchEvent(ev) {
      const fns = this.listeners.get(ev.type) || [];
      for (const fn of fns.slice()) fn(ev);
    },
  };
  root._doc = doc;

  // Parse body elements (tags with id/data-*/value/hidden/type/class) into the DOM tree
  const bodyMatch = /<body>([\s\S]*?)<script>/.exec(html);
  assert.ok(bodyMatch, "could not locate <body>...<script> in index.html");
  const bodyHtml = bodyMatch[1];
  const tagRegex = /<([a-zA-Z0-9-]+)([^>]*)>/g;
  let m;
  while ((m = tagRegex.exec(bodyHtml)) !== null) {
    const [, tag, rawAttrs] = m;
    const el = new FakeElement(tag);
    el._doc = doc;
    const attrRe = /([a-zA-Z0-9_-]+)(?:="([^"]*)")?/g;
    let am;
    while ((am = attrRe.exec(rawAttrs)) !== null) {
      const [, k, v] = am;
      if (k === "/") continue;
      if (k === "hidden") el.hidden = true;
      else if (k === "checked") el.checked = true;
      else if (k === "disabled") el.disabled = true;
      else el.setAttribute(k, v === undefined ? "" : v);
    }
    if (el.id) byId.set(el.id, el);
    root.appendChild(el);
  }
  return { document: doc, byId };
}

async function flushMicrotasks(turns = 8) {
  for (let i = 0; i < turns; i += 1) {
    await new Promise((r) => setImmediate(r));
  }
}

async function testConsoleSC8() {
  const html = readRepoFile("index.html");
  const scriptMatch = /<script>([\s\S]*?)<\/script>/.exec(html);
  assert.ok(scriptMatch, "index.html must contain inline <script>");
  const { document } = buildFakeDOMFromHTML(html);

  const apiCalls = [];
  const speechEvents = [];
  let mediaRecorderConstructed = 0;
  let cameraMode = "deny"; // "deny" | "unsupported"
  let screenMode = "active"; // "active" | "unsupported"
  const createdTracks = [];

  function makeTrack(kind, label) {
    const track = {
      kind,
      label,
      readyState: "live",
      stopped: false,
      onended: null,
      listeners: new Map(),
      addEventListener(ev, fn) {
        if (!this.listeners.has(ev)) this.listeners.set(ev, []);
        this.listeners.get(ev).push(fn);
      },
      stop() {
        this.stopped = true;
        this.readyState = "ended";
      },
    };
    createdTracks.push(track);
    return track;
  }

  let goalsState = [
    {
      id: "goal-sc8",
      goal: "Help prepare release notes",
      once: true,
      interval: 0,
      state: "completed",
      updated: "2026-12-18T00:00:00Z",
      result: "Draft release notes are ready.",
      messages: [
        { role: "user", text: "Help prepare release notes", time: "2026-12-18T00:00:00Z" },
        { role: "assistant", text: "Draft release notes are ready.", time: "2026-12-18T00:00:01Z" },
      ],
      history: [],
    },
  ];
  let mediaSessionState = {
    raw_recording_default: false,
    sessions: [],
    transcripts: [],
    attachments: [],
  };
  let controlsState = {
    emergency_stopped: false,
    remote_input_enabled: false,
    takeover: { active: false, mode: "handback", target_id: "", target_label: "", generation: 0 },
    targets: [
      { id: "browser-1", connection_id: "browser", provider_account: "acct-1", generation: 1, label: "Paired browser", status: "active", kind: "browser" },
    ],
    receipts: [],
    activity: [],
    passkeys: [],
  };
  let pushConfigState = {
    vapid_public_key: "BEl62iUYgUivxIkv69yViEuiBIa-Ib9-SkvMeAtA3LFgDzkrxZJjSgSnfckjBJuBkr3qBUYIHBQFLXYp5Nksh8U",
    external_push_allowed: false,
    dispatch_enabled: false,
    lockscreen_preview_default: false,
    subscriptions: [],
  };

  const windowListeners = new Map();
  const fakeWindow = {
    document,
    location: { origin: "https://console.example.invalid", protocol: "https:", hostname: "console.example.invalid", hash: "" },
    addEventListener(ev, fn) {
      if (!windowListeners.has(ev)) windowListeners.set(ev, []);
      windowListeners.get(ev).push(fn);
    },
    dispatchEvent(ev) {
      for (const fn of windowListeners.get(ev.type) || []) fn(ev);
    },
    speechSynthesis: {
      speaking: false,
      speak(utt) {
        this.speaking = true;
        speechEvents.push({ type: "speak", text: utt.text });
      },
      cancel() {
        this.speaking = false;
        speechEvents.push({ type: "cancel" });
      },
    },
    SpeechSynthesisUtterance: class {
      constructor(text) {
        this.text = text;
        this.onend = null;
        this.onerror = null;
      }
    },
    MediaRecorder: class {
      constructor() {
        mediaRecorderConstructed += 1;
      }
    },
    Notification: Object.assign(function FakeNotification() {}, {
      permission: "default",
      async requestPermission() {
        this.permission = "granted";
        return "granted";
      },
    }),
    URL,
    Blob,
    TextEncoder,
    Intl,
    AbortController,
    URLSearchParams,
    setTimeout,
    clearTimeout,
    atob,
    btoa,
    Uint8Array,
    ArrayBuffer,
  };

  const fakeNavigator = {
    language: "en-US",
    userAgent: "TestAgent/1.0",
    mediaDevices: {
      async getUserMedia() {
        if (cameraMode === "deny") {
          const err = new Error("Permission denied");
          err.name = "NotAllowedError";
          throw err;
        }
        throw new Error("Unexpected camera call");
      },
      async getDisplayMedia() {
        if (screenMode === "unsupported") {
          const err = new Error("Unsupported");
          err.name = "NotSupportedError";
          throw err;
        }
        const track = makeTrack("video", "Primary Screen");
        return {
          getTracks() {
            return [track];
          },
          getVideoTracks() {
            return [track];
          },
        };
      },
    },
    serviceWorker: {
      async register() {
        return {
          pushManager: {
            async getSubscription() {
              return null;
            },
            async subscribe() {
              return {
                endpoint: "https://push.example.invalid/sub/1",
                toJSON() {
                  return {
                    endpoint: "https://push.example.invalid/sub/1",
                    keys: {
                      p256dh: "BEl62iUYgUivxIkv69yViEuiBIa-Ib9-SkvMeAtA3LFgDzkrxZJjSgSnfckjBJuBkr3qBUYIHBQFLXYp5Nksh8U",
                      auth: "AAAAAAAAAAAAAAAAAAAAAA",
                    },
                  };
                },
              };
            },
          },
        };
      },
    },
  };

  async function fakeFetch(url, opts = {}) {
    const method = opts.method || "GET";
    let bodyObj = null;
    if (opts.body && typeof opts.body === "string") {
      try {
        bodyObj = JSON.parse(opts.body);
      } catch (_) {}
    }
    apiCalls.push({ method, url, body: bodyObj, credentials: opts.credentials, headers: opts.headers || {} });

    const respond = (status, data) => ({
      ok: status >= 200 && status < 300,
      status,
      statusText: status === 200 ? "OK" : "ERR",
      async text() {
        return JSON.stringify(data);
      },
    });

    if (url === "/api/goals" && method === "GET") return respond(200, goalsState);
    if (url === "/api/goals/goal-sc8/message" && method === "POST") {
      goalsState[0].messages.push({ role: "user", text: bodyObj.text, time: "2026-12-18T00:05:00Z" });
      return respond(200, goalsState[0]);
    }
    if (url === "/api/settings" && method === "GET") {
      return respond(200, { profile: "", paused: false, browser: true, device: true, model: "test-model" });
    }
    if (url.startsWith("/api/memory") && method === "GET") return respond(200, []);
    if (url === "/api/media/state" && method === "GET") return respond(200, mediaSessionState);
    if (url === "/api/media/sessions" && method === "POST") {
      const s = { id: "sess-1", thread_id: bodyObj.thread_id || "inbox", device_id: bodyObj.device_id || "dev-1", revision: 1, record_raw: false, text_active: true };
      mediaSessionState.sessions = [s];
      return respond(201, s);
    }
    if (url.startsWith("/api/media/sessions/") && url.endsWith("/event") && method === "POST") {
      return respond(200, { ok: true, raw_bytes_retained: 0 });
    }
    if (url.startsWith("/api/media/sessions/") && url.endsWith("/handoff") && method === "POST") {
      mediaSessionState.sessions[0] = { ...(mediaSessionState.sessions[0] || { id: "sess-1" }), device_id: bodyObj.device_id, revision: 2, record_raw: false, text_active: true };
      return respond(200, mediaSessionState.sessions[0]);
    }
    if (url.startsWith("/api/media/sessions/") && url.endsWith("/stop") && method === "POST") {
      return respond(200, { stopped: true, raw_bytes_retained: 0 });
    }
    if (url === "/api/controls/state" && method === "GET") return respond(200, controlsState);
    if (url === "/api/controls/stop" && method === "POST") {
      controlsState.emergency_stopped = true;
      controlsState.remote_input_enabled = false;
      controlsState.takeover.active = false;
      controlsState.takeover.mode = "handback";
      return respond(200, controlsState);
    }
    if (url === "/api/push/config" && method === "GET") return respond(200, pushConfigState);
    if (url === "/api/push/subscriptions" && method === "POST") {
      assert.equal(bodyObj.lockscreen_preview, false, "Web Push subscription MUST default lockscreen_preview to false");
      const sub = { id: "sub-1", endpoint: bodyObj.endpoint, lockscreen_preview: false };
      pushConfigState.subscriptions = [sub];
      return respond(201, sub);
    }
    return respond(404, { error: "not found" });
  }

  const sandbox = {
    window: fakeWindow,
    document,
    navigator: fakeNavigator,
    fetch: fakeFetch,
    URL,
    Blob,
    TextEncoder,
    Intl,
    AbortController,
    URLSearchParams,
    FormData,
    setTimeout,
    clearTimeout,
    console,
    atob,
    btoa,
    Uint8Array,
    ArrayBuffer,
    SpeechSynthesisUtterance: fakeWindow.SpeechSynthesisUtterance,
    MediaRecorder: fakeWindow.MediaRecorder,
    Notification: fakeWindow.Notification,
  };
  fakeWindow.navigator = fakeNavigator;
  fakeWindow.fetch = fakeFetch;
  sandbox.self = fakeWindow;
  sandbox.globalThis = sandbox;

  vm.runInNewContext(scriptMatch[1], sandbox, { filename: "index.html" });
  await flushMicrotasks();

  // 1. Authenticate owner
  const tokenInput = document.getElementById("token-input");
  const authForm = document.getElementById("auth-form");
  tokenInput.value = "test-owner-token-0123456789abcdef";
  authForm.dispatchEvent({ type: "submit" });
  await flushMicrotasks(12);
  assert.equal(document.getElementById("console-view").hidden, false, "console should open after auth");

  // 2. Interrupt speech
  const speakBtn = document.getElementById("media-speak-latest-btn");
  const interruptBtn = document.getElementById("media-interrupt-speech-btn");
  assert.ok(speakBtn, "speak-latest button must exist");
  assert.ok(interruptBtn, "interrupt speech button must exist");
  speakBtn.click();
  await flushMicrotasks();
  assert.ok(speechEvents.some((e) => e.type === "speak"), "speech should start when requested");
  interruptBtn.click();
  await flushMicrotasks();
  assert.ok(speechEvents.some((e) => e.type === "cancel"), "speech must be interruptible via cancel()");

  // 3. Deny camera -> text continues, zero raw recording, upload fallback offered
  const cameraBtn = document.getElementById("media-camera-btn");
  cameraBtn.click();
  await flushMicrotasks();
  assert.equal(mediaRecorderConstructed, 0, "MediaRecorder must never be instantiated by default");
  const mediaNotice = document.getElementById("media-status-banner");
  assert.ok(mediaNotice && !mediaNotice.hidden, "camera denial should surface calm status notice");
  assert.ok(
    /upload|denied|text/i.test(mediaNotice.textContent),
    `camera denial notice should mention text continuation or upload fallback, got: ${mediaNotice.textContent}`
  );

  // 4. Start screenshare then stop sharing -> tracks close, zero raw recording
  const screenBtn = document.getElementById("media-screen-btn");
  screenBtn.click();
  await flushMicrotasks();
  assert.equal(createdTracks.length, 1, "screenshare should acquire track");
  assert.equal(createdTracks[0].stopped, false);
  // Click again to stop sharing
  screenBtn.click();
  await flushMicrotasks();
  assert.equal(createdTracks[0].stopped, true, "stopping screenshare MUST stop all tracks");
  assert.equal(document.getElementById("media-screen-video").srcObject, null, "screen video srcObject must be cleared");
  assert.equal(mediaRecorderConstructed, 0, "no raw recording created");

  // 4b. Browser-chrome Stop Sharing (track.onended) must also clean up cleanly
  screenBtn.click();
  await flushMicrotasks();
  assert.equal(createdTracks.length, 2, "second screenshare should acquire a new track");
  assert.equal(typeof createdTracks[1].onended, "function", "track.onended handler must be wired");
  createdTracks[1].onended();
  await flushMicrotasks();
  assert.equal(createdTracks[1].stopped, true, "track.onended must stop track cleanly");
  assert.equal(document.getElementById("media-screen-video").srcObject, null, "screen video srcObject must be cleared after track.onended");

  // 5. Unsupported screenshare offers upload fallback
  screenMode = "unsupported";
  screenBtn.click();
  await flushMicrotasks();
  assert.ok(
    /upload/i.test(mediaNotice.textContent),
    `unsupported capture must offer upload fallback, got: ${mediaNotice.textContent}`
  );

  // 6. Switch device mid-task (handoff) -> text continues
  const handoffBtn = document.getElementById("device-handoff-btn");
  handoffBtn.click();
  await flushMicrotasks();
  assert.ok(
    apiCalls.some((c) => c.url.includes("/handoff") && c.method === "POST"),
    "device handoff should call server handoff endpoint"
  );

  // Text continues normally after camera deny + screenshare stop + device switch
  const goalText = document.getElementById("goal-text");
  assert.equal(goalText.disabled, false, "text composer must remain usable");

  // 7. Subscribe to private Web Push (lock-screen preview MUST default false)
  const pushBtn = document.getElementById("push-subscribe-btn");
  pushBtn.click();
  await flushMicrotasks();
  assert.ok(
    apiCalls.some((c) => c.url === "/api/push/subscriptions" && c.method === "POST"),
    "push subscribe button should register Web Push subscription"
  );

  // 8. Verify all 6 FR-8 workspace views switch cleanly
  for (const view of ["tasks", "memory", "workspace", "activity", "connections", "inbox"]) {
    const navBtn = document.getElementById("nav-" + view);
    assert.ok(navBtn, `nav button for ${view} must exist`);
    navBtn.click();
    assert.equal(navBtn.getAttribute("aria-current"), "page", `nav-${view} should be current`);
    assert.equal(document.getElementById("view-" + view).hidden, false, `view-${view} should be visible`);
  }

  // 9. Emergency Stop & Sign out teardown (also cancels polling timers & clears private state)
  const stopAllBtn = document.getElementById("media-stop-all-btn");
  stopAllBtn.click();
  await flushMicrotasks();
  assert.ok(
    apiCalls.some((c) => c.url === "/api/controls/stop" && c.method === "POST"),
    "Stop all should invoke /api/controls/stop"
  );
  assert.equal(mediaRecorderConstructed, 0, "no raw recording remained at end of SC-8");

  const logoutBtn = document.getElementById("logout-btn");
  logoutBtn.click();
  await flushMicrotasks();
  assert.equal(document.getElementById("console-view").hidden, true, "console must hide on sign out");
  assert.equal(document.getElementById("auth-view").hidden, false, "auth view must show on sign out");
  const bearerGoalCall = apiCalls.find((c) => c.url === "/api/goals" && c.method === "GET");
  assert.equal(bearerGoalCall.credentials, "omit", "Bearer token requests MUST use credentials: omit");
  assert.ok(String(bearerGoalCall.headers.Authorization || "").startsWith("Bearer "), "Bearer token mode MUST send Authorization header");
}

async function testConsolePasskeyCookieAndCSRF() {
  const html = readRepoFile("index.html");
  const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch, "index.html must contain inline <script>");

  const { document } = buildFakeDOMFromHTML(html);
  const calls = [];
  const fakeWindow = {
    document,
    location: { hash: "", origin: "https://agent.example.test", protocol: "https:" },
    addEventListener() {},
    removeEventListener() {},
    Notification: { permission: "default", async requestPermission() { return "denied"; } },
  };
  const fakeNavigator = { language: "en-US", userAgent: "TestAgent/1.0" };
  async function fakeFetch(url, opts = {}) {
    const method = opts.method || "GET";
    calls.push({ method, url, credentials: opts.credentials, headers: opts.headers || {} });
    const respond = (status, data) => ({
      ok: status >= 200 && status < 300,
      status,
      statusText: status === 200 ? "OK" : "ERR",
      async text() { return JSON.stringify(data); },
    });
    if (url === "/api/auth/session" && method === "GET") {
      return respond(200, { authenticated: true, method: "passkey", csrf_token: "csrf-test-token-123", passkey_count: 1 });
    }
    if (url === "/api/goals" && method === "GET") return respond(200, []);
    if (url === "/api/settings" && method === "GET") return respond(200, { profile: "", paused: false, browser: false, device: false, model: "m" });
    if (url.startsWith("/api/memory") && method === "GET") return respond(200, []);
    if (url === "/api/media/state" && method === "GET") return respond(200, { raw_recording_default: false, sessions: [], transcripts: [], attachments: [] });
    if (url === "/api/controls/state" && method === "GET") return respond(200, { emergency_stopped: false, remote_input_enabled: false, passkey_required: true, takeover: { active: false, mode: "handback" }, targets: [], passkeys: [], receipts: [] });
    if (url === "/api/push/config" && method === "GET") return respond(200, { configured: false, dispatch_enabled: false, subscriptions: [] });
    if (url === "/api/controls/stop" && method === "POST") return respond(200, { emergency_stopped: true, remote_input_enabled: false, takeover: { active: false, mode: "handback" } });
    if (url === "/api/auth/logout" && method === "POST") return respond(200, { ok: true });
    return respond(404, { error: "not found" });
  }

  const sandbox = {
    window: fakeWindow,
    document,
    navigator: fakeNavigator,
    fetch: fakeFetch,
    URL,
    Blob,
    TextEncoder,
    Intl,
    AbortController,
    URLSearchParams,
    FormData,
    setTimeout,
    clearTimeout,
    console,
    atob,
    btoa,
    Uint8Array,
    ArrayBuffer,
    Notification: fakeWindow.Notification,
  };
  fakeWindow.navigator = fakeNavigator;
  fakeWindow.fetch = fakeFetch;
  sandbox.self = fakeWindow;
  sandbox.globalThis = sandbox;

  vm.runInNewContext(scriptMatch[1], sandbox, { filename: "index.html" });
  await flushMicrotasks(20);

  assert.equal(document.getElementById("console-view").hidden, false, "console should open automatically on valid passkey cookie session");
  const goalsCall = calls.find((c) => c.url === "/api/goals" && c.method === "GET");
  assert.ok(goalsCall, "passkey cookie session should fetch /api/goals");
  assert.equal(goalsCall.credentials, "same-origin", "passkey cookie GET MUST use credentials: same-origin");
  assert.equal(goalsCall.headers.Authorization, undefined, "passkey cookie GET MUST NOT send Bearer Authorization");

  const stopAllBtn = document.getElementById("media-stop-all-btn");
  stopAllBtn.click();
  await flushMicrotasks(12);
  const stopCall = calls.find((c) => c.url === "/api/controls/stop" && c.method === "POST");
  assert.ok(stopCall, "passkey cookie session should invoke POST /api/controls/stop");
  assert.equal(stopCall.credentials, "same-origin", "passkey cookie POST MUST use credentials: same-origin");
  assert.equal(stopCall.headers["X-Continuant-CSRF"], "csrf-test-token-123", "passkey cookie POST MUST send X-Continuant-CSRF header");

  const logoutBtn = document.getElementById("logout-btn");
  logoutBtn.click();
  await flushMicrotasks(10);
  const logoutCall = calls.find((c) => c.url === "/api/auth/logout" && c.method === "POST");
  assert.ok(logoutCall, "logout in passkey mode should POST /api/auth/logout");
  assert.equal(logoutCall.credentials, "same-origin");
  assert.equal(logoutCall.headers["X-Continuant-CSRF"], "csrf-test-token-123");
}

await testServiceWorker();
await testConsoleSC8();
await testConsolePasskeyCookieAndCSRF();
console.log("SC-8 client and service worker acceptance tests passed.");
