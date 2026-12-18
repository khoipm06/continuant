"use strict";

if (typeof importScripts === "function") {
  importScripts("lib.js");
}

const Lib = globalThis.ContinuantBrowserLib || (typeof require === "function" ? require("./lib.js") : null);
const STORAGE_KEY = "continuantBrowserConfig";
const STATUS_KEY = "continuantBrowserStatus";
const POLL_ALARM_NAME = "continuant-browser-poll";
const POLL_PERIOD_MINUTES = 0.5;
const LONG_POLL_WAIT_SECONDS = 15;
const POLL_FETCH_TIMEOUT_MS = 22000;
const POST_FETCH_TIMEOUT_MS = 10000;
const STATUS_FETCH_TIMEOUT_MS = 8000;
const NEXT_POLL_DELAY_IDLE_MS = 1000;
const NEXT_POLL_DELAY_ACTIVE_MS = 250;

let pollInFlight = false;
let generation = 0;
let revocationEpoch = 0;
let activeFetchAbort = null;
let scheduledPollTimer = null;

function defaultStatus() {
  return {
    state: "disconnected",
    message: "Disconnected (opt-in required).",
    lastPollAt: "",
    lastSuccessAt: "",
    lastRequestAt: "",
    lastHandbackReason: "",
    lastHandbackUrl: ""
  };
}

async function loadConfig() {
  const data = await chrome.storage.local.get([STORAGE_KEY]);
  const raw = data && data[STORAGE_KEY] && typeof data[STORAGE_KEY] === "object"
    ? data[STORAGE_KEY]
    : {};
  const granted = Array.isArray(raw.grantedOrigins)
    ? Array.from(new Set(raw.grantedOrigins
        .map((o) => Lib.normalizeTabOrigin(o))
        .filter((r) => r.ok)
        .map((r) => r.origin)))
    : [];
  const serverParsed = raw.serverOrigin ? Lib.normalizeServerOrigin(raw.serverOrigin) : { ok: false };
  return {
    serverOrigin: serverParsed.ok ? serverParsed.origin : "",
    pairingToken: typeof raw.pairingToken === "string" ? raw.pairingToken : "",
    connected: raw.connected === true,
    openOrigins: Array.isArray(raw.openOrigins) ? raw.openOrigins.filter(o => granted.includes(o)) : [],
    grantedOrigins: granted
  };
}

async function saveConfig(cfg) {
  await chrome.storage.local.set({
    [STORAGE_KEY]: {
      serverOrigin: cfg.serverOrigin || "",
      pairingToken: cfg.pairingToken || "",
      connected: cfg.connected === true,
      openOrigins: (cfg.openOrigins || []).filter(o => cfg.grantedOrigins.includes(o)),
      grantedOrigins: Array.isArray(cfg.grantedOrigins) ? cfg.grantedOrigins : []
    }
  });
}

async function loadStatus() {
  const data = await chrome.storage.local.get([STATUS_KEY]);
  const raw = data && data[STATUS_KEY] && typeof data[STATUS_KEY] === "object"
    ? data[STATUS_KEY]
    : {};
  return Object.assign(defaultStatus(), raw);
}

async function updateStatus(patch) {
  const current = await loadStatus();
  const next = Object.assign({}, current, patch);
  await chrome.storage.local.set({ [STATUS_KEY]: next });
  return next;
}

async function hasHostPermissionForOrigin(origin) {
  const pattern = Lib.originToPermissionPattern(origin);
  if (!pattern) {
    return false;
  }
  try {
    return await chrome.permissions.contains({ origins: [pattern] });
  } catch (_) {
    return false;
  }
}

async function resolveActiveGrantedOrigins(grantedOrigins) {
  const active = [];
  for (const raw of Array.isArray(grantedOrigins) ? grantedOrigins : []) {
    const parsed = Lib.normalizeTabOrigin(raw);
    if (!parsed.ok) {
      continue;
    }
    const allowed = await hasHostPermissionForOrigin(parsed.origin);
    if (allowed) {
      active.push(parsed.origin);
    }
  }
  return active;
}

function clearScheduledPollTimer() {
  if (scheduledPollTimer !== null) {
    clearTimeout(scheduledPollTimer);
    scheduledPollTimer = null;
  }
}

function abortActiveFetch() {
  if (activeFetchAbort) {
    try {
      activeFetchAbort.abort();
    } catch (_) {
      // ignore abort errors
    }
    activeFetchAbort = null;
  }
}

async function ensurePollAlarm() {
  try {
    await chrome.alarms.create(POLL_ALARM_NAME, {
      periodInMinutes: POLL_PERIOD_MINUTES
    });
  } catch (_) {
    // Fallback for Chromium versions that clamp below 1 minute.
    await chrome.alarms.create(POLL_ALARM_NAME, {
      periodInMinutes: 1
    });
  }
}

async function stopPolling() {
  generation++;
  revocationEpoch++;
  pollInFlight = false;
  clearScheduledPollTimer();
  abortActiveFetch();
  try {
    await chrome.alarms.clear(POLL_ALARM_NAME);
  } catch (_) {
    // ignore
  }
}

function scheduleNextPoll(delayMs) {
  clearScheduledPollTimer();
  scheduledPollTimer = setTimeout(() => {
    scheduledPollTimer = null;
    void pollOnce("timer");
  }, delayMs);
}

async function fetchWithTimeout(url, options, timeoutMs, trackActive) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  if (trackActive) {
    activeFetchAbort = controller;
  }
  try {
    return await fetch(url, Object.assign({}, options, {
      signal: controller.signal,
      credentials: "omit",
      cache: "no-store",
      redirect: "error"
    }));
  } finally {
    clearTimeout(timer);
    if (trackActive && activeFetchAbort === controller) {
      activeFetchAbort = null;
    }
  }
}

/**
 * Static, self-contained read-only page extractor executed via
 * chrome.scripting.executeScript. Never receives server-supplied code,
 * never reads cookies, storage, inputs, or forms, and never mutates DOM or focus.
 */
function extractVisiblePageText(expectedOrigin, maxExcerptBytes) {
  if (
    !window ||
    !window.location ||
    window.location.protocol !== "https:" ||
    window.location.origin !== expectedOrigin
  ) {
    return { ok: false, reason: "origin_mismatch" };
  }

  const root = document.body;
  if (!root) {
    return {
      ok: true,
      origin: window.location.origin,
      url: window.location.href,
      title: String(document.title || ""),
      text: "",
      handbackReason: ""
    };
  }

  // Read-only handback checks: never read input values, never mutate DOM, never bypass gates.
  const hasCaptchaWidget = Boolean(
    document.querySelector(
      '.g-recaptcha, .h-captcha, .cf-turnstile, [data-sitekey], altcha-widget, iframe[src*="recaptcha"], iframe[src*="hcaptcha"], iframe[src*="challenges.cloudflare.com"]'
    )
  );
  if (hasCaptchaWidget) {
    return {
      ok: true,
      origin: window.location.origin,
      url: window.location.href,
      title: String(document.title || ""),
      text: "",
      handbackReason: "captcha"
    };
  }
  const hasPasswordInput = Boolean(document.querySelector('input[type="password"]'));
  if (hasPasswordInput) {
    return {
      ok: true,
      origin: window.location.origin,
      url: window.location.href,
      title: String(document.title || ""),
      text: "",
      handbackReason: "login"
    };
  }

  const FORBIDDEN_TAGS = new Set([
    "FORM",
    "INPUT",
    "TEXTAREA",
    "SELECT",
    "OPTION",
    "OPTGROUP",
    "DATALIST",
    "OUTPUT",
    "FIELDSET",
    "SCRIPT",
    "STYLE",
    "NOSCRIPT",
    "TEMPLATE",
    "IFRAME",
    "OBJECT",
    "EMBED",
    "SVG",
    "CANVAS",
    "HEAD",
    "AUDIO",
    "VIDEO",
    "META",
    "LINK"
  ]);

  const limitBytes = Math.max(128, Math.min(4096, Number(maxExcerptBytes) || 2400));
  const rawCharCap = limitBytes * 3;
  const maxNodes = 20000;
  const visibilityCache = new WeakMap();

  function isElementAllowed(el) {
    if (!el || el.nodeType !== 1) {
      return false;
    }
    const cached = visibilityCache.get(el);
    if (cached !== undefined) {
      return cached;
    }
    if (FORBIDDEN_TAGS.has(el.tagName)) {
      visibilityCache.set(el, false);
      return false;
    }
    if (el.hidden || el.getAttribute("aria-hidden") === "true") {
      visibilityCache.set(el, false);
      return false;
    }
    if (el.isContentEditable) {
      visibilityCache.set(el, false);
      return false;
    }
    const ce = el.getAttribute("contenteditable");
    if (ce !== null && ce.toLowerCase() !== "false") {
      visibilityCache.set(el, false);
      return false;
    }
    const style = window.getComputedStyle(el);
    if (
      style &&
      (style.display === "none" ||
        style.visibility === "hidden" ||
        style.visibility === "collapse" ||
        style.opacity === "0")
    ) {
      visibilityCache.set(el, false);
      return false;
    }
    if (el === root) {
      visibilityCache.set(el, true);
      return true;
    }
    const parentAllowed = el.parentElement ? isElementAllowed(el.parentElement) : true;
    visibilityCache.set(el, parentAllowed);
    return parentAllowed;
  }

  const chunks = [];
  let charCount = 0;
  let visited = 0;

  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  let node = walker.nextNode();
  while (node && visited < maxNodes && charCount < rawCharCap) {
    visited++;
    const parent = node.parentElement;
    if (parent && isElementAllowed(parent)) {
      const value = String(node.nodeValue || "").replace(/\s+/g, " ").trim();
      if (value) {
        chunks.push(value);
        charCount += value.length + 1;
      }
    }
    node = walker.nextNode();
  }

  // Re-verify exact HTTPS origin after traversal in case navigation occurred.
  if (
    !window.location ||
    window.location.protocol !== "https:" ||
    window.location.origin !== expectedOrigin
  ) {
    return { ok: false, reason: "origin_mismatch" };
  }

  const joined = chunks.join("\n");
  const encoder = new TextEncoder();
  const decoder = new TextDecoder("utf-8", { fatal: false });
  const encoded = encoder.encode(joined);
  let text = joined;
  if (encoded.length > limitBytes) {
    let end = limitBytes;
    while (end > 0 && (encoded[end] & 0xc0) === 0x80) {
      end--;
    }
    text = decoder.decode(encoded.subarray(0, end));
  }

  return {
    ok: true,
    origin: window.location.origin,
    url: window.location.href,
    title: String(document.title || ""),
    text,
    handbackReason: ""
  };
}

async function readPermittedTabOnDemand(candidate, maxExcerptBytes, pairing, opening = false, startRevEpoch = revocationEpoch) {
  const expectedOrigin = candidate.origin;
  if (revocationEpoch !== startRevEpoch) {
    return null;
  }

  // Pre-execution check #1: confirm extension is still connected and origin is still granted.
  const cfgBefore = await loadConfig();
  if (revocationEpoch !== startRevEpoch || !samePairing(pairing, cfgBefore) || !Lib.isOriginPermitted(expectedOrigin, cfgBefore, opening)) {
    return null;
  }
  if (!(await hasHostPermissionForOrigin(expectedOrigin))) {
    return null;
  }
  if (revocationEpoch !== startRevEpoch) {
    return null;
  }

  // Pre-execution check #2: re-fetch live tab identity right before scripting.
  let liveTab;
  try {
    liveTab = await chrome.tabs.get(candidate.id);
  } catch (_) {
    return null;
  }
  if (revocationEpoch !== startRevEpoch || !liveTab || liveTab.incognito === true || liveTab.discarded === true) {
    return null;
  }
  const safeBefore = Lib.sanitizeTabUrl(liveTab.url);
  if (!safeBefore || safeBefore.origin !== expectedOrigin || liveTab.url !== candidate.url) {
    return null;
  }

  // Check URL and title for login/MFA/CAPTCHA before injecting extractor.
  const preSignal = Lib.detectHandbackSignal({
    url: safeBefore.url,
    title: liveTab.title || candidate.title || "",
    text: ""
  });
  if (preSignal.required) {
    return {
      handback: true,
      reason: preSignal.reason,
      url: safeBefore.url,
      origin: expectedOrigin
    };
  }

  if (revocationEpoch !== startRevEpoch) {
    return null;
  }

  // Execute static local read-only function on top frame only.
  let results;
  try {
    results = await chrome.scripting.executeScript({
      target: { tabId: candidate.id, allFrames: false },
      func: extractVisiblePageText,
      args: [expectedOrigin, maxExcerptBytes]
    });
  } catch (_) {
    return null;
  }

  if (revocationEpoch !== startRevEpoch) {
    return null;
  }

  const first = Array.isArray(results) && results[0] ? results[0].result : null;
  if (!first || first.ok !== true || first.origin !== expectedOrigin || first.url !== candidate.url) {
    return null;
  }

  // Post-execution check: verify tab did not navigate away or get revoked/disconnected.
  const cfgAfter = await loadConfig();
  if (revocationEpoch !== startRevEpoch || !samePairing(pairing, cfgAfter) || !Lib.isOriginPermitted(expectedOrigin, cfgAfter, opening)) {
    return null;
  }
  if (!(await hasHostPermissionForOrigin(expectedOrigin))) {
    return null;
  }
  try {
    const afterTab = await chrome.tabs.get(candidate.id);
    if (!afterTab || afterTab.incognito === true) {
      return null;
    }
    const safeAfter = Lib.sanitizeTabUrl(afterTab.url);
    if (!safeAfter || safeAfter.origin !== expectedOrigin || afterTab.url !== candidate.url) {
      return null;
    }
  } catch (_) {
    return null;
  }

  const safeResultUrl = Lib.sanitizeTabUrl(first.url);
  if (!safeResultUrl || safeResultUrl.origin !== expectedOrigin) {
    return null;
  }

  if (first.handbackReason) {
    return {
      handback: true,
      reason: first.handbackReason,
      url: safeResultUrl.url,
      origin: expectedOrigin
    };
  }

  const postSignal = Lib.detectHandbackSignal({
    url: safeResultUrl.url,
    title: first.title || liveTab.title || candidate.title || "",
    text: typeof first.text === "string" ? first.text : ""
  });
  if (postSignal.required) {
    return {
      handback: true,
      reason: postSignal.reason,
      url: safeResultUrl.url,
      origin: expectedOrigin
    };
  }

  return {
    title: first.title || liveTab.title || candidate.title || "",
    url: safeResultUrl.url,
    origin: expectedOrigin,
    excerpt: typeof first.text === "string" ? first.text : ""
  };
}

// Navigation is separate from tab search. A browser grant alone never opens a URL.
async function openRequestedPage(cfg, job, tabs, origins, maxBytes, startRevEpoch = revocationEpoch) {
  const gen = Number(job.generation) || 0;
  const fail = error => ({ id: job.id, generation: gen, tabs: [], permitted_origins: origins.length, error });
  if (revocationEpoch !== startRevEpoch) {
    return null;
  }
  let target;
  try {
    target = new URL(job.open_url);
  } catch {
    return fail("Invalid page address.");
  }
  const origin = target.origin;
  if (target.protocol !== "https:" || target.username || target.password ||
      origin === cfg.serverOrigin || !origins.includes(origin)) {
    return fail("This site is not permitted for browser access.");
  }
  if (job.target_origin && job.target_origin !== origin) {
    return fail("Navigation target origin mismatch.");
  }
  const current = await loadConfig();
  if (revocationEpoch !== startRevEpoch || !samePairing(cfg, current) ||
      !Lib.isOriginPermitted(origin, current, true) ||
      !(await hasHostPermissionForOrigin(origin))) {
    return null;
  }
  let tab = tabs.find(t => !t.incognito && !t.discarded && (t.pendingUrl || t.url) === target.href);
  try {
    if (!tab) {
      const normal = tabs.find(t => !t.incognito && t.windowId >= 0);
      if (!normal) return fail("Open a regular browser window first.");
      tab = await chrome.tabs.create({ windowId: normal.windowId, url: target.href, active: false });
    }
    const until = Date.now() + Math.min(10000, job.deadline_ms || 10000);
    do {
      if (revocationEpoch !== startRevEpoch) {
        return null;
      }
      const latest = await loadConfig();
      if (revocationEpoch !== startRevEpoch || !samePairing(cfg, latest) ||
          !Lib.isOriginPermitted(origin, latest, true) ||
          !(await hasHostPermissionForOrigin(origin))) {
        return null;
      }
      tab = await chrome.tabs.get(tab.id);
      if (revocationEpoch !== startRevEpoch) {
        return null;
      }
      const liveUrl = tab.pendingUrl || tab.url || "";
      if (liveUrl && liveUrl !== "about:blank") {
        let liveParsed = null;
        try {
          liveParsed = new URL(liveUrl);
        } catch (_) {
          liveParsed = null;
        }
        // Never silently follow cross-origin redirects or target swaps.
        if (!liveParsed || liveParsed.protocol !== "https:" || liveParsed.origin !== origin) {
          return fail("Navigation redirected to a different target; halted without extraction.");
        }
        const liveSignal = Lib.detectHandbackSignal({
          url: liveUrl,
          title: tab.title || "",
          text: ""
        });
        if (liveSignal.required) {
          const safeHB = Lib.sanitizeTabUrl(liveUrl);
          await updateStatus({
            state: "handback",
            message: `Handback required (${liveSignal.reason}) on ${origin}.`,
            lastHandbackReason: liveSignal.reason,
            lastHandbackUrl: safeHB ? safeHB.url : origin
          });
          return {
            id: job.id,
            generation: gen,
            tabs: [],
            matched_count: 0,
            scanned_count: tabs.length,
            permitted_origins: origins.length,
            handback_reason: liveSignal.reason,
            handback_url: safeHB ? safeHB.url : origin,
            error: ""
          };
        }
      }
      if (tab.status === "complete" && !tab.pendingUrl && tab.url === target.href) {
        const item = await readPermittedTabOnDemand({ id: tab.id, url: target.href, origin }, maxBytes, cfg, true, startRevEpoch);
        if (revocationEpoch !== startRevEpoch) {
          return null;
        }
        if (item && item.handback === true) {
          await updateStatus({
            state: "handback",
            message: `Handback required (${item.reason}) on ${origin}.`,
            lastHandbackReason: item.reason,
            lastHandbackUrl: item.url
          });
          return {
            id: job.id,
            generation: gen,
            tabs: [],
            matched_count: 0,
            scanned_count: tabs.length,
            permitted_origins: origins.length,
            handback_reason: item.reason,
            handback_url: item.url,
            error: ""
          };
        }
        if (item) {
          return {
            id: job.id,
            generation: gen,
            tabs: Lib.boundResultTabs([item], { maxExcerptBytes: maxBytes }),
            matched_count: 1,
            scanned_count: tabs.length,
            permitted_origins: origins.length,
            error: ""
          };
        }
        break;
      }
      if (tab.status === "complete" && !tab.pendingUrl && tab.url && tab.url !== "about:blank") break;
      await new Promise(resolve => setTimeout(resolve, 50));
    } while (Date.now() < until);
  } catch {
    return fail("Could not open or inspect the requested page.");
  }
  return fail("The page moved, closed or did not finish loading. Check the tab and its address.");
}

async function fulfillBrowserRequest(cfg, job, startRevEpoch = revocationEpoch) {
  const gen = Number(job.generation) || 0;
  if (revocationEpoch !== startRevEpoch) {
    return null;
  }
  const activeOrigins = await resolveActiveGrantedOrigins(cfg.grantedOrigins);
  if (revocationEpoch !== startRevEpoch) {
    return null;
  }
  if (activeOrigins.length === 0) {
    return {
      id: job.id,
      generation: gen,
      tabs: [],
      matched_count: 0,
      scanned_count: 0,
      permitted_origins: 0,
      error: "no permitted HTTPS origins granted in extension"
    };
  }

  let allTabs;
  try {
    allTabs = await chrome.tabs.query({ windowType: "normal" });
  } catch (_) {
    return {
      id: job.id,
      generation: gen,
      tabs: [],
      matched_count: 0,
      scanned_count: 0,
      permitted_origins: activeOrigins.length,
      error: "unable to query browser tabs"
    };
  }

  const maxTabs = Math.max(
    1,
    Math.min(Lib.MAX_SELECTED_TABS_HARD, Number(job.max_tabs) || Lib.DEFAULT_MAX_TABS)
  );
  const maxExcerptBytes = Math.max(
    128,
    Math.min(Lib.DEFAULT_MAX_EXCERPT_BYTES, Number(job.max_excerpt_bytes) || Lib.DEFAULT_MAX_EXCERPT_BYTES)
  );
  const maxTotalBytes = Math.max(
    512,
    Math.min(Lib.DEFAULT_MAX_TOTAL_BYTES, Number(job.max_total_bytes) || Lib.DEFAULT_MAX_TOTAL_BYTES)
  );

  if (job.open_url) return openRequestedPage(cfg, job, allTabs, activeOrigins, maxExcerptBytes, startRevEpoch);

  const scopedOrigins = job.target_origin
    ? activeOrigins.filter(o => o === job.target_origin)
    : activeOrigins;
  if (scopedOrigins.length === 0) {
    return {
      id: job.id,
      generation: gen,
      tabs: [],
      matched_count: 0,
      scanned_count: allTabs.length,
      permitted_origins: 0,
      error: "requested origin is not granted in extension"
    };
  }

  const selection = Lib.selectRelevantTabs(allTabs, scopedOrigins, job.query || "", maxTabs);
  const extracted = [];

  for (const candidate of selection.selected) {
    if (revocationEpoch !== startRevEpoch) {
      return null;
    }
    const stillCfg = await loadConfig();
    if (!samePairing(cfg, stillCfg)) {
      return null;
    }
    const item = await readPermittedTabOnDemand(candidate, maxExcerptBytes, cfg, false, startRevEpoch);
    if (revocationEpoch !== startRevEpoch) {
      return null;
    }
    if (item && item.handback === true) {
      await updateStatus({
        state: "handback",
        message: `Handback required (${item.reason}) on ${item.origin}.`,
        lastHandbackReason: item.reason,
        lastHandbackUrl: item.url
      });
      return {
        id: job.id,
        generation: gen,
        tabs: [],
        matched_count: selection.matchedCount,
        scanned_count: selection.scannedCount,
        permitted_origins: scopedOrigins.length,
        handback_reason: item.reason,
        handback_url: item.url,
        error: ""
      };
    }
    if (item) {
      extracted.push(item);
    }
  }

  const boundedTabs = Lib.boundResultTabs(extracted, {
    maxTabs,
    maxExcerptBytes,
    maxTotalBytes
  });

  return {
    id: job.id,
    generation: gen,
    tabs: boundedTabs,
    matched_count: selection.matchedCount,
    scanned_count: selection.scannedCount,
    permitted_origins: scopedOrigins.length,
    error: ""
  };
}

async function postBrowserResult(cfg, payload) {
  const endpoint = `${cfg.serverOrigin}/api/browser/result`;
  const resp = await fetchWithTimeout(
    endpoint,
    {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${cfg.pairingToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify(payload)
    },
    POST_FETCH_TIMEOUT_MS,
    false
  );
  return resp.status;
}

function samePairing(previous, current) {
  return current.connected && current.serverOrigin === previous.serverOrigin &&
    current.pairingToken === previous.pairingToken;
}

async function pollOnce(reason) {
  if (pollInFlight) {
    return;
  }
  const epoch = generation;
  const cfg = await loadConfig();
  if (epoch !== generation || pollInFlight) return;
  if (!cfg.connected) {
    await stopPolling();
    return;
  }
  const tokenCheck = Lib.validatePairingToken(cfg.pairingToken);
  if (!cfg.serverOrigin || !tokenCheck.ok) {
    await updateStatus({
      state: "error",
      message: "Missing or invalid server configuration."
    });
    return;
  }
  if (!(await hasHostPermissionForOrigin(cfg.serverOrigin))) {
    await saveConfig(Object.assign({}, cfg, { connected: false }));
    await stopPolling();
    await updateStatus({
      state: "disconnected",
      message: "Server host permission was revoked."
    });
    return;
  }

  if (epoch !== generation || pollInFlight) return;
  pollInFlight = true;
  clearScheduledPollTimer();
  const nowISO = new Date().toISOString();
  let scheduleDelay = null;

  try {
    const waitSec = reason === "alarm" || reason === "connect" || reason === "startup" || reason === "timer"
      ? LONG_POLL_WAIT_SECONDS
      : 0;
    const pollURL = waitSec > 0
      ? `${cfg.serverOrigin}/api/browser/poll?wait=${waitSec}`
      : `${cfg.serverOrigin}/api/browser/poll`;

    const resp = await fetchWithTimeout(
      pollURL,
      {
        method: "GET",
        headers: {
          "Authorization": `Bearer ${cfg.pairingToken}`
        }
      },
      POLL_FETCH_TIMEOUT_MS,
      true
    );

    if (epoch !== generation || !samePairing(cfg, await loadConfig())) return;
    if (resp.status === 204) {
      await updateStatus({
        state: "connected",
        message: "Connected and waiting for reviews.",
        lastPollAt: nowISO,
        lastSuccessAt: nowISO
      });
      scheduleDelay = NEXT_POLL_DELAY_IDLE_MS;
      return;
    }

    if (resp.status === 401 || resp.status === 403) {
      await updateStatus({
        state: "unauthorized",
        message: "Server rejected the pairing token.",
        lastPollAt: nowISO
      });
      return;
    }

    if (resp.status !== 200) {
      await updateStatus({
        state: "offline",
        message: `Server returned HTTP ${resp.status}.`,
        lastPollAt: nowISO
      });
      return;
    }

    let job;
    try {
      job = await resp.json();
    } catch (_) {
      await updateStatus({
        state: "error",
        message: "Received invalid JSON from server.",
        lastPollAt: nowISO
      });
      return;
    }

    if (!job || typeof job.id !== "string" || !job.id.trim()) {
      await updateStatus({
        state: "error",
        message: "Received malformed request from server.",
        lastPollAt: nowISO
      });
      return;
    }

    // A long poll can span a change of origin grants or a new pairing.
    const startRevEpoch = revocationEpoch;
    const current = await loadConfig();
    if (epoch !== generation || revocationEpoch !== startRevEpoch || !samePairing(cfg, current)) return;
    const payload = await fulfillBrowserRequest(current, job, startRevEpoch);
    if (!payload) {
      // Disconnected, stopped, or revoked mid-request; do not post result.
      return;
    }

    const latestCfg = await loadConfig();
    if (epoch !== generation || revocationEpoch !== startRevEpoch || !samePairing(cfg, latestCfg) ||
        payload.tabs.some(tab => !Lib.isOriginPermitted(tab.origin, latestCfg, Boolean(job.open_url)))) {
      return;
    }

    const postStatus = await postBrowserResult(latestCfg, payload);
    if (epoch !== generation || !samePairing(cfg, await loadConfig())) return;
    const doneISO = new Date().toISOString();

    if (postStatus === 200) {
      await updateStatus({
        state: "connected",
        message: "Connected; delivered fresh browser snapshot.",
        lastPollAt: doneISO,
        lastSuccessAt: doneISO,
        lastRequestAt: doneISO
      });
      scheduleDelay = NEXT_POLL_DELAY_ACTIVE_MS;
    } else if (postStatus === 409) {
      // Request expired or was superseded; discard cleanly without retry.
      await updateStatus({
        state: "connected",
        message: "Connected (previous request expired before completion).",
        lastPollAt: doneISO,
        lastSuccessAt: doneISO
      });
      scheduleDelay = NEXT_POLL_DELAY_IDLE_MS;
    } else if (postStatus === 401 || postStatus === 403) {
      await updateStatus({
        state: "unauthorized",
        message: "Server rejected the pairing token while posting result.",
        lastPollAt: doneISO
      });
    } else {
      await updateStatus({
        state: "offline",
        message: `Result submission failed with HTTP ${postStatus}.`,
        lastPollAt: doneISO
      });
    }
  } catch (err) {
    const stillCfg = await loadConfig();
    if (epoch !== generation || !samePairing(cfg, stillCfg)) {
      return;
    }
    const isAbort = err && err.name === "AbortError";
    await updateStatus({
      state: "offline",
      message: isAbort ? "Server request timed out; waiting for next poll." : "Server offline or unreachable; retrying via alarm.",
      lastPollAt: nowISO
    });
  } finally {
    if (epoch === generation) pollInFlight = false;
    if (scheduleDelay !== null) {
      const latest = await loadConfig();
      if (epoch === generation && samePairing(cfg, latest)) {
        scheduleNextPoll(scheduleDelay);
      }
    }
  }
}

async function verifyServerConnection(serverOrigin, pairingToken) {
  const resp = await fetchWithTimeout(
    `${serverOrigin}/api/browser/status`,
    {
      method: "GET",
      headers: {
        "Authorization": `Bearer ${pairingToken}`
      }
    },
    STATUS_FETCH_TIMEOUT_MS,
    false
  );
  if (resp.status === 200) {
    return { ok: true };
  }
  if (resp.status === 401 || resp.status === 403) {
    return { ok: false, error: "Server rejected the pairing token (HTTP 401)." };
  }
  return { ok: false, error: `Server returned HTTP ${resp.status}.` };
}

async function handleConnect() {
  await stopPolling();
  const attempt = generation;
  const cfg = await loadConfig();
  if (!cfg.serverOrigin) {
    return { ok: false, error: "Server origin is required." };
  }
  const tokenCheck = Lib.validatePairingToken(cfg.pairingToken);
  if (!tokenCheck.ok) {
    return { ok: false, error: tokenCheck.error };
  }
  if (!(await hasHostPermissionForOrigin(cfg.serverOrigin))) {
    return { ok: false, error: "Chrome host permission for the server origin is required." };
  }

  let check;
  try {
    check = await verifyServerConnection(cfg.serverOrigin, cfg.pairingToken);
  } catch (_) {
    check = { ok: false, error: "Server is offline or unreachable." };
  }

  if (attempt !== generation) return { ok: false, error: "Connection cancelled." };
  if (!check.ok) {
    await updateStatus({
      state: "offline",
      message: check.error
    });
    return check;
  }

  const latest = await loadConfig();
  if (attempt !== generation || latest.serverOrigin !== cfg.serverOrigin || latest.pairingToken !== cfg.pairingToken) {
    return { ok: false, error: "Pairing changed." };
  }
  const nextCfg = Object.assign({}, latest, { connected: true });
  await saveConfig(nextCfg);
  const nowISO = new Date().toISOString();
  await updateStatus({
    state: "connected",
    message: "Connected to Continuant.",
    lastSuccessAt: nowISO
  });
  await ensurePollAlarm();
  void pollOnce("connect");
  return { ok: true };
}

async function handleDisconnect() {
  revocationEpoch++;
  const cfg = await loadConfig();
  await saveConfig(Object.assign({}, cfg, { connected: false }));
  await stopPolling();
  await updateStatus({
    state: "disconnected",
    message: "Disconnected by user."
  });
  return { ok: true };
}

async function handleStop(reason) {
  revocationEpoch++;
  const cfg = await loadConfig();
  await saveConfig(Object.assign({}, cfg, { connected: false }));
  await stopPolling();
  await updateStatus({
    state: "disconnected",
    message: reason || "Stopped immediately by owner; all active browser requests cancelled."
  });
  return { ok: true };
}

async function handleRevokeOrigin(originToRevoke) {
  revocationEpoch++;
  const parsed = Lib.normalizeTabOrigin(originToRevoke);
  const cfg = await loadConfig();
  if (parsed.ok) {
    cfg.grantedOrigins = cfg.grantedOrigins.filter((o) => o !== parsed.origin);
    cfg.openOrigins = cfg.openOrigins.filter((o) => o !== parsed.origin);
    await saveConfig(cfg);
  }
  await updateStatus({
    message: parsed.ok
      ? `Revoked ${parsed.origin}; halted active extraction for that origin.`
      : "Origin revoked; active extraction halted."
  });
  return { ok: true };
}

async function handleStartupOrInstall() {
  const cfg = await loadConfig();
  const activeOrigins = await resolveActiveGrantedOrigins(cfg.grantedOrigins);
  if (activeOrigins.length !== cfg.grantedOrigins.length) {
    cfg.grantedOrigins = activeOrigins;
    await saveConfig(cfg);
  }
  if (!cfg.connected) {
    await stopPolling();
    return;
  }
  if (!cfg.serverOrigin || !(await hasHostPermissionForOrigin(cfg.serverOrigin))) {
    cfg.connected = false;
    await saveConfig(cfg);
    await stopPolling();
    await updateStatus({
      state: "disconnected",
      message: "Disconnected: server permission missing after restart."
    });
    return;
  }
  await ensurePollAlarm();
  void pollOnce("startup");
}

async function handlePermissionsRemoved() {
  revocationEpoch++;
  const cfg = await loadConfig();
  let changed = false;
  const remaining = await resolveActiveGrantedOrigins(cfg.grantedOrigins);
  if (remaining.length !== cfg.grantedOrigins.length) {
    cfg.grantedOrigins = remaining;
    changed = true;
  }
  if (cfg.connected && cfg.serverOrigin && !(await hasHostPermissionForOrigin(cfg.serverOrigin))) {
    cfg.connected = false;
    changed = true;
    await stopPolling();
    await updateStatus({
      state: "disconnected",
      message: "Disconnected: server host permission was removed."
    });
  }
  if (changed) {
    await saveConfig(cfg);
  }
}

if (typeof chrome !== "undefined" && chrome.runtime) {
  chrome.runtime.onInstalled.addListener(() => {
    void handleStartupOrInstall();
  });

  chrome.runtime.onStartup.addListener(() => {
    void handleStartupOrInstall();
  });

  if (chrome.alarms && chrome.alarms.onAlarm) {
    chrome.alarms.onAlarm.addListener((alarm) => {
      if (alarm && alarm.name === POLL_ALARM_NAME) {
        void pollOnce("alarm");
      }
    });
  }

  if (chrome.permissions && chrome.permissions.onRemoved) {
    chrome.permissions.onRemoved.addListener(() => {
      void handlePermissionsRemoved();
    });
  }

  if (chrome.action && chrome.action.onClicked) {
    chrome.action.onClicked.addListener(() => {
      if (chrome.runtime.openOptionsPage) {
        chrome.runtime.openOptionsPage();
      }
    });
  }

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (
      !sender ||
      typeof chrome.runtime.id !== "string" ||
      !chrome.runtime.id ||
      sender.id !== chrome.runtime.id
    ) {
      if (typeof sendResponse === "function") {
        sendResponse({ ok: false, error: "Unauthorized message sender." });
      }
      return false;
    }
    const type = message && message.type;
    (async () => {
      switch (type) {
        case "connect":
          return await handleConnect();
        case "disconnect":
          return await handleDisconnect();
        case "stop":
          return await handleStop(message && typeof message.reason === "string" ? message.reason : "");
        case "revokeOrigin":
          return await handleRevokeOrigin(message && message.origin);
        default:
          return { ok: false, error: "Unknown message type." };
      }
    })()
      .then((res) => sendResponse(res))
      .catch(() => sendResponse({ ok: false, error: "Internal extension error." }));
    return true;
  });
}

if (typeof module === "object" && module.exports) {
  module.exports = {
    extractVisiblePageText,
    readPermittedTabOnDemand,
    openRequestedPage,
    fulfillBrowserRequest,
    handleConnect,
    handleDisconnect,
    handleStop,
    handleRevokeOrigin,
    handlePermissionsRemoved,
    loadConfig,
    saveConfig,
    loadStatus,
    getRevocationEpoch: () => revocationEpoch,
    resetTestState: () => {
      pollInFlight = false;
      generation = 0;
      revocationEpoch = 0;
      activeFetchAbort = null;
      scheduledPollTimer = null;
    }
  };
}
