"use strict";

(function () {
  const Lib = globalThis.ContinuantBrowserLib;
  const STORAGE_KEY = "continuantBrowserConfig";
  const STATUS_KEY = "continuantBrowserStatus";

  const statusBadge = document.getElementById("status-badge");
  const statusMessage = document.getElementById("status-message");
  const statusMeta = document.getElementById("status-meta");

  const connectionForm = document.getElementById("connection-form");
  const serverOriginInput = document.getElementById("server-origin");
  const pairingTokenInput = document.getElementById("pairing-token");
  const connectBtn = document.getElementById("connect-btn");
  const disconnectBtn = document.getElementById("disconnect-btn");
  const stopBtn = document.getElementById("stop-btn");
  const clearTokenBtn = document.getElementById("clear-token-btn");
  const connectionFeedback = document.getElementById("connection-feedback");

  const originForm = document.getElementById("origin-form");
  const originInput = document.getElementById("origin-input");
  const originFeedback = document.getElementById("origin-feedback");
  const originList = document.getElementById("origin-list");
  const originEmpty = document.getElementById("origin-empty");

  function setFeedback(el, kind, text) {
    el.dataset.kind = kind || "";
    el.textContent = text || "";
  }

  async function loadConfig() {
    const data = await chrome.storage.local.get([STORAGE_KEY]);
    const raw = data && data[STORAGE_KEY] && typeof data[STORAGE_KEY] === "object"
      ? data[STORAGE_KEY]
      : {};
    return {
      serverOrigin: typeof raw.serverOrigin === "string" ? raw.serverOrigin : "",
      pairingToken: typeof raw.pairingToken === "string" ? raw.pairingToken : "",
      connected: raw.connected === true,
      openOrigins: Array.isArray(raw.openOrigins) ? raw.openOrigins : [],
      grantedOrigins: Array.isArray(raw.grantedOrigins) ? raw.grantedOrigins : []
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
    return {
      state: raw.state || "disconnected",
      message: raw.message || "Disconnected (opt-in required).",
      lastPollAt: raw.lastPollAt || "",
      lastSuccessAt: raw.lastSuccessAt || "",
      lastRequestAt: raw.lastRequestAt || ""
    };
  }

  function renderStatus(status, connected) {
    const state = connected ? (status.state || "connected") : "disconnected";
    const labels = {
      connected: "Connected",
      handback: "Handback Required",
      disconnected: "Disconnected",
      offline: "Offline",
      unauthorized: "Unauthorized",
      error: "Error"
    };
    statusBadge.dataset.state = state;
    statusBadge.textContent = labels[state] || "Disconnected";
    statusMessage.textContent = connected
      ? (status.message || "Connected.")
      : (status.message || "Disconnected (opt-in required).");

    const parts = [];
    if (status.lastSuccessAt) parts.push(`Last server contact: ${status.lastSuccessAt}`);
    if (status.lastRequestAt) parts.push(`Last snapshot delivered: ${status.lastRequestAt}`);
    if (status.lastHandbackReason) parts.push(`Last handback: ${status.lastHandbackReason}`);
    statusMeta.textContent = parts.join(" | ");

    disconnectBtn.disabled = !connected;
    if (stopBtn) stopBtn.disabled = !connected;
  }

  function renderOrigins(origins, openOrigins) {
    originList.textContent = "";
    const sorted = Array.from(new Set(origins)).sort();
    originEmpty.hidden = sorted.length > 0;

    for (const origin of sorted) {
      const li = document.createElement("li");
      const span = document.createElement("span");
      span.textContent = origin;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "danger";
      btn.textContent = "Revoke";
      btn.addEventListener("click", () => {
        void revokeOrigin(origin);
      });
      li.appendChild(span);
      const label = document.createElement("label");
      const canOpen = document.createElement("input");
      canOpen.type = "checkbox";
      canOpen.checked = openOrigins.includes(origin);
      canOpen.addEventListener("change", async () => {
        const cfg = await loadConfig();
        cfg.openOrigins = cfg.openOrigins.filter(o => o !== origin);
        if (canOpen.checked) cfg.openOrigins.push(origin);
        await saveConfig(cfg);
      });
      label.append(canOpen, " Allow opening pages");
      li.append(label, btn);
      originList.appendChild(li);
    }
  }

  async function reconcileAndRender() {
    const cfg = await loadConfig();
    const verified = [];
    for (const raw of cfg.grantedOrigins) {
      const parsed = Lib.normalizeTabOrigin(raw);
      if (!parsed.ok) continue;
      let hasPerm = false;
      try {
        hasPerm = await chrome.permissions.contains({ origins: [parsed.permissionPattern] });
      } catch (_) {
        hasPerm = false;
      }
      if (hasPerm) {
        verified.push(parsed.origin);
      }
    }
    if (verified.length !== cfg.grantedOrigins.length) {
      cfg.grantedOrigins = verified;
      await saveConfig(cfg);
    }

    if (!serverOriginInput.value && cfg.serverOrigin) {
      serverOriginInput.value = cfg.serverOrigin;
    }
    if (!pairingTokenInput.value && cfg.pairingToken) {
      pairingTokenInput.value = cfg.pairingToken;
    }
    renderOrigins(cfg.grantedOrigins, cfg.openOrigins);

    const status = await loadStatus();
    renderStatus(status, cfg.connected);
  }

  async function sendBackgroundMessage(message) {
    return await chrome.runtime.sendMessage(message);
  }

  connectionForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    setFeedback(connectionFeedback, "", "");

    const parsedServer = Lib.normalizeServerOrigin(serverOriginInput.value);
    if (!parsedServer.ok) {
      setFeedback(connectionFeedback, "error", parsedServer.error);
      return;
    }
    const token = pairingTokenInput.value;
    const tokenCheck = Lib.validatePairingToken(token);
    if (!tokenCheck.ok) {
      setFeedback(connectionFeedback, "error", tokenCheck.error);
      return;
    }

    // Request host permission immediately while user gesture is active.
    let permGranted = false;
    try {
      permGranted = await chrome.permissions.request({
        origins: [parsedServer.permissionPattern]
      });
    } catch (_) {
      permGranted = false;
    }
    if (!permGranted) {
      setFeedback(connectionFeedback, "error", "Browser host permission for the server origin was denied.");
      return;
    }

    connectBtn.disabled = true;
    try {
      const cfg = await loadConfig();
      if (cfg.serverOrigin && cfg.serverOrigin !== parsedServer.origin) {
        if (cfg.pairingToken === token) {
          setFeedback(connectionFeedback, "error", "Use a new pairing token for a different server.");
          return;
        }
        cfg.grantedOrigins = [];
        cfg.openOrigins = [];
      }
      cfg.connected = false;
      cfg.serverOrigin = parsedServer.origin;
      cfg.pairingToken = token;
      await saveConfig(cfg);
      serverOriginInput.value = parsedServer.origin;

      const res = await sendBackgroundMessage({ type: "connect" });
      if (res && res.ok) {
        setFeedback(connectionFeedback, "ok", "Connected to Continuant.");
      } else {
        setFeedback(connectionFeedback, "error", (res && res.error) || "Could not connect to server.");
      }
    } catch (_) {
      setFeedback(connectionFeedback, "error", "Failed to communicate with extension background worker.");
    } finally {
      connectBtn.disabled = false;
      await reconcileAndRender();
    }
  });

  disconnectBtn.addEventListener("click", async () => {
    setFeedback(connectionFeedback, "", "");
    try {
      await sendBackgroundMessage({ type: "disconnect" });
      setFeedback(connectionFeedback, "ok", "Disconnected.");
    } catch (_) {
      setFeedback(connectionFeedback, "error", "Failed to disconnect cleanly.");
    }
    await reconcileAndRender();
  });

  if (stopBtn) {
    stopBtn.addEventListener("click", async () => {
      setFeedback(connectionFeedback, "", "");
      try {
        await sendBackgroundMessage({ type: "stop", reason: "Owner pressed Stop Immediately in extension." });
        setFeedback(connectionFeedback, "ok", "Stopped immediately and cancelled active browser work.");
      } catch (_) {
        setFeedback(connectionFeedback, "error", "Failed to send immediate stop.");
      }
      await reconcileAndRender();
    });
  }

  clearTokenBtn.addEventListener("click", async () => {
    setFeedback(connectionFeedback, "", "");
    try {
      await sendBackgroundMessage({ type: "disconnect" });
    } catch (_) {
      // continue clearing local token
    }
    const cfg = await loadConfig();
    cfg.pairingToken = "";
    cfg.connected = false;
    await saveConfig(cfg);
    pairingTokenInput.value = "";
    setFeedback(connectionFeedback, "ok", "Local pairing token cleared.");
    await reconcileAndRender();
  });

  originForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    setFeedback(originFeedback, "", "");

    const parsed = Lib.normalizeTabOrigin(originInput.value);
    if (!parsed.ok) {
      setFeedback(originFeedback, "error", parsed.error);
      return;
    }

    // Request exact host permission while user gesture is active.
    let granted = false;
    try {
      granted = await chrome.permissions.request({
        origins: [parsed.permissionPattern]
      });
    } catch (_) {
      granted = false;
    }
    if (!granted) {
      setFeedback(originFeedback, "error", "Chrome host permission was denied for that origin.");
      return;
    }

    const cfg = await loadConfig();
    if (!cfg.grantedOrigins.includes(parsed.origin)) {
      cfg.grantedOrigins.push(parsed.origin);
      await saveConfig(cfg);
    }
    originInput.value = "";
    setFeedback(originFeedback, "ok", `Granted read-only access to ${parsed.origin}.`);
    await reconcileAndRender();
  });

  async function revokeOrigin(originToRemove) {
    setFeedback(originFeedback, "", "");
    try {
      await sendBackgroundMessage({ type: "revokeOrigin", origin: originToRemove });
    } catch (_) {
      // continue local cleanup even if worker is asleep
    }
    const cfg = await loadConfig();
    cfg.grantedOrigins = cfg.grantedOrigins.filter((o) => o !== originToRemove);
    cfg.openOrigins = cfg.openOrigins.filter((o) => o !== originToRemove);
    await saveConfig(cfg);

    const pattern = Lib.originToPermissionPattern(originToRemove);
    if (pattern) {
      const stillNeededByTab = cfg.grantedOrigins.some(
        (o) => Lib.originToPermissionPattern(o) === pattern
      );
      const stillNeededByServer = cfg.serverOrigin &&
        Lib.originToPermissionPattern(cfg.serverOrigin) === pattern;
      if (!stillNeededByTab && !stillNeededByServer) {
        try {
          await chrome.permissions.remove({ origins: [pattern] });
        } catch (_) {
          // ignore removal errors
        }
      }
    }

    setFeedback(originFeedback, "ok", `Revoked access to ${originToRemove}.`);
    await reconcileAndRender();
  }

  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== "local") return;
    if (changes[STORAGE_KEY] || changes[STATUS_KEY]) {
      void reconcileAndRender();
    }
  });

  void reconcileAndRender();
})();
