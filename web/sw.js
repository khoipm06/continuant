"use strict";

const SHELL_CACHE = "continuant-shell-v1";
const STATIC_ASSETS = [
  "/",
  "/manifest.webmanifest",
  "/web/icon.svg",
  "/web/icon-maskable.svg",
  "/web/icon-192.png",
  "/web/icon-512.png"
];
const ALLOWED_VIEWS = new Set([
  "inbox",
  "tasks",
  "memory",
  "workspace",
  "activity",
  "connections"
]);

self.addEventListener("install", function (event) {
  event.waitUntil(
    caches.open(SHELL_CACHE).then(function (cache) {
      return cache.addAll(STATIC_ASSETS);
    }).then(function () {
      return self.skipWaiting();
    })
  );
});

self.addEventListener("activate", function (event) {
  event.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(
        keys.filter(function (k) { return k !== SHELL_CACHE; }).map(function (k) {
          return caches.delete(k);
        })
      );
    }).then(function () {
      return self.clients.claim();
    })
  );
});

function isPrivateOrApiRequest(request, url) {
  if (!request || request.method !== "GET") return true;
  if (url.origin !== self.location.origin) return true;
  if (url.pathname === "/api" || url.pathname.startsWith("/api/")) return true;
  if (request.headers && typeof request.headers.has === "function" && request.headers.has("Authorization")) {
    return true;
  }
  return false;
}

self.addEventListener("fetch", function (event) {
  const req = event.request;
  if (!req || req.method !== "GET") return;
  let url;
  try {
    url = new URL(req.url);
  } catch (_) {
    return;
  }
  // Never cache authenticated API calls or cross-origin traffic.
  if (isPrivateOrApiRequest(req, url)) {
    return;
  }

  // Static PWA assets: cache-first, network fallback.
  if (url.pathname === "/manifest.webmanifest" || url.pathname.startsWith("/web/")) {
    event.respondWith(
      caches.match(req).then(function (cached) {
        if (cached) return cached;
        return fetch(req).then(function (resp) {
          if (resp && resp.ok && resp.type === "basic") {
            const copy = resp.clone();
            caches.open(SHELL_CACHE).then(function (cache) {
              cache.put(req, copy);
            }).catch(function () {});
          }
          return resp;
        });
      })
    );
    return;
  }

  // Root shell navigation: network-first with cached shell fallback for offline installability.
  if (url.pathname === "/" && req.mode === "navigate") {
    event.respondWith(
      fetch(req).then(function (resp) {
        if (resp && resp.ok && resp.type === "basic") {
          const copy = resp.clone();
          caches.open(SHELL_CACHE).then(function (cache) {
            cache.put("/", copy);
          }).catch(function () {});
        }
        return resp;
      }).catch(function () {
        return caches.match("/");
      })
    );
  }
});

function parsePushPayload(event) {
  if (!event || !event.data) return {};
  try {
    if (typeof event.data.json === "function") {
      const parsed = event.data.json();
      if (parsed && typeof parsed === "object") return parsed;
    }
  } catch (_) {}
  try {
    if (typeof event.data.text === "function") {
      const raw = event.data.text();
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === "object") return parsed;
      }
    }
  } catch (_) {}
  return {};
}

function sanitizeView(view) {
  const clean = typeof view === "string" ? view.trim().toLowerCase() : "";
  return ALLOWED_VIEWS.has(clean) ? clean : "inbox";
}

self.addEventListener("push", function (event) {
  const payload = parsePushPayload(event);
  const urgency = typeof payload.urgency === "string" ? payload.urgency.toLowerCase() : "important";
  const view = sanitizeView(payload.view);
  const tag = typeof payload.tag === "string" && payload.tag.trim()
    ? payload.tag.trim().slice(0, 64)
    : "continuant-update";

  // Lock-screen privacy default: never expose private text unless explicitly opted in
  // (lockscreen === "preview" AND private === false).
  const allowPreview = payload.lockscreen === "preview" && payload.private === false;
  const title = allowPreview && typeof payload.title === "string" && payload.title.trim()
    ? payload.title.trim().slice(0, 80)
    : "Continuant";
  const defaultBody = urgency === "critical"
    ? "Urgent private alert — open console to view."
    : "New private update — open console to view.";
  const body = allowPreview && typeof payload.body === "string" && payload.body.trim()
    ? payload.body.trim().slice(0, 140)
    : defaultBody;

  const options = {
    body: body,
    tag: tag,
    icon: "/web/icon-192.png",
    badge: "/web/icon-192.png",
    requireInteraction: urgency === "critical",
    silent: urgency === "normal" || urgency === "low",
    data: {
      view: view,
      url: "/#view=" + view
    }
  };

  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener("notificationclick", function (event) {
  if (event && event.notification && typeof event.notification.close === "function") {
    event.notification.close();
  }
  const data = (event && event.notification && event.notification.data) || {};
  const view = sanitizeView(data.view);
  const targetPath = "/#view=" + view;

  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then(function (clientList) {
      for (let i = 0; i < clientList.length; i += 1) {
        const client = clientList[i];
        try {
          const clientUrl = new URL(client.url);
          if (clientUrl.origin === self.location.origin && typeof client.focus === "function") {
            return client.focus();
          }
        } catch (_) {}
      }
      if (typeof self.clients.openWindow === "function") {
        return self.clients.openWindow(targetPath);
      }
      return undefined;
    })
  );
});

self.addEventListener("message", function (event) {
  const data = event && event.data;
  if (!data || typeof data !== "object") return;
  if (data.type === "SKIP_WAITING") {
    self.skipWaiting();
  } else if (data.type === "CLEAR_SHELL_CACHE") {
    event.waitUntil(caches.delete(SHELL_CACHE));
  }
});
