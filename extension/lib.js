"use strict";

(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  }
  root.ContinuantBrowserLib = api;
})(typeof globalThis !== "undefined" ? globalThis : self, function () {
  const MIN_TOKEN_BYTES = 24;
  const MAX_SELECTED_TABS_HARD = 5;
  const DEFAULT_MAX_TABS = 3;
  const DEFAULT_MAX_EXCERPT_BYTES = 2400;
  const DEFAULT_MAX_TITLE_BYTES = 200;
  const DEFAULT_MAX_URL_BYTES = 512;
  const DEFAULT_MAX_TOTAL_BYTES = 8192;

  const STOP_WORDS = new Set([
    "a", "an", "and", "are", "as", "at", "be", "by", "can", "check", "do",
    "does", "for", "from", "get", "has", "have", "how", "i", "if", "in",
    "into", "is", "it", "its", "me", "my", "of", "on", "or", "our", "out",
    "please", "read", "see", "show", "tell", "that", "the", "their", "them",
    "there", "these", "they", "this", "to", "up", "us", "was", "we", "what",
    "when", "where", "which", "who", "will", "with", "would", "you", "your"
  ]);

  const SENSITIVE_QUERY_KEYS = new Set([
    "token", "access_token", "id_token", "refresh_token",
    "api_key", "apikey", "key", "secret", "auth", "authorization",
    "password", "passwd", "pwd", "session", "sessionid", "sid",
    "cookie", "jwt", "bearer", "code", "sig", "signature",
    "credential", "credentials"
  ]);

  const utf8Encoder = new TextEncoder();
  const utf8Decoder = new TextDecoder("utf-8", { fatal: false });

  function permissionPatternForUrl(u) {
    return `${u.protocol}//${u.hostname}/*`;
  }

  function isLoopbackHostname(hostname) {
    const h = String(hostname || "").toLowerCase();
    return h === "localhost" || h === "127.0.0.1";
  }

  function validateOriginInput(raw, allowLoopbackHttp) {
    if (typeof raw !== "string") {
      return { ok: false, error: "Origin must be a string." };
    }
    const trimmed = raw.trim();
    if (!trimmed) {
      return { ok: false, error: "Origin is required." };
    }
    if (trimmed.includes("*") || /\s/.test(trimmed)) {
      return { ok: false, error: "Origin must be an exact origin without wildcards or spaces." };
    }
    let u;
    try {
      u = new URL(trimmed);
    } catch (_) {
      return { ok: false, error: "Invalid URL syntax." };
    }
    if (u.username || u.password) {
      return { ok: false, error: "Origin must not contain credentials." };
    }
    if (u.search || u.hash || trimmed.includes("?") || trimmed.includes("#")) {
      return { ok: false, error: "Origin must not contain a query string or fragment." };
    }
    if (u.pathname && u.pathname !== "/") {
      return { ok: false, error: "Origin must not contain a path." };
    }
    if (!u.hostname) {
      return { ok: false, error: "Origin must include a host." };
    }
    if (u.protocol === "https:") {
      return {
        ok: true,
        origin: u.origin,
        permissionPattern: permissionPatternForUrl(u)
      };
    }
    if (allowLoopbackHttp && u.protocol === "http:" && isLoopbackHostname(u.hostname)) {
      return {
        ok: true,
        origin: u.origin,
        permissionPattern: permissionPatternForUrl(u)
      };
    }
    if (allowLoopbackHttp) {
      return {
        ok: false,
        error: "Server origin must use https:// (or http://127.0.0.1 / http://localhost for local testing)."
      };
    }
    return {
      ok: false,
      error: "Tab grants require an exact https:// origin."
    };
  }

  function normalizeTabOrigin(raw) {
    return validateOriginInput(raw, false);
  }

  function normalizeServerOrigin(raw) {
    return validateOriginInput(raw, true);
  }

  function originToPermissionPattern(origin) {
    const parsed = validateOriginInput(origin, true);
    return parsed.ok ? parsed.permissionPattern : "";
  }

  function validatePairingToken(token) {
    if (typeof token !== "string" || token.length === 0) {
      return { ok: false, error: "Pairing token is required." };
    }
    if (token.length < MIN_TOKEN_BYTES) {
      return { ok: false, error: `Pairing token must be at least ${MIN_TOKEN_BYTES} characters.` };
    }
    for (let i = 0; i < token.length; i++) {
      const code = token.charCodeAt(i);
      if (code < 0x21 || code > 0x7e) {
        return { ok: false, error: "Pairing token must contain printable ASCII characters without spaces." };
      }
    }
    return { ok: true };
  }

  function truncateUtf8(str, maxBytes) {
    const input = String(str || "");
    if (!maxBytes || maxBytes <= 0) {
      return "";
    }
    const bytes = utf8Encoder.encode(input);
    if (bytes.length <= maxBytes) {
      return input;
    }
    let end = maxBytes;
    while (end > 0 && (bytes[end] & 0xc0) === 0x80) {
      end--;
    }
    return utf8Decoder.decode(bytes.subarray(0, end));
  }

  function utf8ByteLength(str) {
    return utf8Encoder.encode(String(str || "")).length;
  }

  function sanitizeTabUrl(rawUrl, maxBytes) {
    const limit = maxBytes > 0 ? maxBytes : DEFAULT_MAX_URL_BYTES;
    if (typeof rawUrl !== "string" || !rawUrl.trim()) {
      return null;
    }
    let u;
    try {
      u = new URL(rawUrl);
    } catch (_) {
      return null;
    }
    if (u.protocol !== "https:" || u.username || u.password || !u.hostname) {
      return null;
    }
    u.hash = "";
    if (u.search) {
      const params = new URLSearchParams(u.search);
      const toDelete = [];
      for (const key of params.keys()) {
        const lower = key.toLowerCase().trim();
        if (
          SENSITIVE_QUERY_KEYS.has(lower) ||
          lower.includes("token") ||
          lower.includes("secret") ||
          lower.includes("password") ||
          lower.includes("auth") ||
          lower.includes("key")
        ) {
          toDelete.push(key);
        }
      }
      for (const key of toDelete) {
        params.delete(key);
      }
      const encoded = params.toString();
      u.search = encoded ? `?${encoded}` : "";
    }
    return {
      origin: u.origin,
      url: truncateUtf8(u.toString(), limit)
    };
  }

  function cleanInlineText(raw, maxBytes) {
    const stripped = String(raw || "")
      .replace(/[\u0000-\u001f\u007f]/g, " ")
      .replace(/\s+/g, " ")
      .trim();
    return truncateUtf8(stripped, maxBytes);
  }

  function cleanVisibleText(raw, maxBytes) {
    const normalized = String(raw || "")
      .replace(/\r\n?/g, "\n")
      .replace(/[\u0000-\u0009\u000b-\u001f\u007f]/g, " ");
    const lines = normalized.split("\n");
    const out = [];
    let blankRun = 0;
    for (const line of lines) {
      const cleaned = line.replace(/[ \t]+/g, " ").trim();
      if (!cleaned) {
        if (out.length > 0 && blankRun === 0) {
          out.push("");
          blankRun = 1;
        }
        continue;
      }
      blankRun = 0;
      out.push(cleaned);
    }
    while (out.length > 0 && out[out.length - 1] === "") {
      out.pop();
    }
    return truncateUtf8(out.join("\n"), maxBytes);
  }

  function extractTokens(text) {
    const matches = String(text || "").toLowerCase().match(/[\p{L}\p{N}]+/gu);
    if (!matches) {
      return [];
    }
    return matches;
  }

  function tokenizeQuery(query) {
    const raw = extractTokens(query);
    if (raw.length === 0) {
      return [];
    }
    const filtered = [];
    const seen = new Set();
    for (const tok of raw) {
      if (tok.length < 2 && !/^\d$/.test(tok)) {
        continue;
      }
      if (STOP_WORDS.has(tok)) {
        continue;
      }
      if (!seen.has(tok)) {
        seen.add(tok);
        filtered.push(tok);
      }
    }
    if (filtered.length > 0) {
      return filtered;
    }
    const fallback = [];
    for (const tok of raw) {
      if (!seen.has(tok)) {
        seen.add(tok);
        fallback.push(tok);
      }
    }
    return fallback;
  }

  function prefixMatch(a, b) {
    if (a.length < 4 || b.length < 4) {
      return false;
    }
    return a.startsWith(b) || b.startsWith(a);
  }

  function scoreTabMetadata(tab, parsedUrl, queryLower, queryTokens) {
    if (queryTokens.length === 0) {
      return { score: 0, matchedTokens: 0 };
    }
    const titleStr = String(tab.title || "");
    const titleLower = titleStr.toLowerCase();
    const titleTokens = extractTokens(titleStr);
    const titleSet = new Set(titleTokens);

    const pathTokens = extractTokens(parsedUrl.pathname);
    const pathSet = new Set(pathTokens);

    const hostTokens = extractTokens(parsedUrl.hostname);
    const hostSet = new Set(hostTokens);

    let score = 0;
    let matchedTokens = 0;

    if (queryLower.length >= 4 && titleLower.includes(queryLower)) {
      score += 40;
    }

    for (const qTok of queryTokens) {
      let tokenMatched = false;
      if (titleSet.has(qTok)) {
        score += 12 + (qTok.length >= 5 ? 2 : 0);
        tokenMatched = true;
      } else if (qTok.length >= 4 && titleTokens.some((t) => prefixMatch(t, qTok))) {
        score += 6;
        tokenMatched = true;
      }

      if (pathSet.has(qTok)) {
        score += 7;
        tokenMatched = true;
      } else if (qTok.length >= 4 && pathTokens.some((t) => prefixMatch(t, qTok))) {
        score += 3;
        tokenMatched = true;
      }

      if (hostSet.has(qTok)) {
        score += 5;
        tokenMatched = true;
      }

      if (tokenMatched) {
        matchedTokens++;
      }
    }

    if (matchedTokens >= 2) {
      score += matchedTokens * 5;
    }

    return { score, matchedTokens };
  }

  function selectRelevantTabs(tabs, grantedOrigins, query, maxTabs) {
    const list = Array.isArray(tabs) ? tabs : [];
    const grantedSet = grantedOrigins instanceof Set
      ? grantedOrigins
      : new Set(Array.isArray(grantedOrigins) ? grantedOrigins : []);
    const limit = Math.max(
      1,
      Math.min(
        MAX_SELECTED_TABS_HARD,
        Number.isFinite(Number(maxTabs)) && Number(maxTabs) > 0
          ? Math.floor(Number(maxTabs))
          : DEFAULT_MAX_TABS
      )
    );

    const queryLower = cleanInlineText(query, 256).toLowerCase();
    const queryTokens = tokenizeQuery(queryLower);

    let permittedCount = 0;
    const candidates = [];

    for (const tab of list) {
      if (!tab || tab.incognito === true || tab.discarded === true) {
        continue;
      }
      if (typeof tab.id !== "number" || tab.id < 0) {
        continue;
      }
      if (typeof tab.url !== "string" || !tab.url) {
        continue;
      }
      let parsedUrl;
      try {
        parsedUrl = new URL(tab.url);
      } catch (_) {
        continue;
      }
      if (parsedUrl.protocol !== "https:" || parsedUrl.username || parsedUrl.password || !parsedUrl.hostname) {
        continue;
      }
      if (!grantedSet.has(parsedUrl.origin)) {
        continue;
      }
      permittedCount++;

      const { score, matchedTokens } = scoreTabMetadata(tab, parsedUrl, queryLower, queryTokens);
      if (score > 0) {
        candidates.push({
          id: tab.id,
          origin: parsedUrl.origin,
          url: parsedUrl.toString(),
          title: cleanInlineText(tab.title || "", DEFAULT_MAX_TITLE_BYTES),
          lastAccessed: typeof tab.lastAccessed === "number" ? tab.lastAccessed : 0,
          score,
          matchedTokens
        });
      }
    }

    candidates.sort((a, b) => {
      if (b.score !== a.score) return b.score - a.score;
      if (b.matchedTokens !== a.matchedTokens) return b.matchedTokens - a.matchedTokens;
      if (b.lastAccessed !== a.lastAccessed) return b.lastAccessed - a.lastAccessed;
      return a.id - b.id;
    });

    return {
      selected: candidates.slice(0, limit),
      matchedCount: candidates.length,
      permittedCount,
      scannedCount: list.length
    };
  }

  function boundResultTabs(tabs, limits) {
    const maxTabs = Math.max(
      1,
      Math.min(MAX_SELECTED_TABS_HARD, (limits && limits.maxTabs) || DEFAULT_MAX_TABS)
    );
    const maxExcerptBytes = Math.max(
      128,
      Math.min(DEFAULT_MAX_EXCERPT_BYTES, (limits && limits.maxExcerptBytes) || DEFAULT_MAX_EXCERPT_BYTES)
    );
    const maxTotalBytes = Math.max(
      512,
      Math.min(DEFAULT_MAX_TOTAL_BYTES, (limits && limits.maxTotalBytes) || DEFAULT_MAX_TOTAL_BYTES)
    );

    const out = [];
    let usedBytes = 0;

    for (const item of Array.isArray(tabs) ? tabs : []) {
      if (out.length >= maxTabs) {
        break;
      }
      const safe = sanitizeTabUrl(item.url, DEFAULT_MAX_URL_BYTES);
      if (!safe) {
        continue;
      }
      if (item.origin && item.origin !== safe.origin) {
        continue;
      }
      const title = cleanInlineText(item.title || "", DEFAULT_MAX_TITLE_BYTES);
      const remaining = maxTotalBytes - usedBytes - utf8ByteLength(title) - utf8ByteLength(safe.url) - 128;
      if (remaining <= 0 && out.length > 0) {
        break;
      }
      const excerptBudget = Math.max(64, Math.min(maxExcerptBytes, remaining > 0 ? remaining : maxExcerptBytes));
      const excerpt = cleanVisibleText(item.excerpt || "", excerptBudget);
      const entry = {
        title,
        url: safe.url,
        origin: safe.origin,
        excerpt
      };
      usedBytes += utf8ByteLength(entry.title) + utf8ByteLength(entry.url) + utf8ByteLength(entry.excerpt) + 128;
      out.push(entry);
    }

    return out;
  }

  function detectHandbackSignal(input) {
    const info = input && typeof input === "object" ? input : {};
    const rawUrl = String(info.url || "").toLowerCase();
    const title = String(info.title || "").toLowerCase();
    const text = String(info.text || "").toLowerCase();
    const combined = `${title}\n${text}`;
    let pathname = "";
    try {
      pathname = new URL(info.url || "").pathname.toLowerCase();
    } catch (_) {
      pathname = "";
    }

    if (info.hasCaptchaWidget === true) {
      return { required: true, reason: "captcha" };
    }
    const captchaMarkers = [
      "/cdn-cgi/challenge-platform",
      "challenges.cloudflare.com",
      "g-recaptcha",
      "h-captcha",
      "cf-turnstile",
      "altcha-widget",
      "verify you are human",
      "please verify you are a human",
      "are you a robot",
      "i am not a robot",
      "complete the captcha",
      "solve the captcha",
      "human verification",
      "checking your browser before accessing"
    ];
    for (const marker of captchaMarkers) {
      if (rawUrl.includes(marker) || combined.includes(marker)) {
        return { required: true, reason: "captcha" };
      }
    }
    if (title.includes("just a moment") && (text.includes("cloudflare") || text.includes("challenge"))) {
      return { required: true, reason: "captcha" };
    }

    const mfaPaths = ["/mfa", "/2fa", "/two-factor", "/totp", "/webauthn", "/challenge/totp", "/verify-otp"];
    for (const p of mfaPaths) {
      if (pathname.includes(p)) {
        return { required: true, reason: "mfa" };
      }
    }
    const mfaMarkers = [
      "two-factor authentication",
      "2-step verification",
      "enter verification code",
      "enter your one-time code",
      "enter the 6-digit code",
      "authenticator app",
      "use your security key",
      "insert your security key",
      "approve sign-in",
      "duo push",
      "verify with passkey",
      "mfa challenge"
    ];
    for (const marker of mfaMarkers) {
      if (combined.includes(marker)) {
        return { required: true, reason: "mfa" };
      }
    }

    if (info.hasPasswordInput === true) {
      return { required: true, reason: "login" };
    }
    const loginPaths = ["/login", "/signin", "/sign-in", "/log-in", "/auth/login", "/oauth/authorize", "/oauth2/authorize", "/sso/login", "/accounts/login", "/session/new"];
    for (const p of loginPaths) {
      if (pathname === p || pathname.startsWith(`${p}/`)) {
        return { required: true, reason: "login" };
      }
    }
    const loginMarkers = [
      "sign in to your account",
      "log in to continue",
      "sign in to continue",
      "enter your password",
      "forgot your password"
    ];
    for (const marker of loginMarkers) {
      if (combined.includes(marker)) {
        return { required: true, reason: "login" };
      }
    }

    return { required: false, reason: "" };
  }

  function isOriginPermitted(origin, cfg, opening) {
    if (!cfg || cfg.connected !== true || !origin) {
      return false;
    }
    const granted = Array.isArray(cfg.grantedOrigins) ? cfg.grantedOrigins : [];
    if (!granted.includes(origin)) {
      return false;
    }
    if (opening) {
      const openOrigins = Array.isArray(cfg.openOrigins) ? cfg.openOrigins : [];
      if (!openOrigins.includes(origin)) {
        return false;
      }
    }
    return true;
  }

  return {
    MIN_TOKEN_BYTES,
    MAX_SELECTED_TABS_HARD,
    DEFAULT_MAX_TABS,
    DEFAULT_MAX_EXCERPT_BYTES,
    DEFAULT_MAX_TITLE_BYTES,
    DEFAULT_MAX_URL_BYTES,
    DEFAULT_MAX_TOTAL_BYTES,
    normalizeTabOrigin,
    normalizeServerOrigin,
    originToPermissionPattern,
    validatePairingToken,
    truncateUtf8,
    utf8ByteLength,
    sanitizeTabUrl,
    cleanInlineText,
    cleanVisibleText,
    tokenizeQuery,
    selectRelevantTabs,
    boundResultTabs,
    detectHandbackSignal,
    isOriginPermitted
  };
});
