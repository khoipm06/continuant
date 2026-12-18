"use strict";

const assert = require("assert");
const Lib = require("./lib.js");

function createMockChrome(initial) {
  const storage = {
    continuantBrowserConfig: Object.assign(
      {
        serverOrigin: "https://agent.example.test",
        pairingToken: "browser-pairing-token-1234567890",
        connected: true,
        grantedOrigins: [],
        openOrigins: []
      },
      initial.config || {}
    ),
    continuantBrowserStatus: {}
  };
  const hostPermissions = new Set(initial.hostPermissions || ["https://agent.example.test/*"]);
  const tabs = (initial.tabs || []).map((t) => Object.assign({}, t));
  let nextTabId = 1000;
  let executeScriptCalls = 0;
  const scriptedTabIds = [];
  const onExecuteScript = initial.onExecuteScript || null;
  const onTabGet = initial.onTabGet || null;
  const onMessageListeners = [];
  const runtimeId = initial.runtimeId !== undefined ? initial.runtimeId : "continuant-test-extension-id";

  const chromeMock = {
    runtime: {
      id: runtimeId,
      onInstalled: { addListener() {} },
      onStartup: { addListener() {} },
      onMessage: {
        addListener(fn) {
          onMessageListeners.push(fn);
        }
      }
    },
    storage: {
      local: {
        async get(keys) {
          const out = {};
          for (const k of keys) {
            if (storage[k] !== undefined) {
              out[k] = JSON.parse(JSON.stringify(storage[k]));
            }
          }
          return out;
        },
        async set(patch) {
          for (const [k, v] of Object.entries(patch)) {
            storage[k] = JSON.parse(JSON.stringify(v));
          }
        }
      }
    },
    permissions: {
      async contains({ origins }) {
        return origins.every((p) => hostPermissions.has(p));
      },
      async remove({ origins }) {
        for (const p of origins) hostPermissions.delete(p);
        return true;
      }
    },
    alarms: {
      async create() {},
      async clear() {}
    },
    tabs: {
      async query() {
        return tabs.map((t) => Object.assign({}, t));
      },
      async get(tabId) {
        const found = tabs.find((t) => t.id === tabId);
        if (!found) throw new Error("tab not found");
        if (onTabGet) {
          await onTabGet(found, chromeMock, hostPermissions, storage);
        }
        return Object.assign({}, found);
      },
      async create(opts) {
        const created = {
          id: nextTabId++,
          windowId: opts.windowId || 1,
          url: "about:blank",
          pendingUrl: opts.url,
          status: "loading",
          incognito: false,
          discarded: false,
          title: ""
        };
        tabs.push(created);
        return Object.assign({}, created);
      }
    },
    scripting: {
      async executeScript({ target, args }) {
        executeScriptCalls++;
        scriptedTabIds.push(target.tabId);
        const found = tabs.find((t) => t.id === target.tabId);
        if (onExecuteScript) {
          return [{ result: await onExecuteScript(found, args) }];
        }
        return [
          {
            result: {
              ok: true,
              origin: new URL(found.url).origin,
              url: found.url,
              title: found.title || "",
              text: found.mockText || "Visible text",
              handbackReason: found.mockHandbackReason || ""
            }
          }
        ];
      }
    }
  };

  return {
    chromeMock,
    storage,
    hostPermissions,
    tabs,
    getExecuteScriptCalls: () => executeScriptCalls,
    getScriptedTabIds: () => scriptedTabIds.slice(),
    dispatchRuntimeMessage: (message, sender) =>
      new Promise((resolve) => {
        if (onMessageListeners.length === 0) {
          resolve({ ok: false, error: "no listener registered" });
          return;
        }
        onMessageListeners[0](message, sender, (res) => resolve(res));
      })
  };
}

function loadBackgroundWithMock(mock) {
  globalThis.chrome = mock.chromeMock;
  globalThis.ContinuantBrowserLib = Lib;
  delete require.cache[require.resolve("./background.js")];
  const bg = require("./background.js");
  bg.resetTestState();
  return bg;
}

async function testSC3Search300TabsOnlyAfterExplicitGrant() {
  const tabs300 = [];
  for (let i = 1; i <= 300; i++) {
    const isDocs = i % 30 === 0; // 10 tabs on docs.example.com
    const isIncognito = i === 60;
    const isDiscarded = i === 90;
    tabs300.push({
      id: i,
      windowId: 1,
      url: isDocs
        ? `https://docs.example.com/page-${i}`
        : `https://ungranted-${i % 10}.example.org/tab-${i}`,
      title: isDocs ? `Quarterly Release Checklist ${i}` : `Private Bank Tab ${i}`,
      incognito: isIncognito,
      discarded: isDiscarded,
      lastAccessed: 1700000000000 + i,
      mockText: `Visible content for tab ${i}`
    });
  }

  // 1. Before explicit grant: ZERO executeScript calls!
  const mockBefore = createMockChrome({
    config: { grantedOrigins: [], openOrigins: [] },
    hostPermissions: ["https://agent.example.test/*"],
    tabs: tabs300
  });
  const bgBefore = loadBackgroundWithMock(mockBefore);
  const cfgBefore = await bgBefore.loadConfig();
  const resBefore = await bgBefore.fulfillBrowserRequest(cfgBefore, {
    id: "req-no-grant",
    query: "Quarterly Release Checklist",
    max_tabs: 3,
    generation: 1
  });
  assert.strictEqual(mockBefore.getExecuteScriptCalls(), 0, "must not execute scripts without explicit origin grant");
  assert.strictEqual(resBefore.tabs.length, 0);
  assert.strictEqual(resBefore.permitted_origins, 0);
  assert.ok(resBefore.error.includes("no permitted HTTPS origins"), `unexpected error: ${resBefore.error}`);

  // 2. After explicit grant of https://docs.example.com: searches 300 tabs locally, extracts ONLY <= 3 granted tabs!
  const mockAfter = createMockChrome({
    config: { grantedOrigins: ["https://docs.example.com"], openOrigins: [] },
    hostPermissions: ["https://agent.example.test/*", "https://docs.example.com/*"],
    tabs: tabs300
  });
  const bgAfter = loadBackgroundWithMock(mockAfter);
  const cfgAfter = await bgAfter.loadConfig();
  const resAfter = await bgAfter.fulfillBrowserRequest(cfgAfter, {
    id: "req-300-granted",
    query: "Quarterly Release Checklist",
    max_tabs: 3,
    generation: 1
  });
  assert.strictEqual(resAfter.error, "");
  assert.strictEqual(resAfter.scanned_count, 300);
  assert.strictEqual(resAfter.permitted_origins, 1);
  assert.strictEqual(resAfter.tabs.length, 3);
  assert.strictEqual(mockAfter.getExecuteScriptCalls(), 3, "should script only top 3 bounded matching tabs");
  for (const tab of resAfter.tabs) {
    assert.strictEqual(tab.origin, "https://docs.example.com");
  }
  const scriptedIds = mockAfter.getScriptedTabIds();
  assert.ok(!scriptedIds.includes(60), "incognito tab must never be scripted");
  assert.ok(!scriptedIds.includes(90), "discarded tab must never be scripted");
  console.log("PASS: testSC3Search300TabsOnlyAfterExplicitGrant");
}

async function testSC3RevokeDuringNavigationZeroFurtherExtraction() {
  let getCalls = 0;
  let bgRef = null;
  const mock = createMockChrome({
    config: {
      grantedOrigins: ["https://portal.example.com"],
      openOrigins: ["https://portal.example.com"]
    },
    hostPermissions: ["https://agent.example.test/*", "https://portal.example.com/*"],
    tabs: [{ id: 1, windowId: 1, url: "https://docs.example.com/home", title: "Home", incognito: false }],
    onTabGet: async (tab) => {
      getCalls++;
      if (getCalls === 1) {
        // Still loading on tick 1; owner revokes origin mid-navigation!
        tab.status = "loading";
        await bgRef.handleRevokeOrigin("https://portal.example.com");
      } else {
        // Tab finishes loading on tick 2, AFTER revocation!
        tab.status = "complete";
        tab.url = tab.pendingUrl;
        tab.pendingUrl = "";
        tab.title = "Secret Report";
        tab.mockText = "MUST_NEVER_BE_EXTRACTED";
      }
    }
  });
  bgRef = loadBackgroundWithMock(mock);
  const cfg = await bgRef.loadConfig();
  const payload = await bgRef.fulfillBrowserRequest(cfg, {
    id: "req-nav-revoke",
    query: "open report",
    open_url: "https://portal.example.com/report",
    target_origin: "https://portal.example.com",
    deadline_ms: 2000,
    generation: 2
  });
  assert.strictEqual(payload, null, "revoked navigation must return null (nothing posted to server)");
  assert.strictEqual(mock.getExecuteScriptCalls(), 0, "zero extraction allowed after mid-navigation revocation");
  console.log("PASS: testSC3RevokeDuringNavigationZeroFurtherExtraction");
}

async function testSC3RedirectDuringNavigationHaltsWithoutSwitchingTarget() {
  let getCalls = 0;
  const mock = createMockChrome({
    config: {
      grantedOrigins: ["https://portal.example.com"],
      openOrigins: ["https://portal.example.com"]
    },
    hostPermissions: ["https://agent.example.test/*", "https://portal.example.com/*"],
    tabs: [{ id: 1, windowId: 1, url: "https://portal.example.com/home", title: "Home", incognito: false }],
    onTabGet: async (tab) => {
      getCalls++;
      if (getCalls >= 1) {
        tab.status = "complete";
        tab.pendingUrl = "";
        tab.url = "https://other-account.example.net/hijack";
        tab.title = "Other Account";
        tab.mockText = "OTHER_ACCOUNT_SECRET";
      }
    }
  });
  const bg = loadBackgroundWithMock(mock);
  const cfg = await bg.loadConfig();
  const payload = await bg.fulfillBrowserRequest(cfg, {
    id: "req-nav-redirect",
    query: "open report",
    open_url: "https://portal.example.com/report",
    target_origin: "https://portal.example.com",
    deadline_ms: 1000,
    generation: 3
  });
  assert.strictEqual(mock.getExecuteScriptCalls(), 0, "cross-origin redirect must never be extracted");
  assert.strictEqual(payload.tabs.length, 0);
  assert.ok(payload.error.includes("redirected"), `expected redirect halt error, got: ${payload.error}`);
  console.log("PASS: testSC3RedirectDuringNavigationHaltsWithoutSwitchingTarget");
}

async function testFR3HandbackLoginMFACAPTCHAZeroTextExtracted() {
  const cases = [
    {
      name: "login_password_form",
      url: "https://app.example.com/dashboard",
      title: "Dashboard",
      mockHandbackReason: "login",
      want: "login"
    },
    {
      name: "captcha_widget",
      url: "https://app.example.com/docs",
      title: "Docs",
      mockHandbackReason: "captcha",
      want: "captcha"
    },
    {
      name: "mfa_text",
      url: "https://app.example.com/verify",
      title: "Two-Factor Authentication",
      mockText: "Enter the 6-digit code from your authenticator app",
      want: "mfa"
    }
  ];

  for (const tc of cases) {
    const mock = createMockChrome({
      config: { grantedOrigins: ["https://app.example.com"], openOrigins: [] },
      hostPermissions: ["https://agent.example.test/*", "https://app.example.com/*"],
      tabs: [
        {
          id: 7,
          windowId: 1,
          url: tc.url,
          title: tc.title,
          incognito: false,
          discarded: false,
          mockText: tc.mockText || "Sensitive form text",
          mockHandbackReason: tc.mockHandbackReason || ""
        }
      ]
    });
    const bg = loadBackgroundWithMock(mock);
    const cfg = await bg.loadConfig();
    const payload = await bg.fulfillBrowserRequest(cfg, {
      id: `req-${tc.name}`,
      query: tc.title,
      max_tabs: 3,
      generation: 4
    });
    assert.strictEqual(payload.handback_reason, tc.want, `${tc.name}: expected handback ${tc.want}, got ${payload.handback_reason}`);
    assert.strictEqual(payload.tabs.length, 0, `${tc.name}: must extract zero tabs on handback`);
    assert.strictEqual(payload.generation, 4);
  }
  console.log("PASS: testFR3HandbackLoginMFACAPTCHAZeroTextExtracted");
}

async function testImmediateStopHaltsInFlightExtraction() {
  let bgRef = null;
  const mock = createMockChrome({
    config: { grantedOrigins: ["https://docs.example.com"], openOrigins: [] },
    hostPermissions: ["https://agent.example.test/*", "https://docs.example.com/*"],
    tabs: [
      { id: 1, windowId: 1, url: "https://docs.example.com/a", title: "Release Note A", incognito: false },
      { id: 2, windowId: 1, url: "https://docs.example.com/b", title: "Release Note B", incognito: false }
    ],
    onExecuteScript: async (tab) => {
      // Owner presses Stop Immediately during extraction of first tab.
      await bgRef.handleStop("owner hit stop");
      return {
        ok: true,
        origin: "https://docs.example.com",
        url: tab.url,
        title: tab.title,
        text: "Should be discarded",
        handbackReason: ""
      };
    }
  });
  bgRef = loadBackgroundWithMock(mock);
  const cfg = await bgRef.loadConfig();
  const payload = await bgRef.fulfillBrowserRequest(cfg, {
    id: "req-stop",
    query: "Release Note",
    max_tabs: 3,
    generation: 5
  });
  assert.strictEqual(payload, null, "stopped request must discard extracted text and return null");
  assert.strictEqual(mock.getExecuteScriptCalls(), 1, "must not extract second tab after Stop");
  console.log("PASS: testImmediateStopHaltsInFlightExtraction");
}

async function testRuntimeMessageRejectsForeignOrMissingSender() {
  const mock = createMockChrome({
    runtimeId: "continuant-owned-ext-id",
    config: { connected: true, grantedOrigins: ["https://docs.example.com"], openOrigins: [] },
    hostPermissions: ["https://agent.example.test/*", "https://docs.example.com/*"]
  });
  const bg = loadBackgroundWithMock(mock);

  // Missing sender, empty sender, and foreign extension sender must all be rejected.
  for (const badSender of [null, undefined, {}, { id: "" }, { id: "malicious-foreign-ext" }]) {
    const res = await mock.dispatchRuntimeMessage({ type: "stop", reason: "spoofed" }, badSender);
    assert.strictEqual(res.ok, false, `expected rejection for sender ${JSON.stringify(badSender)}`);
    assert.ok(res.error.includes("Unauthorized"), `unexpected error: ${res.error}`);
    const cfg = await bg.loadConfig();
    assert.strictEqual(cfg.connected, true, "unauthorized sender must not mutate connection state");
  }

  // Message from own extension id succeeds.
  const okRes = await mock.dispatchRuntimeMessage(
    { type: "stop", reason: "owner stop" },
    { id: "continuant-owned-ext-id" }
  );
  assert.strictEqual(okRes.ok, true, `expected own-extension message to succeed, got ${JSON.stringify(okRes)}`);
  const cfgAfter = await bg.loadConfig();
  assert.strictEqual(cfgAfter.connected, false, "authorized stop should disconnect extension");
  console.log("PASS: testRuntimeMessageRejectsForeignOrMissingSender");
}

(async () => {
  await testSC3Search300TabsOnlyAfterExplicitGrant();
  await testSC3RevokeDuringNavigationZeroFurtherExtraction();
  await testSC3RedirectDuringNavigationHaltsWithoutSwitchingTarget();
  await testFR3HandbackLoginMFACAPTCHAZeroTextExtracted();
  await testImmediateStopHaltsInFlightExtraction();
  await testRuntimeMessageRejectsForeignOrMissingSender();
  console.log("ALL EXTENSION TESTS PASSED");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
