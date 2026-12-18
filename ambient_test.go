package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/khoipm06/continuant/policy"
)

func authorizeAmbientHub(t *testing.T, clock func() time.Time) *OwnerControlHub {
	t.Helper()
	hub := NewOwnerControlHub(clock)
	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-ambient",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
	}); err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	return hub
}

func TestAmbientFailClosedUntilOwnerControlsAndOptIn(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// Nil gate fails closed everywhere.
	cNil := NewAmbientCollector(AmbientConfig{Now: clock})
	defer cNil.Close()
	if err := cNil.SetEnabled(true); !errors.Is(err, ErrOwnerControlsUnauthorized) {
		t.Fatalf("SetEnabled with nil gate = %v, want ErrOwnerControlsUnauthorized", err)
	}
	if err := cNil.SetSourceOptIn(AmbientSourceApp, true); !errors.Is(err, ErrOwnerControlsUnauthorized) {
		t.Fatalf("SetSourceOptIn with nil gate = %v, want ErrOwnerControlsUnauthorized", err)
	}
	if err := cNil.Ingest(AmbientRawEvent{Source: AmbientSourceApp, AppName: "editor"}); !errors.Is(err, ErrOwnerControlsUnauthorized) {
		t.Fatalf("Ingest with nil gate = %v, want ErrOwnerControlsUnauthorized", err)
	}

	// Unauthorized hub fails closed.
	hub := NewOwnerControlHub(clock)
	c := NewAmbientCollector(AmbientConfig{ControlGate: hub, Now: clock})
	defer c.Close()
	enabled, sources, _ := c.Status()
	if enabled {
		t.Fatal("ambient collection must start disabled")
	}
	for _, s := range sources {
		if s.Enabled {
			t.Fatalf("source %q must start disabled", s.Source)
		}
	}
	if len(c.AdvertisedIntegrations()) != 0 {
		t.Fatalf("future integrations must start unadvertised, got %+v", c.AdvertisedIntegrations())
	}
	if err := c.SetEnabled(true); !errors.Is(err, ErrOwnerControlsUnauthorized) {
		t.Fatalf("SetEnabled before hub auth = %v, want ErrOwnerControlsUnauthorized", err)
	}

	// Authorize hub -> still disabled until explicitly opted in.
	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-1",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.Ingest(AmbientRawEvent{Source: AmbientSourceApp, AppName: "editor"}); !errors.Is(err, ErrAmbientDisabled) {
		t.Fatalf("Ingest before SetEnabled = %v, want ErrAmbientDisabled", err)
	}
	if err := c.SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	if err := c.Ingest(AmbientRawEvent{Source: AmbientSourceApp, AppName: "editor"}); !errors.Is(err, ErrAmbientSourceDisabled) {
		t.Fatalf("Ingest before source opt-in = %v, want ErrAmbientSourceDisabled", err)
	}
}

func TestAmbientSC9DisableCollectionProducesZeroNewEvents(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 5, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	hub := authorizeAmbientHub(t, clock)
	c := NewAmbientCollector(AmbientConfig{
		DeviceID:    "laptop-test",
		ControlGate: hub,
		Now:         clock,
	})
	defer c.Close()

	if err := c.SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	if err := c.SetSourceOptIn(AmbientSourceApp, true); err != nil {
		t.Fatal(err)
	}
	if err := c.SetSourceOptIn(AmbientSourceUsageDurations, true); err != nil {
		t.Fatal(err)
	}

	if err := c.Ingest(AmbientRawEvent{Source: AmbientSourceApp, AppName: "terminal"}); err != nil {
		t.Fatalf("ingest before disable: %v", err)
	}
	beforeCount := len(c.Snapshot().Buckets)
	if beforeCount != 1 {
		t.Fatalf("buckets before disable = %d, want 1", beforeCount)
	}

	// SC-9: Disable collection and verify ZERO new events are recorded.
	c.DisableAll("owner turned off ambient context")
	for _, ev := range []AmbientRawEvent{
		{Source: AmbientSourceApp, AppName: "ide"},
		{Source: AmbientSourceApp, AppName: "terminal"},
		{Source: AmbientSourceUsageDurations, AppName: "terminal", DurationSec: 120},
	} {
		if err := c.Ingest(ev); !errors.Is(err, ErrAmbientDisabled) {
			t.Fatalf("ingest after disable (%s) = %v, want ErrAmbientDisabled", ev.Source, err)
		}
	}
	snap := c.Snapshot()
	if len(snap.Buckets) != beforeCount || snap.Buckets[0].EventCount != 1 {
		t.Fatalf("events changed after disable: %+v", snap.Buckets)
	}
	if _, err := c.FlushBatch(); !errors.Is(err, ErrAmbientDisabled) {
		t.Fatalf("FlushBatch after disable = %v, want ErrAmbientDisabled", err)
	}

	// Re-enable, then verify Owner Stop immediately disables collection as well.
	if err := c.SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	hub.Stop("owner stop button")
	if err := c.Ingest(AmbientRawEvent{Source: AmbientSourceApp, AppName: "notes"}); !errors.Is(err, ErrOwnerStopped) {
		t.Fatalf("ingest after owner stop = %v, want ErrOwnerStopped", err)
	}
	enabled, _, _ := c.Status()
	if enabled {
		t.Fatal("ambient collector must disable itself on owner stop")
	}
}

func TestAmbientSC9SensitiveDataExcludedWithoutDistinctPermission(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 15, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	hub := authorizeAmbientHub(t, clock)
	c := NewAmbientCollector(AmbientConfig{
		DeviceID:    "laptop-sc9",
		ControlGate: hub,
		Now:         clock,
	})
	defer c.Close()

	if err := c.SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	for _, src := range []AmbientSource{
		AmbientSourceApp,
		AmbientSourceActiveWindow,
		AmbientSourceProject,
		AmbientSourceDocumentChanges,
		AmbientSourceUsageDurations,
	} {
		if err := c.SetSourceOptIn(src, true); err != nil {
			t.Fatal(err)
		}
	}

	lat, lon := 37.7749, -122.4194

	// 1. Browser titles stay absent without AmbientPermBrowserTitles!
	if err := c.Ingest(AmbientRawEvent{
		Source:       AmbientSourceActiveWindow,
		AppName:      "Google Chrome",
		WindowTitle:  "Confidential Merger Plan - Docs",
		BrowserTitle: "Confidential Merger Plan - Docs",
		URL:          "https://docs.example.com/merger",
	}); !errors.Is(err, ErrAmbientPermissionRequired) {
		t.Fatalf("browser active_window without distinct permission = %v, want ErrAmbientPermissionRequired", err)
	}
	// App/usage_durations on a browser may only record coarse "browser" category — NEVER page title or URL!
	if err := c.Ingest(AmbientRawEvent{
		Source:       AmbientSourceUsageDurations,
		AppName:      "Firefox",
		WindowTitle:  "Private Browser Tab Title Must Disappear",
		BrowserTitle: "Private Browser Tab Title Must Disappear",
		URL:          "https://mail.example.com/inbox/123",
		DurationSec:  60,
	}); err != nil {
		t.Fatalf("coarse browser duration failed: %v", err)
	}

	// 2. Sensitive locations stay absent without AmbientPermSensitiveLocations!
	locationEvents := []AmbientRawEvent{
		{Source: AmbientSourceActiveWindow, AppName: "Maps", WindowTitle: "Directions Home", Latitude: &lat, Longitude: &lon},
		{Source: AmbientSourceActiveWindow, AppName: "Notes", WindowTitle: "Meet at 123 Main Street"},
		{Source: AmbientSourceActiveWindow, AppName: "Notes", WindowTitle: "St Mary Hospital appointment"},
		{Source: AmbientSourceApp, AppName: "Google Maps", LocationLabel: "Home"},
		{Source: AmbientSourceActiveWindow, AppName: "Terminal", WindowTitle: "ssh 192.168.1.44"},
	}
	for i, ev := range locationEvents {
		if err := c.Ingest(ev); !errors.Is(err, ErrAmbientPermissionRequired) {
			t.Fatalf("location event %d = %v, want ErrAmbientPermissionRequired", i, err)
		}
	}

	// 3. Health data stays absent without AmbientPermHealthData!
	healthEvents := []AmbientRawEvent{
		{Source: AmbientSourceApp, AppName: "Apple Health"},
		{Source: AmbientSourceActiveWindow, AppName: "Notes", WindowTitle: "Heart rate 74 bpm and blood pressure log"},
		{Source: AmbientSourceUsageDurations, AppName: "Garmin Connect", DurationSec: 30, HealthMetric: "sleep_score=85"},
		{Source: AmbientSourceActiveWindow, AppName: "Reader", WindowTitle: "MyChart Lab Result PDF"},
	}
	for i, ev := range healthEvents {
		if err := c.Ingest(ev); !errors.Is(err, ErrAmbientPermissionRequired) {
			t.Fatalf("health event %d = %v, want ErrAmbientPermissionRequired", i, err)
		}
	}

	// 4. Financial data stays absent without AmbientPermFinancialData!
	financialEvents := []AmbientRawEvent{
		{Source: AmbientSourceApp, AppName: "Chase Banking"},
		{Source: AmbientSourceActiveWindow, AppName: "Calc", WindowTitle: "Checking account balance $14,500.00"},
		{Source: AmbientSourceUsageDurations, AppName: "Robinhood", DurationSec: 45, FinancialLabel: "portfolio"},
		{Source: AmbientSourceActiveWindow, AppName: "Notes", WindowTitle: "Card 4111-1111-1111-1111"},
		{Source: AmbientSourceActiveWindow, AppName: "Editor", WindowTitle: "2026 Tax Return Draft"},
	}
	for i, ev := range financialEvents {
		if err := c.Ingest(ev); !errors.Is(err, ErrAmbientPermissionRequired) {
			t.Fatalf("financial event %d = %v, want ErrAmbientPermissionRequired", i, err)
		}
	}

	// Serialize snapshot and assert ZERO leaked sensitive strings!
	rawJSON, err := json.Marshal(c.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	serialized := string(rawJSON)
	for _, forbidden := range []string{
		"Confidential Merger Plan",
		"Private Browser Tab Title",
		"mail.example.com",
		"37.7749",
		"123 Main Street",
		"Hospital",
		"Google Maps",
		"192.168.1.44",
		"Apple Health",
		"Heart rate",
		"Garmin",
		"MyChart",
		"Chase",
		"14,500",
		"Robinhood",
		"4111",
		"Tax Return",
	} {
		if strings.Contains(serialized, forbidden) {
			t.Fatalf("ambient snapshot leaked sensitive string %q:\n%s", forbidden, serialized)
		}
	}
	if !strings.Contains(serialized, `"app":"browser"`) {
		t.Fatalf("expected coarse browser duration bucket, got:\n%s", serialized)
	}

	// Grant ONLY AmbientPermBrowserTitles -> browser title now allowed (still without URL, secrets, or other sensitive classes).
	if err := c.SetSensitivePermission(AmbientPermBrowserTitles, true); err != nil {
		t.Fatal(err)
	}
	if err := c.Ingest(AmbientRawEvent{
		Source:       AmbientSourceActiveWindow,
		AppName:      "Chromium",
		BrowserTitle: "Go Documentation https://go.dev/doc?secret=abc",
		URL:          "https://go.dev/doc",
	}); !errors.Is(err, ErrAmbientForbiddenCollection) {
		t.Fatalf("browser title containing secret query = %v, want ErrAmbientForbiddenCollection", err)
	}
	if err := c.Ingest(AmbientRawEvent{
		Source:       AmbientSourceActiveWindow,
		AppName:      "Chromium",
		BrowserTitle: "Go Documentation https://go.dev/doc?tab=overview",
		URL:          "https://go.dev/doc",
	}); err != nil {
		t.Fatalf("browser title with explicit permission: %v", err)
	}
	withPermJSON, _ := json.Marshal(c.Snapshot())
	if !strings.Contains(string(withPermJSON), "Go Documentation") {
		t.Fatalf("expected minimized browser title with permission: %s", withPermJSON)
	}
	if strings.Contains(string(withPermJSON), "https://go.dev") {
		t.Fatalf("raw URL must still be stripped from minimized title: %s", withPermJSON)
	}

	// Revoking AmbientPermBrowserTitles immediately purges browser-title buckets!
	if err := c.RevokeSensitivePermission(AmbientPermBrowserTitles, "revoked browser titles"); err != nil {
		t.Fatal(err)
	}
	afterRevokeJSON, _ := json.Marshal(c.Snapshot())
	if strings.Contains(string(afterRevokeJSON), "Go Documentation") {
		t.Fatalf("browser title survived permission revocation: %s", afterRevokeJSON)
	}
}

func TestAmbientFR9ForbiddenCapturesNeverCollected(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 30, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	hub := authorizeAmbientHub(t, clock)
	c := NewAmbientCollector(AmbientConfig{ControlGate: hub, Now: clock})
	defer c.Close()

	_ = c.SetEnabled(true)
	for _, src := range []AmbientSource{
		AmbientSourceApp, AmbientSourceActiveWindow, AmbientSourceProject,
		AmbientSourceDocumentChanges, AmbientSourceUsageDurations,
	} {
		_ = c.SetSourceOptIn(src, true)
	}
	for _, perm := range []AmbientSensitivePermission{
		AmbientPermBrowserTitles, AmbientPermSensitiveLocations,
		AmbientPermHealthData, AmbientPermFinancialData,
	} {
		_ = c.SetSensitivePermission(perm, true)
	}

	forbidden := []AmbientRawEvent{
		{Source: AmbientSourceActiveWindow, Kind: AmbientKindKeylog, AppName: "editor", WindowTitle: "typed keys"},
		{Source: AmbientSourceActiveWindow, Kind: AmbientKindKeystroke, AppName: "editor", WindowTitle: "k"},
		{Source: AmbientSourceActiveWindow, Kind: AmbientKindScreenshot, AppName: "editor", WindowTitle: "frame"},
		{Source: AmbientSourceActiveWindow, Kind: AmbientKindScreenFrame, AppName: "editor", WindowTitle: "frame"},
		{Source: AmbientSourceActiveWindow, Kind: AmbientKindImplicitTab, AppName: "Chrome", BrowserTitle: "Tab"},
		{Source: AmbientSourceActiveWindow, Kind: AmbientKindTabScrape, AppName: "Chrome", BrowserTitle: "Tab"},
		{Source: AmbientSourceActiveWindow, Kind: AmbientKindHistory, AppName: "Chrome", BrowserTitle: "History"},
		{Source: AmbientSourceActiveWindow, Kind: AmbientKindCredential, AppName: "Vault", WindowTitle: "cred"},
		{Source: AmbientSourceActiveWindow, PrivateSession: true, AppName: "Chrome", BrowserTitle: "Incognito Page"},
		{Source: AmbientSourceApp, AppName: "1Password"},
		{Source: AmbientSourceApp, AppName: "Bitwarden"},
		{Source: AmbientSourceActiveWindow, AppName: "Terminal", WindowTitle: "export OPENAI_API_KEY=sk-1234567890abcdef123456"},
		{Source: AmbientSourceDocumentChanges, ProjectPath: "/home/u/repo", DocumentPath: "/home/u/repo/.env"},
		{Source: AmbientSourceDocumentChanges, ProjectPath: "/home/u/repo", DocumentPath: "/home/u/repo/secrets.txt"},
	}
	for i, ev := range forbidden {
		if err := c.Ingest(ev); !errors.Is(err, ErrAmbientForbiddenCollection) {
			t.Fatalf("forbidden case %d = %v, want ErrAmbientForbiddenCollection", i, err)
		}
	}
	if len(c.Snapshot().Buckets) != 0 {
		t.Fatalf("expected zero buckets from forbidden captures, got %+v", c.Snapshot().Buckets)
	}
}

func TestAmbientT020LocalMinimizationAndPerSourceRevocation(t *testing.T) {
	store := newTestPolicyStore(t)
	now := time.Date(2026, 12, 18, 9, 45, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	hub := authorizeAmbientHub(t, clock)
	c := NewAmbientCollector(AmbientConfig{
		DeviceID:    "laptop-min",
		Policy:      store,
		ControlGate: hub,
		Now:         clock,
	})
	defer c.Close()

	_ = c.SetEnabled(true)
	_ = c.SetSourceOptIn(AmbientSourceProject, true)
	_ = c.SetSourceOptIn(AmbientSourceDocumentChanges, true)
	_ = c.SetSourceOptIn(AmbientSourceUsageDurations, true)

	// Ingest multiple raw events within the same 15-min bucket -> locally aggregated & minimized!
	if err := c.Ingest(AmbientRawEvent{
		Timestamp:   now.Add(1 * time.Minute),
		Source:      AmbientSourceProject,
		ProjectPath: "/var/home/owner/workspace/continuant",
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.Ingest(AmbientRawEvent{
		Timestamp:    now.Add(2 * time.Minute),
		Source:       AmbientSourceDocumentChanges,
		ProjectPath:  "/var/home/owner/workspace/continuant",
		DocumentPath: "/var/home/owner/workspace/continuant/notes/plan.md",
		DocumentBody: "RAW_PRIVATE_DOCUMENT_BODY_MUST_NEVER_LEAVE_DEVICE",
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.Ingest(AmbientRawEvent{
		Timestamp:    now.Add(3 * time.Minute),
		Source:       AmbientSourceDocumentChanges,
		ProjectPath:  "/var/home/owner/workspace/continuant",
		DocumentPath: "/var/home/owner/workspace/continuant/ambient.go",
		DocumentBody: "RAW_SOURCE_CODE_MUST_NEVER_LEAVE_DEVICE",
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.Ingest(AmbientRawEvent{
		Timestamp:   now.Add(4 * time.Minute),
		Source:      AmbientSourceUsageDurations,
		AppName:     "GoLand",
		DurationSec: 120,
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.Ingest(AmbientRawEvent{
		Timestamp:   now.Add(6 * time.Minute),
		Source:      AmbientSourceUsageDurations,
		AppName:     "GoLand",
		DurationSec: 180,
	}); err != nil {
		t.Fatal(err)
	}

	snap := c.Snapshot()
	raw, _ := json.Marshal(snap)
	if strings.Contains(string(raw), "/var/home/owner") || strings.Contains(string(raw), "RAW_PRIVATE") || strings.Contains(string(raw), "RAW_SOURCE_CODE") {
		t.Fatalf("minimization leaked raw path or body: %s", raw)
	}

	var foundDoc, foundDur bool
	for _, b := range snap.Buckets {
		if b.Source == AmbientSourceDocumentChanges {
			foundDoc = true
			if b.Project != "continuant" || b.EventCount != 2 || b.FileExtensions[".md"] != 1 || b.FileExtensions[".go"] != 1 {
				t.Fatalf("unexpected minimized doc bucket: %+v", b)
			}
		}
		if b.Source == AmbientSourceUsageDurations {
			foundDur = true
			if b.App != "GoLand" || b.EventCount != 2 || b.DurationSec != 300 {
				t.Fatalf("unexpected aggregated duration bucket: %+v", b)
			}
		}
	}
	if !foundDoc || !foundDur {
		t.Fatalf("missing expected buckets in %+v", snap.Buckets)
	}

	// Record a policy action bound to document_changes source version 1, then revoke document_changes!
	_ = store.SetConnectionGeneration("ambient", 1)
	act := policy.Action{
		Operation:      "ambient_sync",
		Connection:     "ambient",
		Account:        "owner",
		Generation:     1,
		Target:         "document_changes",
		Payload:        "batch",
		SourceVersions: map[string]uint64{"ambient:document_changes": 1},
	}
	if err := store.GrantOwner("g-ambient-docs", act); err != nil {
		t.Fatal(err)
	}

	// Revoke ONLY document_changes -> purges document_changes buckets, invalidates policy source version, leaves project & durations intact!
	if err := c.RevokeSource(AmbientSourceDocumentChanges, "owner revoked document changes"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Proposal(act); !errors.Is(err, policy.ErrStale) {
		t.Fatalf("policy proposal after RevokeSource = %v, want policy.ErrStale", err)
	}
	if err := c.Ingest(AmbientRawEvent{
		Source:       AmbientSourceDocumentChanges,
		ProjectPath:  "/var/home/owner/workspace/continuant",
		DocumentPath: "/var/home/owner/workspace/continuant/new.md",
	}); !errors.Is(err, ErrAmbientSourceDisabled) {
		t.Fatalf("ingest after per-source revoke = %v, want ErrAmbientSourceDisabled", err)
	}

	after := c.Snapshot()
	for _, b := range after.Buckets {
		if b.Source == AmbientSourceDocumentChanges {
			t.Fatalf("revoked source bucket survived revocation: %+v", b)
		}
	}
	if len(after.Buckets) != 2 {
		t.Fatalf("expected project + usage_durations buckets to remain, got %d", len(after.Buckets))
	}
}

func TestAmbientFR9FutureIntegrationsUnadvertisedAndGated(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	hub := authorizeAmbientHub(t, clock)
	c := NewAmbientCollector(AmbientConfig{ControlGate: hub, Now: clock})
	defer c.Close()

	// All 8 integrations start unadvertised and disabled.
	if got := c.AdvertisedIntegrations(); len(got) != 0 {
		t.Fatalf("expected 0 advertised integrations by default, got %d", len(got))
	}
	for _, kind := range []FutureIntegrationKind{
		IntegrationMusic, IntegrationMaps, IntegrationSmartHome, IntegrationWearables,
		IntegrationSpending, IntegrationDevTools, IntegrationNAS, IntegrationCloudStorage,
	} {
		if err := c.EnableIntegration(kind, "conn-1", "acct-1", 1); !errors.Is(err, ErrIntegrationUnavailable) {
			t.Fatalf("enabling unverified %q = %v, want ErrIntegrationUnavailable", kind, err)
		}
	}

	// Verify maps, wearables, spending -> still require distinct sensitive permissions!
	for _, tc := range []struct {
		kind FutureIntegrationKind
		perm AmbientSensitivePermission
	}{
		{IntegrationMaps, AmbientPermSensitiveLocations},
		{IntegrationWearables, AmbientPermHealthData},
		{IntegrationSpending, AmbientPermFinancialData},
	} {
		if err := c.MarkIntegrationVerified(tc.kind); err != nil {
			t.Fatal(err)
		}
		if err := c.EnableIntegration(tc.kind, "conn-"+string(tc.kind), "acct-1", 1); !errors.Is(err, ErrAmbientPermissionRequired) {
			t.Fatalf("enable %s without %s = %v, want ErrAmbientPermissionRequired", tc.kind, tc.perm, err)
		}
		if err := c.SetSensitivePermission(tc.perm, true); err != nil {
			t.Fatal(err)
		}
		if err := c.EnableIntegration(tc.kind, "conn-"+string(tc.kind), "acct-1", 1); err != nil {
			t.Fatalf("enable %s with %s: %v", tc.kind, tc.perm, err)
		}
		// Revoking the sensitive permission immediately disables the integration.
		if err := c.RevokeSensitivePermission(tc.perm, "revoked"); err != nil {
			t.Fatal(err)
		}
		for _, st := range c.AdvertisedIntegrations() {
			if st.Kind == tc.kind && st.Enabled {
				t.Fatalf("integration %s remained enabled after revoking %s", tc.kind, tc.perm)
			}
		}
	}
}

func TestAmbientHTTPHandler(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 30, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	hub := NewOwnerControlHub(clock)
	c := NewAmbientCollector(AmbientConfig{DeviceID: "dev-http", ControlGate: hub, Now: clock})
	defer c.Close()
	h := c.Handler()

	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// Enabling collection before owner controls authorized fails closed with 403.
	if w := doReq(http.MethodPost, "/api/ambient/collection", `{"enabled":true}`); w.Code != http.StatusForbidden {
		t.Fatalf("enable before owner auth = %d %s, want 403", w.Code, w.Body.String())
	}

	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID: "owner-1", ControlID: "ctrl-http",
		ActivityVisible: true, StopArmed: true, HandbackReady: true,
	}); err != nil {
		t.Fatal(err)
	}

	if w := doReq(http.MethodPost, "/api/ambient/collection", `{"enabled":true}`); w.Code != http.StatusOK {
		t.Fatalf("enable collection = %d %s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodPost, "/api/ambient/sources", `{"source":"app","enabled":true}`); w.Code != http.StatusOK {
		t.Fatalf("opt-in app = %d %s", w.Code, w.Body.String())
	}
	if err := c.Ingest(AmbientRawEvent{Source: AmbientSourceApp, AppName: "editor"}); err != nil {
		t.Fatal(err)
	}
	if w := doReq(http.MethodGet, "/api/ambient/status", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"enabled":true`) {
		t.Fatalf("status = %d %s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodPost, "/api/ambient/flush", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"editor"`) {
		t.Fatalf("flush = %d %s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodPost, "/api/ambient/collection", `{"enabled":false,"reason":"done"}`); w.Code != http.StatusOK {
		t.Fatalf("disable = %d %s", w.Code, w.Body.String())
	}
}

// Regression for P1 #13: an ambient event matching multiple sensitive classes (e.g., financial_data
// AND browser_titles) MUST track all matched classes and be purged if ANY matched class is revoked.
func TestAmbientMultiClassSensitiveRevocationPurgesBucket(t *testing.T) {
	now := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	hub := authorizeAmbientHub(t, clock)

	c := NewAmbientCollector(AmbientConfig{
		DeviceID:    "laptop-multiclass",
		ControlGate: hub,
		Now:         clock,
	})
	defer c.Close()

	if err := c.SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	if err := c.SetSourceOptIn(AmbientSourceActiveWindow, true); err != nil {
		t.Fatal(err)
	}
	if err := c.SetSensitivePermission(AmbientPermBrowserTitles, true); err != nil {
		t.Fatal(err)
	}
	if err := c.SetSensitivePermission(AmbientPermFinancialData, true); err != nil {
		t.Fatal(err)
	}

	multiEv := AmbientRawEvent{
		Source:         AmbientSourceActiveWindow,
		AppName:        "Google Chrome",
		IsBrowser:      true,
		BrowserTitle:   "Chase Checking Account Balance $14,500",
		URL:            "https://banking.example.com/checking",
		FinancialLabel: "checking",
	}
	if err := c.Ingest(multiEv); err != nil {
		t.Fatalf("Ingest multi-class event: %v", err)
	}
	snap := c.Snapshot()
	if len(snap.Buckets) != 1 {
		t.Fatalf("expected 1 bucket, got %+v", snap.Buckets)
	}
	classes := snap.Buckets[0].allSensitiveClasses()
	if len(classes) != 2 || classes[0] != AmbientPermBrowserTitles || classes[1] != AmbientPermFinancialData {
		t.Fatalf("expected both browser_titles and financial_data tracked, got %+v", classes)
	}

	// Revoke ONLY financial_data while leaving browser_titles enabled -> bucket MUST be purged!
	if err := c.RevokeSensitivePermission(AmbientPermFinancialData, "revoke financial only"); err != nil {
		t.Fatal(err)
	}
	if got := c.Snapshot(); len(got.Buckets) != 0 {
		t.Fatalf("multi-class bucket survived financial_data revocation: %+v", got.Buckets)
	}
	if flushed, err := c.FlushBatch(); err != nil || len(flushed.Buckets) != 0 {
		t.Fatalf("multi-class bucket survived FlushBatch after financial_data revocation: %+v err=%v", flushed.Buckets, err)
	}

	// Re-grant financial_data, ingest again, then revoke ONLY browser_titles -> bucket MUST be purged!
	if err := c.SetSensitivePermission(AmbientPermFinancialData, true); err != nil {
		t.Fatal(err)
	}
	if err := c.Ingest(multiEv); err != nil {
		t.Fatalf("re-ingest multi-class event: %v", err)
	}
	if got := c.Snapshot(); len(got.Buckets) != 1 {
		t.Fatalf("expected 1 bucket after re-ingest, got %+v", got.Buckets)
	}
	if err := c.RevokeSensitivePermission(AmbientPermBrowserTitles, "revoke browser titles only"); err != nil {
		t.Fatal(err)
	}
	if got := c.Snapshot(); len(got.Buckets) != 0 {
		t.Fatalf("multi-class bucket survived browser_titles revocation: %+v", got.Buckets)
	}
}
