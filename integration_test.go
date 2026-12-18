package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/khoipm06/continuant/policy"
)

// helper to register and sign in with a real ES256 WebAuthn passkey on Server.
func integrationLoginPasskey(t *testing.T, h http.Handler, origin, rpID string) ([]*http.Cookie, string) {
	t.Helper()

	optRec := testReqWithOrigin(t, h, http.MethodPost, "/api/auth/passkey/register/options", origin, testOwnerToken, nil, "", map[string]string{"label": "Integration Key"})
	if optRec.Code != http.StatusOK {
		t.Fatalf("passkey register options = %d %s", optRec.Code, optRec.Body.String())
	}
	var regOpts struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(optRec.Body.Bytes(), &regOpts); err != nil || regOpts.Challenge == "" {
		t.Fatalf("parse regOpts: %v (%s)", err, optRec.Body.String())
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	credID := []byte("cred-integration-es256-01")
	credIDB64 := base64.RawURLEncoding.EncodeToString(credID)
	attObj := testBuildAttestationObject(rpID, pkFlagUserPresent|pkFlagUserVerified|pkFlagAttestedCredData, 1, credID, testBuildCOSEES256(&priv.PublicKey))
	clientDataReg, _ := json.Marshal(map[string]any{
		"type":      "webauthn.create",
		"challenge": regOpts.Challenge,
		"origin":    origin,
	})
	finRec := testReqWithOrigin(t, h, http.MethodPost, "/api/auth/passkey/register/finish", origin, testOwnerToken, nil, "", map[string]any{
		"id":                credIDB64,
		"label":             "Integration Key",
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientDataReg),
		"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
	})
	if finRec.Code != http.StatusCreated {
		t.Fatalf("passkey register finish = %d %s", finRec.Code, finRec.Body.String())
	}

	loginOptRec := testReqWithOrigin(t, h, http.MethodPost, "/api/auth/passkey/login/options", origin, "", nil, "", nil)
	if loginOptRec.Code != http.StatusOK {
		t.Fatalf("passkey login options = %d %s", loginOptRec.Code, loginOptRec.Body.String())
	}
	var loginOpts struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(loginOptRec.Body.Bytes(), &loginOpts); err != nil || loginOpts.Challenge == "" {
		t.Fatalf("parse loginOpts: %v (%s)", err, loginOptRec.Body.String())
	}
	authData := testBuildAssertionAuthData(rpID, pkFlagUserPresent|pkFlagUserVerified, 2)
	clientDataLogin, _ := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": loginOpts.Challenge,
		"origin":    origin,
	})
	sig := testSignES256(t, priv, authData, clientDataLogin)
	loginFinRec := testReqWithOrigin(t, h, http.MethodPost, "/api/auth/passkey/login/finish", origin, "", nil, "", map[string]any{
		"id":                credIDB64,
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientDataLogin),
		"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
		"signature":         base64.RawURLEncoding.EncodeToString(sig),
	})
	if loginFinRec.Code != http.StatusOK {
		t.Fatalf("passkey login finish = %d %s", loginFinRec.Code, loginFinRec.Body.String())
	}
	cookies := loginFinRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatalf("expected session cookie from passkey login")
	}
	var loginResp struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(loginFinRec.Body.Bytes(), &loginResp); err != nil || loginResp.CSRFToken == "" {
		t.Fatalf("expected csrf_token in login response: %s", loginFinRec.Body.String())
	}
	return cookies, loginResp.CSRFToken
}

func TestIntegrationPublicAssetsAndAuthBoundaries(t *testing.T) {
	dir := testPrivateDir(t)
	st, err := openStore(dir, nil)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer st.Close()

	srv, err := newServer(st, ServerConfig{
		OwnerToken:  testOwnerToken,
		DeviceToken: testDeviceToken,
		RPID:        "agent.example.test",
		RPOrigins:   []string{"https://agent.example.test"},
	})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	defer srv.Close()
	h := srv.Handler()

	// 1. Public PWA assets are served cleanly WITHOUT auth.
	for _, asset := range []struct {
		path string
		ct   string
	}{
		{"/manifest.webmanifest", "application/manifest+json"},
		{"/sw.js", "application/javascript"},
		{"/web/icon.svg", "image/svg+xml"},
		{"/web/icon-maskable.svg", "image/svg+xml"},
		{"/web/icon-192.png", "image/png"},
		{"/web/icon-512.png", "image/png"},
	} {
		rec := testJSONReq(t, h, http.MethodGet, asset.path, "", nil)
		if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
			t.Fatalf("GET %s = %d len=%d, want 200 non-empty", asset.path, rec.Code, rec.Body.Len())
		}
		if !strings.Contains(rec.Header().Get("Content-Type"), asset.ct) {
			t.Fatalf("GET %s Content-Type = %q, want %q", asset.path, rec.Header().Get("Content-Type"), asset.ct)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("GET %s missing nosniff header", asset.path)
		}
	}
	if rec := testJSONReq(t, h, http.MethodGet, "/web/nonexistent.png", "", nil); rec.Code != http.StatusNotFound || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET /web/nonexistent.png = %d cc=%q, want 404 no-store", rec.Code, rec.Header().Get("Cache-Control"))
	}

	// 2. Every mounted owner API enforces 401 + Cache-Control: no-store for unauthenticated, wrong token, and device token.
	ownerEndpoints := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/media/state"},
		{http.MethodPost, "/api/media/sessions"},
		{http.MethodGet, "/api/push/config"},
		{http.MethodPost, "/api/push/subscriptions"},
		{http.MethodGet, "/api/controls/state"},
		{http.MethodPost, "/api/controls/stop"},
		{http.MethodGet, "/api/skills?workspace=personal"},
		{http.MethodGet, "/api/skills/discover?workspace=personal"},
		{http.MethodGet, "/api/connectors/capabilities"},
		{http.MethodGet, "/api/connectors/google/connections"},
		{http.MethodGet, "/api/connectors/social/platforms"},
		{http.MethodPost, "/api/research/query"},
		{http.MethodGet, "/api/research/interests?workspace=personal"},
		{http.MethodGet, "/api/desktop/activity"},
		{http.MethodPost, "/api/desktop/stop"},
		{http.MethodGet, "/api/browser-sessions/activity"},
		{http.MethodPost, "/api/browser-sessions/stop"},
		{http.MethodGet, "/api/ambient/status"},
		{http.MethodPost, "/api/ambient/collection"},
		{http.MethodGet, "/api/initiative/attention"},
		{http.MethodGet, "/api/initiative/schedules"},
		{http.MethodGet, "/api/initiative/digests"},
		{http.MethodGet, "/api/memory?workspace=personal"},
	}
	for _, ep := range ownerEndpoints {
		for _, tok := range []string{"", "wrong-owner-token-0123456789abcdef", testDeviceToken} {
			rec := testJSONReq(t, h, ep.method, ep.path, tok, nil)
			if rec.Code != http.StatusUnauthorized || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("%s %s (tok=%q) = %d cc=%q, want 401 no-store", ep.method, ep.path, tok, rec.Code, rec.Header().Get("Cache-Control"))
			}
		}
	}

	// 3. Standalone connectors/research handlers remain fail-closed (401 + no-store) when invoked directly without auth.
	for _, tc := range []struct {
		name string
		h    http.Handler
		path string
	}{
		{"connectors", srv.connectors, "/api/connectors/capabilities"},
		{"research", srv.research, "/api/research/interests?workspace=personal"},
		{"media.WrapHandler", srv.media.WrapHandler(http.NotFoundHandler()), "/api/controls/state"},
	} {
		rec := testJSONReq(t, tc.h, http.MethodGet, tc.path, "", nil)
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("direct %s %s = %d cc=%q, want 401 no-store", tc.name, tc.path, rec.Code, rec.Header().Get("Cache-Control"))
		}
	}

	// 4. /api/device/ambient enforces device-only auth (rejects empty, owner token, wrong token, missing deviceToken, and revoked device connection).
	for _, tok := range []string{"", testOwnerToken, "wrong-device-token-0123456789abcdef"} {
		rec := testJSONReq(t, h, http.MethodPost, "/api/device/ambient", tok, map[string]any{"device_id": "d1"})
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("POST /api/device/ambient (tok=%q) = %d cc=%q, want 401 no-store", tok, rec.Code, rec.Header().Get("Cache-Control"))
		}
	}
	// With valid deviceToken while ambient receiver is disabled -> 409 fail-closed with revoke header.
	devFailClosed := testJSONReq(t, h, http.MethodPost, "/api/device/ambient", testDeviceToken, map[string]any{"device_id": "d1"})
	if devFailClosed.Code != http.StatusConflict || devFailClosed.Header().Get("X-Continuant-Ambient-Revoke") != "all" {
		t.Fatalf("POST /api/device/ambient disabled = %d hdr=%q, want 409 all", devFailClosed.Code, devFailClosed.Header().Get("X-Continuant-Ambient-Revoke"))
	}
	// Authorize controlHub & enable ambientReceiver -> valid device batch accepted (200).
	if _, err := srv.controlHub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner",
		ControlID:       "ctrl-dev-1",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
	}); err != nil {
		t.Fatalf("controlHub.Authorize: %v", err)
	}
	if err := srv.ambientReceiver.SetEnabled(true); err != nil {
		t.Fatalf("ambientReceiver.SetEnabled: %v", err)
	}
	devOK := testJSONReq(t, h, http.MethodPost, "/api/device/ambient", testDeviceToken, map[string]any{
		"device_id": "laptop-1",
		"buckets":   []map[string]any{},
	})
	if devOK.Code != http.StatusOK {
		t.Fatalf("POST /api/device/ambient enabled = %d %s, want 200", devOK.Code, devOK.Body.String())
	}

	// Revoke device connection -> /api/device/ambient MUST immediately reject with 401!
	if rev := testJSONReq(t, h, http.MethodPost, "/api/connections/device/revoke", testOwnerToken, nil); rev.Code != http.StatusOK {
		t.Fatalf("revoke device connection = %d %s", rev.Code, rev.Body.String())
	}
	devRevoked := testJSONReq(t, h, http.MethodPost, "/api/device/ambient", testDeviceToken, map[string]any{"device_id": "laptop-1"})
	if devRevoked.Code != http.StatusUnauthorized || devRevoked.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("POST /api/device/ambient after revoke = %d cc=%q, want 401 no-store", devRevoked.Code, devRevoked.Header().Get("Cache-Control"))
	}

	// Server with empty deviceToken rejects /api/device/ambient with 401.
	stNoDev, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stNoDev.Close()
	srvNoDev, err := newServer(stNoDev, ServerConfig{OwnerToken: testOwnerToken})
	if err != nil {
		t.Fatal(err)
	}
	defer srvNoDev.Close()
	if rec := testJSONReq(t, srvNoDev.Handler(), http.MethodPost, "/api/device/ambient", testDeviceToken, map[string]any{}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("empty deviceToken /api/device/ambient = %d, want 401", rec.Code)
	}
}

func TestIntegrationPasskeySessionCookieAndCSRFOnMountedAPIs(t *testing.T) {
	now := time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	st, err := openStore(testPrivateDir(t), clock)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := newServer(st, ServerConfig{
		OwnerToken:  testOwnerToken,
		DeviceToken: testDeviceToken,
		RPID:        "agent.example.test",
		RPOrigins:   []string{"https://agent.example.test"},
		Now:         clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := srv.Handler()

	const origin = "https://agent.example.test"
	cookies, csrf := integrationLoginPasskey(t, h, origin, "agent.example.test")

	// 1. Passkey cookie alone (NO Bearer token) succeeds on GET across ALL mounted owner APIs.
	getPaths := []string{
		"/api/media/state",
		"/api/push/config",
		"/api/controls/state",
		"/api/connectors/capabilities",
		"/api/connectors/google/connections",
		"/api/connectors/social/platforms",
		"/api/research/interests?workspace=personal",
		"/api/skills?workspace=personal",
		"/api/desktop/activity",
		"/api/browser-sessions/activity",
		"/api/ambient/status",
		"/api/initiative/attention",
		"/api/memory?workspace=personal",
	}
	for _, p := range getPaths {
		rec := testReqWithOrigin(t, h, http.MethodGet, p, origin, "", cookies, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("passkey GET %s = %d %s, want 200", p, rec.Code, rec.Body.String())
		}
	}

	// 2. Passkey cookie POST WITHOUT CSRF (or with wrong CSRF) MUST be rejected (401 + no-store).
	postTests := []struct {
		path string
		body any
		want int
	}{
		{
			path: "/api/media/sessions",
			body: map[string]any{"thread_id": "pk-1", "workspace": "personal", "device_label": "Phone"},
			want: http.StatusCreated,
		},
		{
			path: "/api/connectors/google/connections",
			body: map[string]any{"id": "g-pk", "workspace": "personal", "account_id": "acct-pk", "account_email": "owner@example.test", "services": []string{"gmail"}},
			want: http.StatusCreated,
		},
		{
			path: "/api/research/interests",
			body: map[string]any{
				"workspace": "personal",
				"topic":     "distributed systems",
				"provenance": map[string]any{
					"source_kind": "owner_explicit",
					"source_id":   "pk-note-1",
					"trust":       "owner",
				},
			},
			want: http.StatusCreated,
		},
		{
			path: "/api/skills/discover",
			body: map[string]any{
				"workspace":           "personal",
				"kind":                "api",
				"name":                "weather-api",
				"source":              "https://docs.example.test/weather",
				"description":         "Read-only forecast lookup",
				"declared_operations": []string{"doc.read"},
			},
			want: http.StatusCreated,
		},
		{
			path: "/api/initiative/attention",
			body: map[string]any{"available": true, "focus_mode": false},
			want: http.StatusOK,
		},
		{
			path: "/api/desktop/stop",
			body: map[string]any{"reason": "check"},
			want: http.StatusOK,
		},
		{
			path: "/api/browser-sessions/stop",
			body: map[string]any{"reason": "check"},
			want: http.StatusOK,
		},
		{
			path: "/api/ambient/collection",
			body: map[string]any{"enabled": false, "reason": "check"},
			want: http.StatusOK,
		},
	}

	for _, tc := range postTests {
		for _, badCSRF := range []string{"", "forged-csrf-token"} {
			rec := testReqWithOrigin(t, h, http.MethodPost, tc.path, origin, "", cookies, badCSRF, tc.body)
			if rec.Code != http.StatusUnauthorized || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("passkey POST %s (csrf=%q) = %d cc=%q, want 401 no-store", tc.path, badCSRF, rec.Code, rec.Header().Get("Cache-Control"))
			}
		}
		okRec := testReqWithOrigin(t, h, http.MethodPost, tc.path, origin, "", cookies, csrf, tc.body)
		if okRec.Code != tc.want {
			t.Fatalf("passkey+CSRF POST %s = %d %s, want %d", tc.path, okRec.Code, okRec.Body.String(), tc.want)
		}
	}
}

func TestIntegrationUnifiedEmergencyStopAndConnectionPropagation(t *testing.T) {
	setupActiveStack := func(t *testing.T) (*Server, *Store, string, string, string, string, string, *IsolatedOfficeDesktopDriver, chan struct{}) {
		t.Helper()
		st, err := openStore(testPrivateDir(t), nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })

		runStarted := make(chan struct{}, 1)
		runCancelled := make(chan struct{}, 1)
		srv, err := newServer(st, ServerConfig{
			OwnerToken:  testOwnerToken,
			DeviceToken: testDeviceToken,
			Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
				select {
				case runStarted <- struct{}{}:
				default:
				}
				<-ctx.Done()
				select {
				case runCancelled <- struct{}{}:
				default:
				}
				return Decision{}, ctx.Err()
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(srv.Close)
		srv.Start()
		h := srv.Handler()

		// 1. Start a live running goal.
		goalRec := testJSONReq(t, h, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
			"goal": "long-running review", "interval": 300,
		})
		if goalRec.Code != http.StatusCreated {
			t.Fatalf("create goal = %d %s", goalRec.Code, goalRec.Body.String())
		}
		var gv GoalView
		_ = json.Unmarshal(goalRec.Body.Bytes(), &gv)
		select {
		case <-runStarted:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for goal review to start")
		}

		// 2. Bind connection and start activity session.
		if rec := testJSONReq(t, h, http.MethodPost, "/api/connections/desktop/select", testOwnerToken, map[string]any{
			"account": "acct-desk-1", "label": "Office Desktop",
		}); rec.Code != http.StatusOK {
			t.Fatalf("select desktop conn = %d %s", rec.Code, rec.Body.String())
		}
		actRec := testJSONReq(t, h, http.MethodPost, "/api/activity/sessions", testOwnerToken, map[string]any{
			"kind": "desktop", "connection": "desktop", "account": "acct-desk-1",
			"generation": 1, "target_id": "desk-target-1", "target_label": "Office Desktop",
			"remote_input_allowed": false, "attach_control": true,
		})
		if actRec.Code != http.StatusCreated {
			t.Fatalf("create activity session = %d %s", actRec.Code, actRec.Body.String())
		}
		var actSess actSession
		_ = json.Unmarshal(actRec.Body.Bytes(), &actSess)

		// 3. Authorize OwnerControlHub, open active desktop session, active browser session, and enable ambient.
		if _, err := srv.controlHub.Authorize(OwnerControlAuthConfig{
			OwnerID:         "owner",
			ControlID:       "ctrl-stop-1",
			ActivityVisible: true,
			StopArmed:       true,
			HandbackReady:   true,
			SelectedTarget:  "desk-target-1",
		}); err != nil {
			t.Fatalf("Authorize controlHub: %v", err)
		}
		deskDriver := newTestClientDesktopDriver("desk-target-1", "Office Desktop")
		if _, err := srv.desktop.RegisterTarget(DesktopTargetRegistration{
			ConnectionID: "desktop",
			Profile:      ProfileClientGranted,
			AccountID:    "acct-desk-1",
			DisplayName:  "Office Desktop",
			TargetID:     "desk-target-1",
			Driver:       deskDriver,
		}); err != nil {
			t.Fatalf("RegisterTarget: %v", err)
		}
		if _, err := srv.desktop.GrantClientDesktop(DesktopGrantRequest{
			GrantID: "g-desk-1", ConnectionID: "desktop", AccountID: "acct-desk-1", TargetID: "desk-target-1", Revision: 1,
		}); err != nil {
			t.Fatalf("GrantClientDesktop: %v", err)
		}
		deskSess, err := srv.desktop.OpenSession(context.Background(), DesktopSessionRequest{
			Profile: ProfileClientGranted, ConnectionID: "desktop", AccountID: "acct-desk-1", TargetID: "desk-target-1",
			ExplicitTaskRequest: true, AllowInput: true, Revision: 1,
		})
		if err != nil {
			t.Fatalf("desktop OpenSession: %v", err)
		}

		// Register and open isolated server browser session.
		if _, err := srv.browserSessions.RegisterConnection(BrowserConnectionConfig{
			ConnectionID:   "browser",
			Profile:        ProfileServerIsolated,
			AccountID:      "srv-browser-1",
			DisplayName:    "Isolated Browser",
			TargetID:       "srv-browser-target",
			IsolatedRunner: &stubIsolatedRunner{},
		}); err != nil {
			t.Fatalf("RegisterConnection browser: %v", err)
		}
		brSess, err := srv.browserSessions.OpenSession(context.Background(), BrowserSessionRequest{
			Profile: ProfileServerIsolated, ConnectionID: "browser",
		})
		if err != nil {
			t.Fatalf("browser OpenSession: %v", err)
		}

		// Enable ambient collector + batch receiver.
		if err := srv.ambient.SetEnabled(true); err != nil {
			t.Fatalf("ambient.SetEnabled: %v", err)
		}
		if err := srv.ambientReceiver.SetEnabled(true); err != nil {
			t.Fatalf("ambientReceiver.SetEnabled: %v", err)
		}

		// Start a media session with live camera active.
		mediaRec := testJSONReq(t, h, http.MethodPost, "/api/media/sessions", testOwnerToken, map[string]any{
			"thread_id": "t-stop", "workspace": "personal",
		})
		if mediaRec.Code != http.StatusCreated {
			t.Fatalf("create media session = %d %s", mediaRec.Code, mediaRec.Body.String())
		}
		var ms mediaSessionRecord
		_ = json.Unmarshal(mediaRec.Body.Bytes(), &ms)
		if ev := testJSONReq(t, h, http.MethodPost, "/api/media/sessions/"+ms.ID+"/event", testOwnerToken, map[string]any{"type": "camera_start"}); ev.Code != http.StatusOK {
			t.Fatalf("camera_start = %d %s", ev.Code, ev.Body.String())
		}

		return srv, st, gv.ID, actSess.ID, deskSess.ID, brSess.ID, ms.ID, deskDriver, runCancelled
	}

	assertAllHalted := func(t *testing.T, srv *Server, st *Store, actID, deskID, brID, mediaID string, runCancelled chan struct{}) {
		t.Helper()
		select {
		case <-runCancelled:
		case <-time.After(3 * time.Second):
			t.Fatal("active goal review was not cancelled by emergency stop")
		}
		if _, paused := st.Settings(); !paused {
			t.Fatal("expected store globally paused after emergency stop")
		}
		if as, ok := srv.activity.GetSession(actID); !ok || as.State != actStateStopped {
			t.Fatalf("activity session = %+v ok=%v, want stopped", as, ok)
		}
		if hubState := srv.controlHub.State(); !hubState.Stopped || hubState.Authorized {
			t.Fatalf("controlHub state = %+v, want stopped & unauthorized", hubState)
		}
		if ds, ok := srv.desktop.Session(deskID); !ok || ds.State != DesktopStateStopped {
			t.Fatalf("desktop session = %+v ok=%v, want stopped", ds, ok)
		}
		if bs, ok := srv.browserSessions.Session(brID); !ok || bs.State != BrowserStateStopped {
			t.Fatalf("browser session = %+v ok=%v, want stopped", bs, ok)
		}
		if enabled, _, _ := srv.ambient.Status(); enabled {
			t.Fatal("ambient collector should be disabled after emergency stop")
		}
		ctrlRec := testJSONReq(t, srv.Handler(), http.MethodGet, "/api/controls/state", testOwnerToken, nil)
		var cs controlsStateResponse
		_ = json.Unmarshal(ctrlRec.Body.Bytes(), &cs)
		if !cs.EmergencyStopped || cs.Takeover.Active || cs.Takeover.Mode != "handback" {
			t.Fatalf("controls state after emergency stop = %+v", cs)
		}
		mRec := testJSONReq(t, srv.Handler(), http.MethodGet, "/api/media/state", testOwnerToken, nil)
		var mState struct {
			Sessions []mediaSessionRecord `json:"sessions"`
		}
		_ = json.Unmarshal(mRec.Body.Bytes(), &mState)
		foundMedia := false
		for _, s := range mState.Sessions {
			if s.ID == mediaID {
				foundMedia = true
				if s.Modalities.Camera != "closed" || s.Modalities.Screenshare != "closed" {
					t.Fatalf("media session tracks not closed after stop: %+v", s)
				}
			}
		}
		if !foundMedia {
			t.Fatalf("media session %s not found", mediaID)
		}
	}

	t.Run("via_activity_stop_all", func(t *testing.T) {
		srv, st, _, actID, deskID, brID, mediaID, _, runCancelled := setupActiveStack(t)
		rec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/activity/stop-all", testOwnerToken, map[string]any{"reason": "panic button"})
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/activity/stop-all = %d %s", rec.Code, rec.Body.String())
		}
		assertAllHalted(t, srv, st, actID, deskID, brID, mediaID, runCancelled)
	})

	t.Run("via_controls_stop", func(t *testing.T) {
		srv, st, _, actID, deskID, brID, mediaID, _, runCancelled := setupActiveStack(t)
		rec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/controls/stop", testOwnerToken, map[string]any{"reason": "controls panic"})
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/controls/stop = %d %s", rec.Code, rec.Body.String())
		}
		assertAllHalted(t, srv, st, actID, deskID, brID, mediaID, runCancelled)
	})

	t.Run("connection_replace_and_revoke_propagation", func(t *testing.T) {
		st, err := openStore(testPrivateDir(t), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		srv, err := newServer(st, ServerConfig{OwnerToken: testOwnerToken, DeviceToken: testDeviceToken})
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		h := srv.Handler()

		// Register connection in store/actions, controls, desktop, and browserSessions.
		if rec := testJSONReq(t, h, http.MethodPost, "/api/connections/workspace-conn/select", testOwnerToken, map[string]any{
			"account": "acct-A", "label": "Work",
		}); rec.Code != http.StatusOK {
			t.Fatalf("select conn = %d %s", rec.Code, rec.Body.String())
		}
		regCtrl := testJSONReq(t, h, http.MethodPost, "/api/controls/connections/register", testOwnerToken, map[string]any{
			"connection_id": "workspace-conn", "provider_account": "acct-A", "label": "Work", "kind": "device",
		})
		if regCtrl.Code != http.StatusCreated {
			t.Fatalf("register control target = %d %s", regCtrl.Code, regCtrl.Body.String())
		}
		var ctrlTgt controlTarget
		_ = json.Unmarshal(regCtrl.Body.Bytes(), &ctrlTgt)

		if _, err := srv.controlHub.Authorize(OwnerControlAuthConfig{
			OwnerID: "owner", ControlID: "ctrl-prop", ActivityVisible: true, StopArmed: true, HandbackReady: true, SelectedTarget: "tgt-A",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := srv.desktop.RegisterTarget(DesktopTargetRegistration{
			ConnectionID: "workspace-conn", Profile: ProfileClientGranted, AccountID: "acct-A", DisplayName: "Work", TargetID: "tgt-A",
			Driver: newTestClientDesktopDriver("tgt-A", "Work"),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := srv.desktop.GrantClientDesktop(DesktopGrantRequest{
			GrantID: "g-wc", ConnectionID: "workspace-conn", AccountID: "acct-A", TargetID: "tgt-A", Revision: 1,
		}); err != nil {
			t.Fatal(err)
		}
		ds, err := srv.desktop.OpenSession(context.Background(), DesktopSessionRequest{
			Profile: ProfileClientGranted, ConnectionID: "workspace-conn", AccountID: "acct-A", TargetID: "tgt-A",
			ExplicitTaskRequest: true, AllowInput: true, Revision: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := srv.browserSessions.RegisterConnection(BrowserConnectionConfig{
			ConnectionID: "workspace-conn", Profile: ProfileServerIsolated, AccountID: "acct-A", DisplayName: "Work", TargetID: "tgt-A",
			IsolatedRunner: &stubIsolatedRunner{},
		}); err != nil {
			t.Fatal(err)
		}
		bs, err := srv.browserSessions.OpenSession(context.Background(), BrowserSessionRequest{
			Profile: ProfileServerIsolated, ConnectionID: "workspace-conn",
		})
		if err != nil {
			t.Fatal(err)
		}

		// Replace connection via /api/connections/workspace-conn/replace.
		repRec := testJSONReq(t, h, http.MethodPost, "/api/connections/workspace-conn/replace", testOwnerToken, map[string]any{
			"account": "acct-B", "label": "Work", "target_id": "tgt-B",
		})
		if repRec.Code != http.StatusOK {
			t.Fatalf("replace connection = %d %s", repRec.Code, repRec.Body.String())
		}
		if dAfter, ok := srv.desktop.Session(ds.ID); !ok || dAfter.State != DesktopStateTargetReplaced || !dAfter.RequiresReselection {
			t.Fatalf("desktop session after replace = %+v", dAfter)
		}
		if bAfter, ok := srv.browserSessions.Session(bs.ID); !ok || bAfter.State != BrowserStateTargetReplaced || !bAfter.RequiresReselection {
			t.Fatalf("browser session after replace = %+v", bAfter)
		}
		if srv.controlHub.State().SelectedTarget != "" {
			t.Fatalf("expected controlHub target selection cleared after replace, got %q", srv.controlHub.State().SelectedTarget)
		}

		// Revoke via /api/controls/connections/{id}/revoke -> must propagate back to store, actions, and browserSessions!
		regCtrl2 := testJSONReq(t, h, http.MethodPost, "/api/controls/connections/register", testOwnerToken, map[string]any{
			"connection_id": "browser-rev", "provider_account": "acct-br", "label": "Browser", "kind": "browser",
		})
		if regCtrl2.Code != http.StatusCreated {
			t.Fatalf("register browser-rev target = %d %s", regCtrl2.Code, regCtrl2.Body.String())
		}
		if _, err := srv.browserSessions.RegisterConnection(BrowserConnectionConfig{
			ConnectionID: "browser-rev", Profile: ProfileServerIsolated, AccountID: "acct-br", DisplayName: "Browser", TargetID: "br-tgt-1",
			IsolatedRunner: &stubIsolatedRunner{},
		}); err != nil {
			t.Fatal(err)
		}
		bs2, err := srv.browserSessions.OpenSession(context.Background(), BrowserSessionRequest{
			Profile: ProfileServerIsolated, ConnectionID: "browser-rev",
		})
		if err != nil {
			t.Fatal(err)
		}
		revCtrl := testJSONReq(t, h, http.MethodPost, "/api/controls/connections/browser-rev/revoke", testOwnerToken, nil)
		if revCtrl.Code != http.StatusOK {
			t.Fatalf("controls revoke = %d %s", revCtrl.Code, revCtrl.Body.String())
		}
		if !st.IsConnectionRevoked("browser-rev") {
			t.Fatal("expected store connection browser-rev revoked via OnRevokeSession")
		}
		if b2After, ok := srv.browserSessions.Session(bs2.ID); !ok || b2After.State != BrowserStateRevoked {
			t.Fatalf("browser session after controls revoke = %+v", b2After)
		}
	})
}

func TestIntegrationMemoryPolicySyncAndInitiativeSchedulerPush(t *testing.T) {
	var clkMu sync.Mutex
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clkMu.Lock()
		now = now.Add(d)
		clkMu.Unlock()
	}

	st, err := openStore(testPrivateDir(t), clock)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var dispatched atomic.Int32
	srv, err := newServer(st, ServerConfig{
		OwnerToken: testOwnerToken,
		Now:        clock,
		ActionDispatcher: func(ctx context.Context, intentID string, action policy.Action) (string, error) {
			dispatched.Add(1)
			return "dispatched", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := srv.Handler()

	// 1. Memory policy-store sync: Forget reflects into actions.json / policy.Store and blocks stale execution (409).
	createRec := testJSONReq(t, h, http.MethodPost, "/api/memory", testOwnerToken, map[string]any{
		"workspace": "work",
		"text":      "Send quarterly partner update by Friday",
		"source":    "email:sync-int-1",
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create memory = %d %s", createRec.Code, createRec.Body.String())
	}
	var entry memoryEntry
	_ = json.Unmarshal(createRec.Body.Bytes(), &entry)

	snapRec := testJSONReq(t, h, http.MethodPost, "/api/memory/snapshot", testOwnerToken, map[string]any{
		"workspace": "work",
		"entry_ids": []string{entry.ID},
	})
	if snapRec.Code != http.StatusOK {
		t.Fatalf("snapshot memory = %d %s", snapRec.Code, snapRec.Body.String())
	}
	var snap MemorySourceSnapshot
	_ = json.Unmarshal(snapRec.Body.Bytes(), &snap)

	if rec := testJSONReq(t, h, http.MethodPost, "/api/connections/mail/select", testOwnerToken, map[string]any{
		"account": "acct-mail-1", "label": "Mail", "device": "server", "origin": "https://mail.example.test",
	}); rec.Code != http.StatusOK {
		t.Fatalf("select mail conn = %d %s", rec.Code, rec.Body.String())
	}
	act := policy.Action{
		Workspace:      "work",
		Revision:       1,
		Operation:      "send",
		Connection:     "mail",
		Account:        "acct-mail-1",
		Generation:     1,
		Device:         "server",
		Origin:         "https://mail.example.test",
		Target:         "partner@example.test",
		Recipient:      "partner@example.test",
		Payload:        "Quarterly update",
		Classification: "external",
		Owner:          "owner",
		Effect:         true,
		SourceVersions: snap.SourceVersions,
	}
	propRec := testJSONReq(t, h, http.MethodPost, "/api/actions/propose", testOwnerToken, act)
	if propRec.Code != http.StatusOK {
		t.Fatalf("propose action = %d %s", propRec.Code, propRec.Body.String())
	}
	var propResp struct {
		Digest string `json:"digest"`
	}
	_ = json.Unmarshal(propRec.Body.Bytes(), &propResp)
	if appRec := testJSONReq(t, h, http.MethodPost, "/api/actions/approve", testOwnerToken, map[string]any{
		"digest": propResp.Digest, "ttl_seconds": 3600,
	}); appRec.Code != http.StatusOK {
		t.Fatalf("approve action = %d %s", appRec.Code, appRec.Body.String())
	}

	// Forget the memory source -> must advance source version in s.actions (actions.json) and block execution!
	if fg := testJSONReq(t, h, http.MethodPost, "/api/memory/sources/forget", testOwnerToken, map[string]any{
		"workspace": "work", "source": "email:sync-int-1",
	}); fg.Code != http.StatusOK {
		t.Fatalf("forget source = %d %s", fg.Code, fg.Body.String())
	}
	execRec := testJSONReq(t, h, http.MethodPost, "/api/actions/execute", testOwnerToken, map[string]any{
		"intent_id": "intent-stale-after-forget",
		"action":    act,
	})
	if execRec.Code != http.StatusConflict || dispatched.Load() != 0 {
		t.Fatalf("execute after memory forget = %d %s dispatched=%d, want 409 & 0", execRec.Code, execRec.Body.String(), dispatched.Load())
	}

	// 2. Initiative schedulerLoop tick -> lock-screen-safe Web Push queue (zero external sends) + global pause skip.
	uaPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authSecret := make([]byte, 16)
	_, _ = rand.Read(authSecret)
	subRec := testJSONReq(t, h, http.MethodPost, "/api/push/subscriptions", testOwnerToken, map[string]any{
		"endpoint":     "https://push.example.invalid/sub/owner-phone",
		"device_label": "Owner Phone",
		"keys": map[string]string{
			"p256dh": base64.RawURLEncoding.EncodeToString(uaPriv.PublicKey().Bytes()),
			"auth":   base64.RawURLEncoding.EncodeToString(authSecret),
		},
	})
	if subRec.Code != http.StatusCreated {
		t.Fatalf("register push subscription = %d %s", subRec.Code, subRec.Body.String())
	}

	// Pause globally BEFORE starting server and setting up a due digest schedule.
	if rec := testJSONReq(t, h, http.MethodPost, "/api/settings", testOwnerToken, map[string]any{"paused": true}); rec.Code != http.StatusOK {
		t.Fatalf("pause globally = %d %s", rec.Code, rec.Body.String())
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/initiative/attention", testOwnerToken, map[string]any{
		"available":                true,
		"focus_mode":               false,
		"lock_screen_show_private": false,
	}); rec.Code != http.StatusOK {
		t.Fatalf("set attention = %d %s", rec.Code, rec.Body.String())
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/initiative/events", testOwnerToken, map[string]any{
		"event_id":  "evt-sched-1",
		"workspace": "work",
		"source":    "email:sched-1",
		"subject":   "Confidential Audit Report",
		"text":      "I will finish the SECRET_AUDIT_MEMO by 2026-12-20.",
		"urgency":   "normal",
	}); rec.Code != http.StatusCreated {
		t.Fatalf("ingest initiative event = %d %s", rec.Code, rec.Body.String())
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/initiative/schedules", testOwnerToken, map[string]any{
		"id":          "sched-morning",
		"workspace":   "work",
		"name":        "Morning digest",
		"kind":        "fixed",
		"digest_kind": "morning",
		"hour":        9,
		"minute":      0,
		"timezone":    "UTC",
		"enabled":     true,
	}); rec.Code != http.StatusCreated {
		t.Fatalf("upsert schedule = %d %s", rec.Code, rec.Body.String())
	}

	srv.Start()
	// While globally paused, schedulerLoop MUST skip initiative ticks (zero digests delivered, zero pushes queued).
	time.Sleep(120 * time.Millisecond)
	pushCfgPaused := testJSONReq(t, h, http.MethodGet, "/api/push/config", testOwnerToken, nil)
	var cfgPaused pushConfigResponse
	_ = json.Unmarshal(pushCfgPaused.Body.Bytes(), &cfgPaused)
	if len(cfgPaused.Recent) != 0 {
		t.Fatalf("expected 0 push deliveries while globally paused, got %+v", cfgPaused.Recent)
	}

	// Resume globally -> schedulerLoop wakes, ticks initiative, and queues lock-screen-safe Web Push locally!
	advance(time.Minute)
	if rec := testJSONReq(t, h, http.MethodPost, "/api/settings", testOwnerToken, map[string]any{"paused": false}); rec.Code != http.StatusOK {
		t.Fatalf("resume globally = %d %s", rec.Code, rec.Body.String())
	}

	deadline := time.Now().Add(3 * time.Second)
	var cfgAfter pushConfigResponse
	var digests []ProactiveDigest
	for time.Now().Before(deadline) {
		r := testJSONReq(t, h, http.MethodGet, "/api/push/config", testOwnerToken, nil)
		_ = json.Unmarshal(r.Body.Bytes(), &cfgAfter)
		digests = srv.initiative.ListDigests("work")
		if len(cfgAfter.Recent) > 0 && len(digests) > 0 && digests[0].Status == DigestDelivered {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(cfgAfter.Recent) == 0 {
		t.Fatalf("expected schedulerLoop initiative tick to queue local Web Push; digests=%+v", digests)
	}
	if cfgAfter.ExternalPushAllowed || cfgAfter.DispatchEnabled {
		t.Fatalf("external push must stay disabled by default: %+v", cfgAfter)
	}
	gotPush := cfgAfter.Recent[0]
	if gotPush.Status != "queued_local_only" || !gotPush.LockScreenSafe || gotPush.EncryptedBytes <= 0 {
		t.Fatalf("unexpected queued push delivery: %+v", gotPush)
	}
	// Verify delivered digest lock-screen preview never leaks private text by default.
	if len(digests) == 0 || digests[0].Status != DigestDelivered {
		t.Fatalf("expected delivered digest, got %+v", digests)
	}
	if strings.Contains(digests[0].LockScreenPreview, "SECRET_AUDIT_MEMO") {
		t.Fatalf("digest lock-screen preview leaked private content: %q", digests[0].LockScreenPreview)
	}

	// 3. Queued availability-gated important alert: suppressed during focus mode, flushed via schedulerLoop on attention clear!
	if rec := testJSONReq(t, h, http.MethodPost, "/api/initiative/attention", testOwnerToken, map[string]any{
		"available":                true,
		"focus_mode":               true,
		"lock_screen_show_private": false,
	}); rec.Code != http.StatusOK {
		t.Fatalf("enable focus mode = %d %s", rec.Code, rec.Body.String())
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/initiative/events", testOwnerToken, map[string]any{
		"event_id":  "evt-imp-queued-1",
		"workspace": "work",
		"source":    "email:imp-1",
		"subject":   "Important Contract Review",
		"text":      "I will review SECRET_CONTRACT_TERMS by 2026-12-21.",
		"urgency":   "important",
	}); rec.Code != http.StatusCreated {
		t.Fatalf("ingest important event during focus = %d %s", rec.Code, rec.Body.String())
	}
	prevRecent := len(cfgAfter.Recent)
	if rec := testJSONReq(t, h, http.MethodPost, "/api/initiative/attention", testOwnerToken, map[string]any{
		"available":                true,
		"focus_mode":               false,
		"lock_screen_show_private": false,
	}); rec.Code != http.StatusOK {
		t.Fatalf("disable focus mode = %d %s", rec.Code, rec.Body.String())
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		r := testJSONReq(t, h, http.MethodGet, "/api/push/config", testOwnerToken, nil)
		_ = json.Unmarshal(r.Body.Bytes(), &cfgAfter)
		if len(cfgAfter.Recent) > prevRecent {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(cfgAfter.Recent) <= prevRecent {
		t.Fatalf("expected queued important notification to flush into Web Push queue after leaving focus mode")
	}
	lastPush := cfgAfter.Recent[len(cfgAfter.Recent)-1]
	if lastPush.Status != "queued_local_only" || !lastPush.LockScreenSafe || lastPush.EncryptedBytes <= 0 {
		t.Fatalf("unexpected flushed notification push result: %+v", lastPush)
	}
}

func TestMemoryIsolatedFromModelPrompts(t *testing.T) {
	st, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var evMu sync.Mutex
	capturedEvidence := make(map[string]string)
	capturedBrowse := make(map[string]bool)

	srv, err := newServer(st, ServerConfig{
		OwnerToken: testOwnerToken,
		FetchPage: func(ctx context.Context, raw string) (string, error) {
			return "public page content", nil
		},
		Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
			evMu.Lock()
			capturedEvidence[goal] = evidence
			capturedBrowse[goal] = tools.Browse
			evMu.Unlock()
			return Decision{Action: "report", Text: "done: " + goal}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Start()
	defer srv.Close()
	h := srv.Handler()

	// Seed private memory entries in two distinct workspaces.
	for _, m := range []map[string]any{
		{"workspace": "personal", "kind": "fact", "scope": "private", "text": "Passport appointment code PERSONAL_SECRET_9912", "source": "owner:note-personal"},
		{"workspace": "work", "kind": "fact", "scope": "private", "text": "Roadmap codename WORK_SECRET_4411", "source": "owner:note-work"},
	} {
		if rec := testJSONReq(t, h, http.MethodPost, "/api/memory", testOwnerToken, m); rec.Code != http.StatusCreated {
			t.Fatalf("seed memory = %d %s", rec.Code, rec.Body.String())
		}
	}

	runGoalAndWait := func(goalText, workspace, rawURL string) (string, bool) {
		body := map[string]any{
			"goal":     goalText,
			"interval": 300,
			"once":     true,
		}
		if workspace != "" {
			body["workspace"] = workspace
		}
		if rawURL != "" {
			body["url"] = rawURL
		}
		rec := testJSONReq(t, h, http.MethodPost, "/api/goals", testOwnerToken, body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create goal %q = %d %s", goalText, rec.Code, rec.Body.String())
		}
		var gv GoalView
		_ = json.Unmarshal(rec.Body.Bytes(), &gv)
		waitForGoal(t, st, gv.ID, func(v GoalView) bool { return v.State == coordStateCompleted })
		evMu.Lock()
		defer evMu.Unlock()
		return capturedEvidence[goalText], capturedBrowse[goalText]
	}

	// 1. Default isolation: goal without workspace receives ZERO memory.
	evNoWS, _ := runGoalAndWait("check passport code", "", "")
	if strings.Contains(evNoWS, "PERSONAL_SECRET_9912") || strings.Contains(evNoWS, "WORK_SECRET_4411") {
		t.Fatalf("goal without workspace leaked memory: %q", evNoWS)
	}

	// 2. Deny-by-default: goal with workspace="personal" but NO grant receives ZERO memory.
	evNoGrant, _ := runGoalAndWait("check personal passport without grant", "personal", "")
	if strings.Contains(evNoGrant, "PERSONAL_SECRET_9912") || strings.Contains(evNoGrant, "WORK_SECRET_4411") {
		t.Fatalf("goal without retrieval grant leaked memory: %q", evNoGrant)
	}

	// 3. Grant ONLY unrelated workspace "work" -> "personal" goal STILL receives ZERO memory from either workspace!
	if rec := testJSONReq(t, h, http.MethodPost, "/api/memory/grants", testOwnerToken, map[string]any{
		"workspace": "work", "allow_private": true,
	}); rec.Code != http.StatusCreated {
		t.Fatalf("grant work = %d %s", rec.Code, rec.Body.String())
	}
	evOtherGrant, _ := runGoalAndWait("check personal with only work grant", "personal", "")
	if strings.Contains(evOtherGrant, "PERSONAL_SECRET_9912") || strings.Contains(evOtherGrant, "WORK_SECRET_4411") {
		t.Fatalf("cross-workspace leak: %q", evOtherGrant)
	}

	// 4. Explicit owner retrieval grant for "personal" -> memory flows into "personal" goal evidence (framed) and disables model-selected browse!
	grantRec := testJSONReq(t, h, http.MethodPost, "/api/memory/grants", testOwnerToken, map[string]any{
		"workspace": "personal", "allow_private": true,
	})
	if grantRec.Code != http.StatusCreated {
		t.Fatalf("grant personal = %d %s", grantRec.Code, grantRec.Body.String())
	}
	var personalGrant MemoryRetrievalGrant
	_ = json.Unmarshal(grantRec.Body.Bytes(), &personalGrant)

	evGranted, browseAllowed := runGoalAndWait("check personal passport with grant", "personal", "https://example.com/status")
	if !strings.Contains(evGranted, "PERSONAL_SECRET_9912") {
		t.Fatalf("expected explicitly granted personal memory in evidence, got %q", evGranted)
	}
	if strings.Contains(evGranted, "WORK_SECRET_4411") {
		t.Fatalf("work memory leaked into personal goal: %q", evGranted)
	}
	if !strings.Contains(evGranted, "reference data only") {
		t.Fatalf("expected untrusted-data framing in memory evidence, got %q", evGranted)
	}
	if browseAllowed {
		t.Fatalf("tools.Browse must be disabled when private workspace memory is present")
	}

	// 5. Revoke "personal" grant -> next goal immediately receives ZERO memory again!
	if rec := testJSONReq(t, h, http.MethodPost, "/api/memory/grants/"+personalGrant.ID+"/revoke", testOwnerToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("revoke personal grant = %d %s", rec.Code, rec.Body.String())
	}
	evRevoked, _ := runGoalAndWait("check personal passport after revoke", "personal", "")
	if strings.Contains(evRevoked, "PERSONAL_SECRET_9912") {
		t.Fatalf("revoked memory grant still injected memory into prompt: %q", evRevoked)
	}
}

func TestIntegrationConcurrentRaceAndCleanCloseNoGoroutineLeak(t *testing.T) {
	// Settle any residual goroutines from prior tests before capturing baseline.
	runtime.GC()
	time.Sleep(30 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	st, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv, err := newServer(st, ServerConfig{
		OwnerToken:  testOwnerToken,
		DeviceToken: testDeviceToken,
		Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
			return Decision{Action: "report", Text: "ok"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Start()
	h := srv.Handler()

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			switch n % 8 {
			case 0:
				_ = testJSONReq(t, h, http.MethodGet, "/manifest.webmanifest", "", nil)
				_ = testJSONReq(t, h, http.MethodGet, "/api/media/state", testOwnerToken, nil)
			case 1:
				_ = testJSONReq(t, h, http.MethodGet, "/api/push/config", testOwnerToken, nil)
				_ = testJSONReq(t, h, http.MethodGet, "/api/controls/state", testOwnerToken, nil)
			case 2:
				_ = testJSONReq(t, h, http.MethodGet, "/api/skills?workspace=personal", testOwnerToken, nil)
			case 3:
				_ = testJSONReq(t, h, http.MethodGet, "/api/connectors/capabilities", testOwnerToken, nil)
			case 4:
				_ = testJSONReq(t, h, http.MethodGet, "/api/research/interests?workspace=personal", testOwnerToken, nil)
			case 5:
				_ = testJSONReq(t, h, http.MethodGet, "/api/desktop/activity", testOwnerToken, nil)
				_ = testJSONReq(t, h, http.MethodGet, "/api/browser-sessions/activity", testOwnerToken, nil)
			case 6:
				_ = testJSONReq(t, h, http.MethodGet, "/api/ambient/status", testOwnerToken, nil)
				_ = testJSONReq(t, h, http.MethodPost, "/api/device/ambient", testDeviceToken, map[string]any{"device_id": "d"})
			case 7:
				_ = testJSONReq(t, h, http.MethodGet, "/api/initiative/attention", testOwnerToken, nil)
				_ = testJSONReq(t, h, http.MethodGet, "/api/memory?workspace=personal", testOwnerToken, nil)
			}
		}(i)
	}
	wg.Wait()

	// Idempotent Close must shut down cleanly without deadlock or goroutine leak.
	srv.Close()
	srv.Close()

	// Wait briefly for exited goroutines to be reaped by scheduler.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseGoroutines {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baseGoroutines {
		t.Fatalf("goroutine leak after Server.Close(): before=%d after=%d", baseGoroutines, after)
	}
}

// Verify errors.Is works cleanly with ErrRetrievalDenied on Server.memory when no grant exists.
func TestIntegrationMemoryRetrieveHelperDefaultDeny(t *testing.T) {
	st, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := newServer(st, ServerConfig{OwnerToken: testOwnerToken})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if _, err := memoryRetrieveForAssistant(srv.memory, AssistantRetrievalRequest{Workspace: "personal"}); !errors.Is(err, ErrRetrievalDenied) {
		t.Fatalf("memoryRetrieveForAssistant without grant = %v, want ErrRetrievalDenied", err)
	}
}

func TestIntegrationHTTPControlActivationBridgeAndRevocation(t *testing.T) {
	var clkMu sync.Mutex
	now := time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clkMu.Lock()
		now = now.Add(d)
		clkMu.Unlock()
	}

	st, err := openStore(testPrivateDir(t), clock)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := newServer(st, ServerConfig{
		OwnerToken:  testOwnerToken,
		DeviceToken: testDeviceToken,
		Now:         clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := srv.Handler()

	// 1. Both OwnerControlHub and AmbientBatchReceiver start strictly fail-closed.
	if rec := testJSONReq(t, h, http.MethodPost, "/api/desktop/sessions", testOwnerToken, map[string]any{"allow_input": true}); rec.Code != http.StatusForbidden {
		t.Fatalf("desktop allow_input before auth = %d %s, want 403", rec.Code, rec.Body.String())
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/device/ambient", testDeviceToken, map[string]any{"device_id": "d1"}); rec.Code != http.StatusConflict {
		t.Fatalf("device ambient before enable = %d %s, want 409", rec.Code, rec.Body.String())
	}

	// 2. Explicit owner authorization via /api/activity/sessions activates controlHub (NOT ambientReceiver) and expires on heartbeat TTL.
	if rec := testJSONReq(t, h, http.MethodPost, "/api/connections/desktop/select", testOwnerToken, map[string]any{
		"account": "acct-1", "label": "Office", "device": "laptop-1",
	}); rec.Code != http.StatusOK {
		t.Fatalf("select desktop conn = %d %s", rec.Code, rec.Body.String())
	}
	actRec := testJSONReq(t, h, http.MethodPost, "/api/activity/sessions", testOwnerToken, map[string]any{
		"kind":                 "desktop",
		"connection":           "desktop",
		"account":              "acct-1",
		"generation":           1,
		"target_id":            "office-isolated",
		"target_label":         "Office",
		"remote_input_allowed": true,
		"attach_control":       true,
		"heartbeat_ms":         5000,
	})
	if actRec.Code != http.StatusCreated {
		t.Fatalf("start activity session = %d %s", actRec.Code, actRec.Body.String())
	}
	var actSess actSession
	_ = json.Unmarshal(actRec.Body.Bytes(), &actSess)

	// Desktop input works via bridge, while /api/device/ambient MUST remain fail-closed until explicitly enabled!
	deskRec := testJSONReq(t, h, http.MethodPost, "/api/desktop/sessions", testOwnerToken, map[string]any{"allow_input": true})
	if deskRec.Code != http.StatusCreated {
		t.Fatalf("open desktop session after activity auth = %d %s", deskRec.Code, deskRec.Body.String())
	}
	var ds DesktopSessionView
	_ = json.Unmarshal(deskRec.Body.Bytes(), &ds)
	if rec := testJSONReq(t, h, http.MethodPost, "/api/desktop/sessions/"+ds.ID+"/input", testOwnerToken, map[string]any{
		"kind": "mouse_move", "x": 10, "y": 20,
	}); rec.Code != http.StatusOK {
		t.Fatalf("desktop input after auth = %d %s", rec.Code, rec.Body.String())
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/device/ambient", testDeviceToken, map[string]any{"device_id": "d1"}); rec.Code != http.StatusConflict {
		t.Fatalf("device ambient without explicit enable = %d, want 409", rec.Code)
	}

	// Heartbeat expiry immediately triggers control loss across controlHub and desktop sessions!
	advance(6 * time.Second)
	if rec := testJSONReq(t, h, http.MethodPost, "/api/desktop/sessions/"+ds.ID+"/input", testOwnerToken, map[string]any{
		"kind": "mouse_move", "x": 15, "y": 20,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("desktop input after heartbeat expiry = %d %s, want 403", rec.Code, rec.Body.String())
	}
	if stHub := srv.controlHub.State(); !stHub.ControlLost || stHub.Authorized {
		t.Fatalf("controlHub after heartbeat expiry = %+v, want control_lost & unauthorized", stHub)
	}

	// 3. Explicit /api/activity/sessions/{id}/stop immediately revokes controlHub.
	actRec2 := testJSONReq(t, h, http.MethodPost, "/api/activity/sessions", testOwnerToken, map[string]any{
		"kind": "desktop", "connection": "desktop", "account": "acct-1", "generation": 1,
		"target_id": "office-isolated", "target_label": "Office",
		"remote_input_allowed": true, "attach_control": true,
	})
	var actSess2 actSession
	_ = json.Unmarshal(actRec2.Body.Bytes(), &actSess2)
	deskRec2 := testJSONReq(t, h, http.MethodPost, "/api/desktop/sessions", testOwnerToken, map[string]any{"allow_input": true})
	if deskRec2.Code != http.StatusCreated {
		t.Fatalf("open desktop 2 = %d %s", deskRec2.Code, deskRec2.Body.String())
	}
	var ds2 DesktopSessionView
	_ = json.Unmarshal(deskRec2.Body.Bytes(), &ds2)
	if rec := testJSONReq(t, h, http.MethodPost, "/api/activity/sessions/"+actSess2.ID+"/stop", testOwnerToken, map[string]any{"reason": "done"}); rec.Code != http.StatusOK {
		t.Fatalf("stop activity session = %d %s", rec.Code, rec.Body.String())
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/desktop/sessions/"+ds2.ID+"/input", testOwnerToken, map[string]any{
		"kind": "mouse_move", "x": 20, "y": 25,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("desktop input after session stop = %d %s, want 403", rec.Code, rec.Body.String())
	}

	// 4. Explicit /api/controls/takeover start activates controlHub, handback stops it.
	regRec := testJSONReq(t, h, http.MethodPost, "/api/controls/connections/register", testOwnerToken, map[string]any{
		"id": "office-isolated", "connection_id": "desktop", "provider_account": "acct-1", "label": "Office", "kind": "device",
	})
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register takeover target = %d %s", regRec.Code, regRec.Body.String())
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/controls/takeover", testOwnerToken, map[string]any{
		"action": "start", "target_id": "office-isolated", "confirm": true,
	}); rec.Code != http.StatusOK {
		t.Fatalf("takeover start = %d %s", rec.Code, rec.Body.String())
	}
	deskRec3 := testJSONReq(t, h, http.MethodPost, "/api/desktop/sessions", testOwnerToken, map[string]any{"allow_input": true})
	if deskRec3.Code != http.StatusCreated {
		t.Fatalf("desktop session after takeover start = %d %s", deskRec3.Code, deskRec3.Body.String())
	}
	var ds3 DesktopSessionView
	_ = json.Unmarshal(deskRec3.Body.Bytes(), &ds3)
	if rec := testJSONReq(t, h, http.MethodPost, "/api/controls/takeover", testOwnerToken, map[string]any{
		"action": "handback", "reason": "owner resumed",
	}); rec.Code != http.StatusOK {
		t.Fatalf("takeover handback = %d %s", rec.Code, rec.Body.String())
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/desktop/sessions/"+ds3.ID+"/input", testOwnerToken, map[string]any{
		"kind": "mouse_move", "x": 30, "y": 30,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("desktop input after takeover handback = %d %s, want 403", rec.Code, rec.Body.String())
	}

	// 5. Explicit /api/ambient/enable enables ambient + ambientReceiver; /api/ambient/disable immediately fails closed.
	if rec := testJSONReq(t, h, http.MethodPost, "/api/ambient/enable", testOwnerToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("ambient enable = %d %s", rec.Code, rec.Body.String())
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/device/ambient", testDeviceToken, map[string]any{
		"device_id": "laptop-1", "buckets": []map[string]any{},
	}); rec.Code != http.StatusOK {
		t.Fatalf("device ambient after enable = %d %s", rec.Code, rec.Body.String())
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/ambient/disable", testOwnerToken, map[string]any{"reason": "off"}); rec.Code != http.StatusOK {
		t.Fatalf("ambient disable = %d %s", rec.Code, rec.Body.String())
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/device/ambient", testDeviceToken, map[string]any{
		"device_id": "laptop-1", "buckets": []map[string]any{},
	}); rec.Code != http.StatusConflict {
		t.Fatalf("device ambient after disable = %d %s, want 409", rec.Code, rec.Body.String())
	}
	if stHub := srv.controlHub.State(); stHub.Authorized {
		t.Fatalf("ambient-only controlHub remained authorized after /api/ambient/disable: %+v", stHub)
	}
}

// Regression for P0 #1 (Browser revocation & Emergency Stop):
// /api/browser/* MUST fail closed (401 + Cache-Control: no-store) when browser connection is revoked,
// and browserBroker MUST stop/rotate on both emergency stop and browser connection revocation.
func TestIntegrationBrowserRevocationAndEmergencyStopBroker(t *testing.T) {
	t.Setenv(browserTokenEnvVar, browserTestToken)
	st, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv, err := newServer(st, ServerConfig{
		OwnerToken:  testOwnerToken,
		DeviceToken: testDeviceToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := srv.Handler()

	// Select browser connection and authorize control so browserBroker accepts requests.
	if rec := testJSONReq(t, h, http.MethodPost, "/api/connections/browser/select", testOwnerToken, map[string]any{
		"account": "acct-br-1", "label": "Chrome",
	}); rec.Code != http.StatusOK {
		t.Fatalf("select browser = %d %s", rec.Code, rec.Body.String())
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/activity/sessions", testOwnerToken, map[string]any{
		"kind": "browser", "connection": "browser", "account": "acct-br-1", "generation": 1,
		"target_id": "tab-1", "target_label": "Chrome", "remote_input_allowed": true, "attach_control": true,
	}); rec.Code != http.StatusCreated {
		t.Fatalf("start activity session = %d %s", rec.Code, rec.Body.String())
	}
	// /api/browser/status succeeds before revocation.
	if rec := testJSONReq(t, h, http.MethodGet, "/api/browser/status", browserTestToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /api/browser/status before revoke = %d %s", rec.Code, rec.Body.String())
	}

	// Start an in-flight read on browserBroker, then invoke emergency stop -> broker MUST cancel & rotate generation!
	genBeforeStop := srv.browserBroker.Generation()
	readErrCh := make(chan error, 1)
	go func() {
		_, err := srv.browserBroker.read(context.Background(), "active tabs", "")
		readErrCh <- err
	}()
	// Wait until the poll job is enqueued in broker.
	pollRec := testJSONReq(t, h, http.MethodGet, "/api/browser/poll?wait=2", browserTestToken, nil)
	if pollRec.Code != http.StatusOK {
		t.Fatalf("poll before emergency stop = %d %s", pollRec.Code, pollRec.Body.String())
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/activity/stop-all", testOwnerToken, map[string]any{"reason": "stop broker"}); rec.Code != http.StatusOK {
		t.Fatalf("stop-all = %d %s", rec.Code, rec.Body.String())
	}
	select {
	case rErr := <-readErrCh:
		if rErr == nil {
			t.Fatal("expected in-flight browserBroker.read to fail on emergency stop")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("browserBroker.read was not cancelled on emergency stop")
	}
	if srv.browserBroker.Generation() <= genBeforeStop {
		t.Fatalf("browserBroker generation did not advance on emergency stop: before=%d after=%d", genBeforeStop, srv.browserBroker.Generation())
	}

	// Unpause, then revoke "browser" connection -> generation rotates AND all /api/browser/* endpoints MUST fail closed with 401 + no-store!
	if rec := testJSONReq(t, h, http.MethodPost, "/api/settings", testOwnerToken, map[string]any{"paused": false}); rec.Code != http.StatusOK {
		t.Fatalf("unpause = %d", rec.Code)
	}
	genBeforeRevoke := srv.browserBroker.Generation()
	if rec := testJSONReq(t, h, http.MethodPost, "/api/connections/browser/revoke", testOwnerToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("revoke browser = %d %s", rec.Code, rec.Body.String())
	}
	if srv.browserBroker.Generation() <= genBeforeRevoke {
		t.Fatalf("browserBroker generation did not rotate on browser revoke: before=%d after=%d", genBeforeRevoke, srv.browserBroker.Generation())
	}
	for _, ep := range []struct{ method, path string }{
		{http.MethodGet, "/api/browser/status"},
		{http.MethodGet, "/api/browser/poll?wait=0"},
		{http.MethodPost, "/api/browser/result"},
	} {
		rec := testJSONReq(t, h, ep.method, ep.path, browserTestToken, map[string]any{"id": "j1"})
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s after browser revoke = %d cc=%q, want 401 no-store", ep.method, ep.path, rec.Code, rec.Header().Get("Cache-Control"))
		}
	}
}

// Regression for P0 #3 (Server & Store side, -race):
//  1. In-flight forget race: forgetting memory while decideFn is executing MUST abort report commit without persisting stale text.
//  2. Post-restart state.json scrubbing: forgetting via /api/memory/{id}/delete or /api/memory/sources/forget MUST scrub
//     persisted GoalRecord.Result, History, and Messages in state.json so forgotten facts cannot survive restarts or re-enter previous/priorMessages.
func TestIntegrationInFlightMemoryForgetRaceAndPostRestartScrub(t *testing.T) {
	dir := testPrivateDir(t)

	// --- Part A: In-flight forget race ---
	st1, err := openStore(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	decideEntered := make(chan string, 2)
	decideRelease := make(chan struct{})
	var decideCount atomic.Int32

	srv1, err := newServer(st1, ServerConfig{
		OwnerToken: testOwnerToken,
		Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
			n := decideCount.Add(1)
			if n == 1 {
				decideEntered <- evidence
				<-decideRelease
				return Decision{Action: "report", Text: "Summary mentioning SECRET_INFLIGHT_FACT_42"}, nil
			}
			return Decision{Action: "report", Text: "Summary mentioning " + evidence}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h1 := srv1.Handler()

	// Grant assistant memory retrieval on workspace "work".
	if rec := testJSONReq(t, h1, http.MethodPost, "/api/memory/grants", testOwnerToken, map[string]any{
		"workspace": "work", "subject": "assistant", "allow_private": true,
	}); rec.Code != http.StatusCreated {
		t.Fatalf("grant memory retrieval = %d %s", rec.Code, rec.Body.String())
	}
	mRec := testJSONReq(t, h1, http.MethodPost, "/api/memory", testOwnerToken, map[string]any{
		"workspace": "work", "text": "SECRET_INFLIGHT_FACT_42 launch code", "source": "doc:inflight",
	})
	if mRec.Code != http.StatusCreated {
		t.Fatalf("create inflight memory = %d %s", mRec.Code, mRec.Body.String())
	}
	var mInflight memoryEntry
	_ = json.Unmarshal(mRec.Body.Bytes(), &mInflight)

	srv1.Start()
	gRec := testJSONReq(t, h1, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "Check launch code status", "workspace": "work", "once": true,
	})
	if gRec.Code != http.StatusCreated {
		t.Fatalf("create inflight goal = %d %s", gRec.Code, gRec.Body.String())
	}
	var gInflight GoalView
	_ = json.Unmarshal(gRec.Body.Bytes(), &gInflight)

	var seenEv string
	select {
	case seenEv = <-decideEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Decide to start")
	}
	if !strings.Contains(seenEv, "SECRET_INFLIGHT_FACT_42") {
		t.Fatalf("expected assistant memory evidence in Decide, got: %q", seenEv)
	}

	// While Decide is in flight, forget the memory entry via HTTP!
	if rec := testJSONReq(t, h1, http.MethodPost, "/api/memory/"+mInflight.ID+"/delete", testOwnerToken, map[string]any{
		"revision": mInflight.Revision,
	}); rec.Code != http.StatusOK {
		t.Fatalf("delete inflight memory = %d %s", rec.Code, rec.Body.String())
	}
	close(decideRelease)

	// Wait for goal to reach failed state (aborted stale commit).
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		got, ok := st1.GetGoalRecord(gInflight.ID)
		if ok && got.State == coordStateFailed {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	gotInflight, _ := st1.GetGoalRecord(gInflight.ID)
	if gotInflight.State != coordStateFailed || gotInflight.Result != "" || len(gotInflight.History) != 0 {
		t.Fatalf("in-flight forgotten report should have aborted without persisting: %+v", gotInflight)
	}
	disk1, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	if strings.Contains(string(disk1), "SECRET_INFLIGHT_FACT_42") {
		t.Fatalf("aborted stale in-flight fact persisted to state.json!")
	}

	// --- Part B: Post-restart state.json scrubbing (entry delete + source forget) ---
	mDelRec := testJSONReq(t, h1, http.MethodPost, "/api/memory", testOwnerToken, map[string]any{
		"workspace": "work", "text": "SECRET_DELETE_FACT_77 confidential", "source": "doc:del-only",
	})
	if mDelRec.Code != http.StatusCreated {
		t.Fatalf("create del memory = %d %s", mDelRec.Code, mDelRec.Body.String())
	}
	var mDel memoryEntry
	_ = json.Unmarshal(mDelRec.Body.Bytes(), &mDel)

	gDelRec := testJSONReq(t, h1, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "Track SECRET_DELETE_FACT_77 updates", "workspace": "work", "interval": 300,
	})
	if gDelRec.Code != http.StatusCreated {
		t.Fatalf("create del goal = %d %s", gDelRec.Code, gDelRec.Body.String())
	}
	var gDel GoalView
	_ = json.Unmarshal(gDelRec.Body.Bytes(), &gDel)

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		got, ok := st1.GetGoalRecord(gDel.ID)
		if ok && got.State == coordStateWaiting && strings.Contains(got.Result, "SECRET_DELETE_FACT_77") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got, _ := st1.GetGoalRecord(gDel.ID); !strings.Contains(got.Result, "SECRET_DELETE_FACT_77") {
		t.Fatalf("expected committed report containing SECRET_DELETE_FACT_77, got: %+v", got)
	}

	mSrcRec := testJSONReq(t, h1, http.MethodPost, "/api/memory", testOwnerToken, map[string]any{
		"workspace": "work", "text": "SECRET_SOURCE_FACT_88 roadmap", "source": "doc:src-forget",
	})
	if mSrcRec.Code != http.StatusCreated {
		t.Fatalf("create src memory = %d %s", mSrcRec.Code, mSrcRec.Body.String())
	}
	gSrcRec := testJSONReq(t, h1, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "Track roadmap status", "workspace": "work", "interval": 300,
	})
	if gSrcRec.Code != http.StatusCreated {
		t.Fatalf("create src goal = %d %s", gSrcRec.Code, gSrcRec.Body.String())
	}
	var gSrc GoalView
	_ = json.Unmarshal(gSrcRec.Body.Bytes(), &gSrc)

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		got, ok := st1.GetGoalRecord(gSrc.ID)
		if ok && got.State == coordStateWaiting && strings.Contains(got.Result, "SECRET_SOURCE_FACT_88") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got, _ := st1.GetGoalRecord(gSrc.ID); !strings.Contains(got.Result, "SECRET_SOURCE_FACT_88") {
		t.Fatalf("expected committed report containing SECRET_SOURCE_FACT_88, got: %+v", got)
	}

	// Restart server #1 -> #2 to prove SourceVersions survive restart before forgetting!
	srv1.Close()
	_ = st1.Close()

	st2, err := openStore(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv2, err := newServer(st2, ServerConfig{
		OwnerToken: testOwnerToken,
		Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
			return Decision{Action: "wait"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h2 := srv2.Handler()

	// Forget via /api/memory/{id}/delete AND /api/memory/sources/forget AFTER restart!
	if rec := testJSONReq(t, h2, http.MethodPost, "/api/memory/"+mDel.ID+"/delete", testOwnerToken, map[string]any{
		"revision": mDel.Revision,
	}); rec.Code != http.StatusOK {
		t.Fatalf("post-restart delete memory = %d %s", rec.Code, rec.Body.String())
	}
	if rec := testJSONReq(t, h2, http.MethodPost, "/api/memory/sources/forget", testOwnerToken, map[string]any{
		"workspace": "work", "source": "doc:src-forget",
	}); rec.Code != http.StatusOK {
		t.Fatalf("post-restart forget source = %d %s", rec.Code, rec.Body.String())
	}

	// Raw state.json on disk MUST contain ZERO traces of either forgotten fact!
	diskScrubbed, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Note: gDel's original user goal string mentioned SECRET_DELETE_FACT_77, so verify gSrc's fact is completely absent
	// from raw state.json and BOTH goals have empty Result/History and zero assistant messages containing the secrets!
	if strings.Contains(string(diskScrubbed), "SECRET_SOURCE_FACT_88") {
		t.Fatalf("state.json leaked SECRET_SOURCE_FACT_88 after source forget: %s", string(diskScrubbed))
	}
	for _, gid := range []string{gDel.ID, gSrc.ID} {
		rec, ok := st2.GetGoalRecord(gid)
		if !ok || rec.Result != "" || len(rec.History) != 0 {
			t.Fatalf("goal %s not scrubbed after forget: %+v", gid, rec)
		}
		for _, msg := range rec.Messages {
			if msg.Role == "assistant" {
				t.Fatalf("goal %s retained scrubbed assistant message: %+v", gid, msg)
			}
		}
	}

	// Restart AGAIN (#3) and trigger a review on gSrc -> verify neither previous nor priorMessages carries SECRET_SOURCE_FACT_88!
	srv2.Close()
	_ = st2.Close()

	st3, err := openStore(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st3.Close()
	var seenMu sync.Mutex
	var seenPrev, seenMsgs, seenEv3 string
	ran3 := make(chan struct{}, 2)
	srv3, err := newServer(st3, ServerConfig{
		OwnerToken: testOwnerToken,
		Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
			if goal == "Track roadmap status" {
				seenMu.Lock()
				seenPrev = previous
				seenMsgs = tools.Messages
				seenEv3 = evidence
				seenMu.Unlock()
				select {
				case ran3 <- struct{}{}:
				default:
				}
			}
			return Decision{Action: "wait"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv3.Close()
	srv3.Start()

	if rec := testJSONReq(t, srv3.Handler(), http.MethodPost, "/api/goals/"+gSrc.ID+"/run", testOwnerToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("trigger run after restart = %d %s", rec.Code, rec.Body.String())
	}
	select {
	case <-ran3:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for post-restart review")
	}
	seenMu.Lock()
	defer seenMu.Unlock()
	if strings.Contains(seenPrev, "SECRET_SOURCE_FACT_88") || strings.Contains(seenMsgs, "SECRET_SOURCE_FACT_88") || strings.Contains(seenEv3, "SECRET_SOURCE_FACT_88") {
		t.Fatalf("forgotten fact re-entered prompt after restart: prev=%q msgs=%q ev=%q", seenPrev, seenMsgs, seenEv3)
	}
}

// Regression for P2 #1: Connector prefix isolation on /api/connections/{name}/revoke and /replace.
func TestIntegrationConnectorPrefixIsolationOnRevokeAndReplace(t *testing.T) {
	st, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := newServer(st, ServerConfig{OwnerToken: testOwnerToken})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := srv.Handler()

	// Register Google connector "work", Social connector "work", and unprefixed connection "work".
	if rec := testJSONReq(t, h, http.MethodPost, "/api/connectors/google/connections", testOwnerToken, map[string]any{
		"id": "work", "workspace": "work", "account_id": "g-acct-1", "account_email": "alice@work.example.test", "services": []string{"gmail"},
	}); rec.Code != http.StatusCreated {
		t.Fatalf("register google work = %d %s", rec.Code, rec.Body.String())
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/connectors/social/connections", testOwnerToken, map[string]any{
		"id": "work", "workspace": "work", "platform": "telegram", "account_id": "s-acct-1",
	}); rec.Code != http.StatusCreated {
		t.Fatalf("register social work = %d %s", rec.Code, rec.Body.String())
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/connections/work/select", testOwnerToken, map[string]any{
		"account": "generic-1", "label": "Generic Work",
	}); rec.Code != http.StatusOK {
		t.Fatalf("select generic work = %d %s", rec.Code, rec.Body.String())
	}

	socialStatus := func(id string) string {
		for _, c := range srv.connectors.SocialService().ListConnections() {
			if c.ID == id {
				return c.Status
			}
		}
		return ""
	}

	// 1. Revoking unprefixed "work" MUST NOT touch google:work or social:work!
	if rec := testJSONReq(t, h, http.MethodPost, "/api/connections/work/revoke", testOwnerToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("revoke unprefixed work = %d %s", rec.Code, rec.Body.String())
	}
	gConn, err := srv.connectors.GoogleService().GetConnection("work")
	if err != nil || gConn.Status != "active" {
		t.Fatalf("unprefixed work revoke affected google:work: %+v err=%v", gConn, err)
	}
	if stSocial := socialStatus("work"); stSocial != "active" {
		t.Fatalf("unprefixed work revoke affected social:work: status=%q", stSocial)
	}

	// 2. Revoking "social:work" revokes ONLY Social "work" (not Google "work").
	if rec := testJSONReq(t, h, http.MethodPost, "/api/connections/social:work/revoke", testOwnerToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("revoke social:work = %d %s", rec.Code, rec.Body.String())
	}
	if stSocial := socialStatus("work"); stSocial != "revoked" {
		t.Fatalf("social:work was not revoked: status=%q", stSocial)
	}
	gConn, _ = srv.connectors.GoogleService().GetConnection("work")
	if gConn.Status != "active" {
		t.Fatalf("social:work revoke affected google:work: %+v", gConn)
	}

	// 3. Replacing "google:work" propagates account replacement to Google connector (halts & updates account + generation)!
	if rec := testJSONReq(t, h, http.MethodPost, "/api/connections/google:work/replace", testOwnerToken, map[string]any{
		"account": "g-acct-2", "label": "bob@work.example.test", "target_id": "primary",
	}); rec.Code != http.StatusOK {
		t.Fatalf("replace google:work = %d %s", rec.Code, rec.Body.String())
	}
	gConnAfter, err := srv.connectors.GoogleService().GetConnection("work")
	if err != nil || gConnAfter.AccountID != "g-acct-2" || gConnAfter.Generation < 2 || gConnAfter.Status == "active" {
		t.Fatalf("google:work not properly replaced/halted: %+v err=%v", gConnAfter, err)
	}
}

// Regression for re-check P1: trailing-slash forget routes, multi-entry logical-source
// deletes, and direct programmatic forgets must all scrub state.json via onSourceChanged.
func TestIntegrationMemoryForgetHookTrailingSlashMultiEntryAndProgrammaticScrub(t *testing.T) {
	dir := testPrivateDir(t)
	st, err := openStore(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := newServer(st, ServerConfig{OwnerToken: testOwnerToken})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := srv.Handler()
	mh, ok := memoryHandlerFromHTTP(srv.memory)
	if !ok {
		t.Fatal("missing concrete memoryHandler")
	}

	commitWithSources := func(goalText, reportText string, srcVers map[string]uint64) string {
		t.Helper()
		g, err := st.CreateGoalWithOptions(goalText, "", 300, GoalOptions{Workspace: "work"})
		if err != nil {
			t.Fatal(err)
		}
		claimed, ok, err := st.ClaimDueGoal()
		if err != nil || !ok || claimed.ID != g.ID {
			t.Fatalf("ClaimDueGoal = (%+v, %v, %v), want %s", claimed, ok, err, g.ID)
		}
		committed, err := st.CommitReportWithSources(claimed.ID, claimed.Revision, reportText, "", srcVers, nil)
		if err != nil || !committed {
			t.Fatalf("CommitReportWithSources = (%v, %v), want true/nil", committed, err)
		}
		return g.ID
	}

	// Case 1: Trailing-slash POST /api/memory/sources/forget/
	m1, err := mh.CreateEntry(MemoryEntryInput{Workspace: "work", Text: "Slash source secret", Source: "doc:slash-src"})
	if err != nil {
		t.Fatal(err)
	}
	g1 := commitWithSources("Goal slash source", "Report SLASH_SOURCE_SECRET_11", map[string]uint64{
		memoryEntrySourceKey(m1.ID):                     1,
		memoryLogicalSourceKey("work", "doc:slash-src"): 1,
	})
	if rec := testJSONReq(t, h, http.MethodPost, "/api/memory/sources/forget/", testOwnerToken, map[string]any{
		"workspace": "work", "source": "doc:slash-src",
	}); rec.Code != http.StatusOK {
		t.Fatalf("trailing-slash forget source = %d %s", rec.Code, rec.Body.String())
	}
	if rec, _ := st.GetGoalRecord(g1); rec.Result != "" || len(rec.History) != 0 {
		t.Fatalf("trailing-slash source forget bypassed state.json scrub: %+v", rec)
	}

	// Case 2: Trailing-slash POST /api/memory/{id}/delete/ with multi-entry logical source (E1 + E2 sharing src:work:shared-src)
	e1, err := mh.CreateEntry(MemoryEntryInput{Workspace: "work", Text: "Multi-entry fact 1", Source: "doc:shared-src"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mh.CreateEntry(MemoryEntryInput{Workspace: "work", Text: "Multi-entry fact 2", Source: "doc:shared-src"}); err != nil {
		t.Fatal(err)
	}
	// Goal report cites ONLY logical key src:work:doc:shared-src (as a derived summary does)
	g2 := commitWithSources("Goal multi-entry logical", "Derived summary MULTI_ENTRY_SECRET_22", map[string]uint64{
		memoryLogicalSourceKey("work", "doc:shared-src"): 2,
	})
	if rec := testJSONReq(t, h, http.MethodPost, "/api/memory/"+e1.ID+"/delete/", testOwnerToken, map[string]any{
		"revision": e1.Revision,
	}); rec.Code != http.StatusOK {
		t.Fatalf("trailing-slash delete E1 = %d %s", rec.Code, rec.Body.String())
	}
	if rec, _ := st.GetGoalRecord(g2); rec.Result != "" || len(rec.History) != 0 {
		t.Fatalf("multi-entry logical-source delete bypassed state.json scrub: %+v", rec)
	}

	// Case 3: Direct programmatic mh.ForgetSource bypasses HTTP altogether
	m3, err := mh.CreateEntry(MemoryEntryInput{Workspace: "work", Text: "Programmatic secret", Source: "doc:prog-src"})
	if err != nil {
		t.Fatal(err)
	}
	g3 := commitWithSources("Goal programmatic forget", "Report PROG_SECRET_33", map[string]uint64{
		memoryEntrySourceKey(m3.ID): 1,
	})
	if _, err := mh.ForgetSource("work", "doc:prog-src"); err != nil {
		t.Fatal(err)
	}
	if rec, _ := st.GetGoalRecord(g3); rec.Result != "" || len(rec.History) != 0 {
		t.Fatalf("programmatic ForgetSource bypassed state.json scrub: %+v", rec)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SLASH_SOURCE_SECRET_11", "MULTI_ENTRY_SECRET_22", "PROG_SECRET_33"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("state.json retained forgotten secret %q: %s", secret, string(raw))
		}
	}
}

// Regression: paired-browser review goals (sessionID == "") MUST run without requiring
// an interactive OwnerControlHub takeover session, preserving safe query params while stripping
// sensitive query params/fragments, while interactive /api/browser-sessions STILL fails closed
// until owner controls are explicitly authorized.
func TestIntegrationPairedBrowserGoalRunsWithoutInteractiveTakeoverWhileSessionsFailClosed(t *testing.T) {
	t.Setenv(browserTokenEnvVar, browserTestToken)
	dir := testPrivateDir(t)
	st, err := openStore(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var promptMu sync.Mutex
	var seenPrompts []string
	srv, err := newServer(st, ServerConfig{
		OwnerToken:  testOwnerToken,
		DeviceToken: testDeviceToken,
		Decide: func(_ context.Context, _, evidence, _ string, _ plannerTools) (Decision, error) {
			promptMu.Lock()
			seenPrompts = append(seenPrompts, evidence)
			promptMu.Unlock()
			return Decision{Action: "report", Text: "Paired browser check complete."}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Start()
	defer srv.Close()
	h := srv.Handler()

	// 1. Before interactive control authorization:
	//    - /api/browser/status reports owner_controls_authorized=false
	//    - interactive /api/browser-sessions client_granted fails closed (403)
	statusRec := testJSONReq(t, h, http.MethodGet, "/api/browser/status", browserTestToken, nil)
	if statusRec.Code != http.StatusOK || !strings.Contains(statusRec.Body.String(), `"owner_controls_authorized":false`) {
		t.Fatalf("GET /api/browser/status = %d %s", statusRec.Code, statusRec.Body.String())
	}
	if sessRec := testJSONReq(t, h, http.MethodPost, "/api/browser-sessions", testOwnerToken, map[string]any{
		"profile":               ProfileClientGranted,
		"connection_id":         "browser",
		"origin":                "https://docs.example.org",
		"operation":             "tab_search",
		"explicit_task_request": true,
		"revision":              1,
	}); sessRec.Code != http.StatusForbidden {
		t.Fatalf("POST /api/browser-sessions without owner controls = %d %s, want 403", sessRec.Code, sessRec.Body.String())
	}

	// 2. Paired browser goal (open_page=true) succeeds WITHOUT authorizing interactive controlHub.
	goalRec := testJSONReq(t, h, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal":      "Inspect docs tab",
		"url":       "https://docs.example.org/view?page=2",
		"once":      true,
		"browser":   true,
		"open_page": true,
	})
	if goalRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/goals = %d %s", goalRec.Code, goalRec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(goalRec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}

	// Synthetic browser polls and returns a tab with sensitive + safe query params and fragment.
	pollRec := testJSONReq(t, h, http.MethodGet, "/api/browser/poll?wait=5", browserTestToken, nil)
	if pollRec.Code != http.StatusOK {
		t.Fatalf("poll status = %d %s, want 200", pollRec.Code, pollRec.Body.String())
	}
	var job browserPollResponse
	if err := json.Unmarshal(pollRec.Body.Bytes(), &job); err != nil {
		t.Fatal(err)
	}

	resRec := testJSONReq(t, h, http.MethodPost, "/api/browser/result", browserTestToken, browserResultPayload{
		ID:         job.ID,
		Generation: job.Generation,
		Tabs: []browserTabResult{{
			Title:   "Docs Page",
			URL:     "https://docs.example.org/view?token=CANARY_SECRET_Q&page=2#CANARY_FRAG",
			Origin:  "https://docs.example.org",
			Excerpt: "Visible documentation text.",
		}},
		MatchedCount:     1,
		ScannedCount:     1,
		PermittedOrigins: 1,
	})
	if resRec.Code != http.StatusOK {
		t.Fatalf("result status = %d %s, want 200", resRec.Code, resRec.Body.String())
	}

	// Wait for goal completion and assert safe query param preserved while secret query/fragment stripped.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		g, ok := st.GetGoalRecord(created.ID)
		if ok && g.State == "completed" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	g, ok := st.GetGoalRecord(created.ID)
	if !ok || g.State != "completed" {
		t.Fatalf("paired browser goal did not complete: %+v", g)
	}
	promptMu.Lock()
	joined := strings.Join(seenPrompts, "\n")
	promptMu.Unlock()
	if !strings.Contains(joined, "https://docs.example.org/view?page=2") {
		t.Fatalf("safe query param lost from browser evidence: %s", joined)
	}
	if strings.Contains(joined, "CANARY_SECRET_Q") || strings.Contains(joined, "CANARY_FRAG") {
		t.Fatalf("sensitive query/fragment leaked into browser evidence: %s", joined)
	}
}

// Regression:
// 1. UpdateEntry (renaming Source) + ForgetEntry cascades to state.json goal reports citing the prior logical source.
// 2. ScrubMemorySources cancels an in-flight running goal when its prior Result/Messages are scrubbed even if Session.MemorySourceVersions is empty.
func TestIntegrationPriorSourceForgetCascadeAndRunningGoalCancel(t *testing.T) {
	dir := testPrivateDir(t)
	st, err := openStore(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv, err := newServer(st, ServerConfig{
		OwnerToken:  testOwnerToken,
		DeviceToken: testDeviceToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	mh, ok := memoryHandlerFromHTTP(srv.memory)
	if !ok {
		t.Fatal("expected *memoryHandler")
	}

	e1, err := mh.CreateEntry(MemoryEntryInput{
		Workspace: "work",
		Text:      "Initial budget memo",
		Source:    "doc:prior-budget-src",
	})
	if err != nil {
		t.Fatal(err)
	}
	priorSK := memoryLogicalSourceKey("work", "doc:prior-budget-src")

	g, err := st.CreateGoalWithOptions("Track budget", "", 300, GoalOptions{Workspace: "work"})
	if err != nil {
		t.Fatal(err)
	}
	claimed1, ok, err := st.ClaimDueGoal()
	if err != nil || !ok || claimed1.ID != g.ID {
		t.Fatalf("ClaimDueGoal #1 = (%+v, %v, %v)", claimed1, ok, err)
	}
	committed, err := st.CommitReportWithSources(claimed1.ID, claimed1.Revision, "PRIOR_BUDGET_REPORT_SECRET_77", "", map[string]uint64{priorSK: 1}, nil)
	if err != nil || !committed {
		t.Fatalf("CommitReportWithSources #1 = (%v, %v)", committed, err)
	}

	// Simulate Run 2 currently running without re-retrieving memory (Session.MemorySourceVersions == nil),
	// even though Run 2's prompt saw Run 1's Result/Messages.
	if _, _, err := st.TriggerRun(g.ID); err != nil {
		t.Fatalf("TriggerRun: %v", err)
	}
	claimed2, ok, err := st.ClaimDueGoal()
	if err != nil || !ok || claimed2.ID != g.ID {
		t.Fatalf("ClaimDueGoal #2 = (%+v, %v, %v)", claimed2, ok, err)
	}
	revBeforeForget := claimed2.Revision

	// Rename e1's source then forget e1 -> MUST scrub state.json AND bump revision to cancel Run 2!
	e1Up, err := mh.UpdateEntry(e1.ID, e1.Revision, MemoryEntryUpdate{
		Text:   "Updated budget memo",
		Source: "doc:new-budget-src",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mh.ForgetEntry(e1Up.ID, e1Up.Revision); err != nil {
		t.Fatal(err)
	}

	after, ok := st.GetGoalRecord(g.ID)
	if !ok {
		t.Fatal("goal disappeared")
	}
	if after.Result != "" || len(after.History) != 0 {
		t.Fatalf("prior-source UpdateEntry+ForgetEntry left unscrubbed goal state: %+v", after)
	}
	if after.Revision <= revBeforeForget {
		t.Fatalf("running goal revision not bumped when prior Result was scrubbed: before=%d after=%d", revBeforeForget, after.Revision)
	}
	committed2, err := st.CommitReportWithSources(g.ID, revBeforeForget, "STALE_RUN2_DERIVED_REPORT", "", nil, nil)
	if err != nil {
		t.Fatalf("CommitReportWithSources #2 err: %v", err)
	}
	if committed2 {
		t.Fatal("expected stale Run 2 commit after prior Result scrub to be rejected (committed=false)")
	}
	rawState, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawState), "PRIOR_BUDGET_REPORT_SECRET_77") || strings.Contains(string(rawState), "STALE_RUN2_DERIVED_REPORT") {
		t.Fatalf("state.json retained scrubbed secret:\n%s", string(rawState))
	}
}
