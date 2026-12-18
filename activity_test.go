package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/khoipm06/continuant/policy"
)

func TestActivityEmbeddedUIAndAuthBoundaries(t *testing.T) {
	st, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer st.Close()
	srv, err := newServer(st, ServerConfig{
		OwnerToken:  testOwnerToken,
		DeviceToken: testDeviceToken,
		UIHTML:      []byte("<!doctype html><html><body>main</body></html>"),
	})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	defer srv.Close()
	h := srv.Handler()

	// Main console / MUST include a strict Content-Security-Policy header blocking external origins, frames, forms, and base-uri.
	mainRec := testJSONReq(t, h, http.MethodGet, "/", "", nil)
	if mainRec.Code != http.StatusOK {
		t.Fatalf("GET / = %d", mainRec.Code)
	}
	mainCSP := mainRec.Header().Get("Content-Security-Policy")
	for _, directive := range []string{"default-src 'none'", "connect-src 'self'", "frame-ancestors 'none'", "form-action 'none'", "base-uri 'none'", "object-src 'none'"} {
		if !strings.Contains(mainCSP, directive) {
			t.Fatalf("GET / CSP missing %q: %q", directive, mainCSP)
		}
	}

	// Separate embedded activity UI served at /activity with strict security headers.
	uiRec := testJSONReq(t, h, http.MethodGet, "/activity", "", nil)
	if uiRec.Code != http.StatusOK {
		t.Fatalf("GET /activity = %d", uiRec.Code)
	}
	if ct := uiRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("GET /activity Content-Type = %q", ct)
	}
	if csp := uiRec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("GET /activity CSP = %q", csp)
	}
	if cc := uiRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("GET /activity Cache-Control = %q", cc)
	}
	body := uiRec.Body.String()
	for _, want := range []string{"Sign in with Passkey", "Stop All", "Delivery unconfirmed", "Reconcile", "Select Replacement", "Attach Control"} {
		if !strings.Contains(body, want) {
			t.Fatalf("activity.html missing %q", want)
		}
	}
	for _, forbidden := range []string{"sessionStorage", "localStorage", "continuant_activity_token"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("activity.html must not persist tokens in browser storage (found %q)", forbidden)
		}
	}

	// Owner-only APIs must reject unauthenticated, device token, and wrong tokens with 401 + no-store.
	protected := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/activity"},
		{http.MethodPost, "/api/activity/stop-all"},
		{http.MethodPost, "/api/activity/sessions"},
		{http.MethodGet, "/api/connections"},
		{http.MethodPost, "/api/connections/device/revoke"},
		{http.MethodGet, "/api/policy/grants"},
		{http.MethodPost, "/api/actions/propose"},
		{http.MethodGet, "/api/actions/receipts"},
		{http.MethodGet, "/api/auth/passkeys"},
	}
	for _, ep := range protected {
		for _, tok := range []string{"", testDeviceToken, "invalid-token-12345678901234567890"} {
			rec := testJSONReq(t, h, ep.method, ep.path, tok, nil)
			if rec.Code != http.StatusUnauthorized || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("%s %s (tok=%q) = %d cc=%q, want 401 no-store", ep.method, ep.path, tok, rec.Code, rec.Header().Get("Cache-Control"))
			}
		}
	}
}

func TestActivityControlLossOnDisconnectAndHeartbeatExpiryHaltsRemoteInput(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 12, 18, 13, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	st, err := openStore(testPrivateDir(t), clock)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer st.Close()
	srv, err := newServer(st, ServerConfig{
		OwnerToken: testOwnerToken,
		Now:        clock,
	})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Bind connection and create a session with remote input allowed, initially unattached (fail closed!).
	if rec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/connections/desktop/select", testOwnerToken, map[string]any{
		"account": "desktop-acct-1", "label": "Office Desktop", "device": "laptop",
	}); rec.Code != http.StatusOK {
		t.Fatalf("select desktop conn = %d %s", rec.Code, rec.Body.String())
	}

	createRec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/activity/sessions", testOwnerToken, map[string]any{
		"kind":                 "desktop",
		"connection":           "desktop",
		"account":              "desktop-acct-1",
		"generation":           1,
		"target_id":            "office-desk-1",
		"target_label":         "Office Desktop",
		"remote_input_allowed": true,
		"attach_control":       false,
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create session = %d %s", createRec.Code, createRec.Body.String())
	}
	var sess actSession
	_ = json.Unmarshal(createRec.Body.Bytes(), &sess)
	if sess.RemoteInputEnabled {
		t.Fatal("remote input must stay disabled before an owner control channel attaches")
	}

	// Attempting remote input before attaching control fails closed (409).
	if rec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/activity/sessions/"+sess.ID+"/input", testOwnerToken, map[string]any{
		"kind": "mouse_move", "detail": "x=10 y=20",
	}); rec.Code != http.StatusConflict {
		t.Fatalf("unattached remote input = %d, want 409", rec.Code)
	}

	// Register live worker cancel hook to assert immediate cancellation on control loss.
	workerCancelled := make(chan error, 1)
	workerCtx, cancelWorker := context.WithCancelCause(context.Background())
	srv.activity.RegisterSessionCancel(sess.ID, cancelWorker)
	go func() {
		<-workerCtx.Done()
		workerCancelled <- context.Cause(workerCtx)
	}()

	// Open strictly read-only live SSE stream watching this session -> MUST NOT mutate state or enable remote input on GET!
	streamCtx, cancelStream := context.WithCancel(context.Background())
	streamReq, err := http.NewRequestWithContext(streamCtx, http.MethodGet, ts.URL+"/api/activity/stream?session="+sess.ID, nil)
	if err != nil {
		t.Fatalf("new SSE req: %v", err)
	}
	streamReq.Header.Set("Authorization", "Bearer "+testOwnerToken)
	resp, err := ts.Client().Do(streamReq)
	if err != nil {
		t.Fatalf("open SSE stream: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status = %d", resp.StatusCode)
	}
	// Read first SSE data frame confirming stream is live.
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "data: ") {
		t.Fatalf("first SSE line = %q err=%v", line, err)
	}
	if gotSess, ok := srv.activity.GetSession(sess.ID); !ok || gotSess.ControlAttached || gotSess.RemoteInputEnabled {
		t.Fatalf("GET /api/activity/stream mutated control state: %+v", gotSess)
	}
	if rec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/activity/sessions/"+sess.ID+"/input", testOwnerToken, map[string]any{
		"kind": "mouse_move", "detail": "must-fail-before-attach",
	}); rec.Code != http.StatusConflict {
		t.Fatalf("remote input after read-only SSE GET without POST /attach = %d, want 409", rec.Code)
	}

	// Explicitly attach owner control via authenticated POST /api/activity/sessions/{id}/attach!
	attachRec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/activity/sessions/"+sess.ID+"/attach", testOwnerToken, map[string]any{})
	if attachRec.Code != http.StatusOK {
		t.Fatalf("POST /attach = %d %s", attachRec.Code, attachRec.Body.String())
	}

	// While owner control is attached and stream is connected, remote input succeeds.
	if rec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/activity/sessions/"+sess.ID+"/input", testOwnerToken, map[string]any{
		"kind": "mouse_move", "detail": "x=50 y=60",
	}); rec.Code != http.StatusOK {
		t.Fatalf("attached remote input = %d %s", rec.Code, rec.Body.String())
	}

	// Disconnect owner SSE stream -> control loss MUST immediately halt remote input and cancel worker!
	cancelStream()
	_ = resp.Body.Close()

	select {
	case cause := <-workerCancelled:
		if !errors.Is(cause, errActControlStopped) {
			t.Fatalf("worker cancel cause = %v, want errActControlStopped", cause)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("worker was not cancelled on owner control stream disconnect")
	}

	// Any further remote mouse input after disconnect fails closed with 409!
	if rec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/activity/sessions/"+sess.ID+"/input", testOwnerToken, map[string]any{
		"kind": "mouse_click", "detail": "left",
	}); rec.Code != http.StatusConflict {
		t.Fatalf("remote input after disconnect = %d, want 409", rec.Code)
	}
	stoppedSess, ok := srv.activity.GetSession(sess.ID)
	if !ok || stoppedSess.State != actStateStopped || !stoppedSess.ControlLost || stoppedSess.RemoteInputEnabled || stoppedSess.InputCount != 1 {
		t.Fatalf("session after disconnect = %+v", stoppedSess)
	}

	// Second session: verify heartbeat expiry also fails closed and stops input immediately.
	createRec2 := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/activity/sessions", testOwnerToken, map[string]any{
		"kind":                 "desktop",
		"connection":           "desktop",
		"account":              "desktop-acct-1",
		"generation":           1,
		"target_id":            "office-desk-2",
		"target_label":         "Office Desktop 2",
		"remote_input_allowed": true,
		"attach_control":       true,
		"heartbeat_ms":         5000,
	})
	var sess2 actSession
	_ = json.Unmarshal(createRec2.Body.Bytes(), &sess2)

	// Within 5s heartbeat: input allowed.
	if rec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/activity/sessions/"+sess2.ID+"/input", testOwnerToken, map[string]any{
		"kind": "mouse_move",
	}); rec.Code != http.StatusOK {
		t.Fatalf("input within heartbeat = %d %s", rec.Code, rec.Body.String())
	}

	// Advance synthetic clock past 5s heartbeat deadline -> input rejected and session stopped.
	mu.Lock()
	now = now.Add(6 * time.Second)
	mu.Unlock()
	if rec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/activity/sessions/"+sess2.ID+"/input", testOwnerToken, map[string]any{
		"kind": "mouse_move",
	}); rec.Code != http.StatusConflict {
		t.Fatalf("input after heartbeat expiry = %d, want 409", rec.Code)
	}
	s2After, _ := srv.activity.GetSession(sess2.ID)
	if s2After.State != actStateStopped || !s2After.ControlLost || s2After.RemoteInputEnabled || s2After.InputCount != 1 {
		t.Fatalf("session after heartbeat expiry = %+v", s2After)
	}
}

func TestActivityAccountReplacementIdenticalLabelTargetSelectionAndHandback(t *testing.T) {
	st, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer st.Close()
	var calendarWrites atomic.Int32
	srv, err := newServer(st, ServerConfig{
		OwnerToken: testOwnerToken,
		ActionDispatcher: func(ctx context.Context, intentID string, action policy.Action) (string, error) {
			calendarWrites.Add(1)
			return "calendar-updated:" + action.Account, nil
		},
	})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	defer srv.Close()
	h := srv.Handler()

	// 1. Bind "calendar" to acct-A with display label "primary calendar" (gen 1).
	if rec := testJSONReq(t, h, http.MethodPost, "/api/connections/calendar/select", testOwnerToken, map[string]any{
		"account": "acct-A", "label": "primary calendar", "origin": "https://cal.example.test",
	}); rec.Code != http.StatusOK {
		t.Fatalf("select cal A = %d %s", rec.Code, rec.Body.String())
	}
	// Grant acct-A gen 1.
	if rec := testJSONReq(t, h, http.MethodPost, "/api/policy/grants", testOwnerToken, map[string]any{
		"id": "cal-grant-A", "connection": "calendar", "account": "acct-A", "generation": 1,
		"operation": "organize_private_calendar", "target": "primary calendar", "ttl_seconds": 3600,
	}); rec.Code != http.StatusCreated {
		t.Fatalf("grant cal A = %d %s", rec.Code, rec.Body.String())
	}

	// Start active session on acct-A and test login/MFA handback first.
	sessRec := testJSONReq(t, h, http.MethodPost, "/api/activity/sessions", testOwnerToken, map[string]any{
		"kind": "calendar", "connection": "calendar", "account": "acct-A", "generation": 1,
		"target_id": "primary calendar", "target_label": "primary calendar",
		"remote_input_allowed": true, "attach_control": true,
	})
	if sessRec.Code != http.StatusCreated {
		t.Fatalf("start session = %d %s", sessRec.Code, sessRec.Body.String())
	}
	var sess actSession
	_ = json.Unmarshal(sessRec.Body.Bytes(), &sess)

	// Request MFA handback -> remote input disabled, input returns 409, owner resumes cleanly.
	hbRec := testJSONReq(t, h, http.MethodPost, "/api/activity/sessions/"+sess.ID+"/handback", testOwnerToken, map[string]any{
		"reason": "mfa", "note": "Approve 2FA prompt on account",
	})
	if hbRec.Code != http.StatusOK {
		t.Fatalf("handback = %d %s", hbRec.Code, hbRec.Body.String())
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/activity/sessions/"+sess.ID+"/input", testOwnerToken, map[string]any{
		"kind": "mouse_click",
	}); rec.Code != http.StatusConflict {
		t.Fatalf("input during handback = %d, want 409", rec.Code)
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/activity/sessions/"+sess.ID+"/resume", testOwnerToken, map[string]any{
		"enable_remote_input": true,
	}); rec.Code != http.StatusOK {
		t.Fatalf("resume after handback = %d %s", rec.Code, rec.Body.String())
	}

	// Register live cancel channel on active session, then REPLACE account A with account B (IDENTICAL display name "primary calendar").
	navCancelled := make(chan error, 1)
	navCtx, cancelNav := context.WithCancelCause(context.Background())
	srv.activity.RegisterSessionCancel(sess.ID, cancelNav)
	go func() {
		<-navCtx.Done()
		navCancelled <- context.Cause(navCtx)
	}()

	repRec := testJSONReq(t, h, http.MethodPost, "/api/connections/calendar/replace", testOwnerToken, map[string]any{
		"account": "acct-B", "label": "primary calendar", "target_id": "primary calendar",
	})
	if repRec.Code != http.StatusOK {
		t.Fatalf("replace calendar = %d %s", repRec.Code, repRec.Body.String())
	}

	// Active session MUST cancel immediately.
	select {
	case cause := <-navCancelled:
		if !errors.Is(cause, errActReselectRequired) {
			t.Fatalf("cancel cause = %v, want errActReselectRequired", cause)
		}
	case <-time.After(time.Second):
		t.Fatal("active session was not halted on account replacement")
	}

	// Activity exposes stopped target (acct-A gen 1) AND replacement candidate (acct-B gen 2).
	gotSessRec := testJSONReq(t, h, http.MethodGet, "/api/activity/sessions/"+sess.ID, testOwnerToken, nil)
	var halted actSession
	_ = json.Unmarshal(gotSessRec.Body.Bytes(), &halted)
	if halted.State != actStateReselectRequired || halted.RemoteInputEnabled {
		t.Fatalf("halted session = %+v, want reselect_required with remote input disabled", halted)
	}
	if halted.StoppedTarget == nil || halted.StoppedTarget.Account != "acct-A" || halted.StoppedTarget.Generation != 1 || halted.StoppedTarget.Label != "primary calendar" {
		t.Fatalf("StoppedTarget = %+v", halted.StoppedTarget)
	}
	if halted.ReplacementCandidate == nil || halted.ReplacementCandidate.Account != "acct-B" || halted.ReplacementCandidate.Generation != 2 || halted.ReplacementCandidate.Label != "primary calendar" {
		t.Fatalf("ReplacementCandidate = %+v", halted.ReplacementCandidate)
	}

	// Queued action for acct-A (gen 1) AND ungranted action for acct-B (gen 2) BOTH leave calendars untouched!
	if rec := testJSONReq(t, h, http.MethodPost, "/api/actions/execute", testOwnerToken, map[string]any{
		"intent_id": "cal-old-A",
		"action": policy.Action{
			Operation: "organize_private_calendar", Connection: "calendar", Account: "acct-A", Generation: 1,
			Origin: "https://cal.example.test",
			Target: "primary calendar", Payload: "move meeting", Owner: "owner", Effect: true,
		},
	}); rec.Code != http.StatusConflict {
		t.Fatalf("stale acct-A execute = %d %s, want 409", rec.Code, rec.Body.String())
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/actions/execute", testOwnerToken, map[string]any{
		"intent_id": "cal-ungranted-B",
		"action": policy.Action{
			Operation: "organize_private_calendar", Connection: "calendar", Account: "acct-B", Generation: 2,
			Origin: "https://cal.example.test",
			Target: "primary calendar", Payload: "move meeting", Owner: "owner", Effect: true,
		},
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("ungranted acct-B execute = %d %s, want 403", rec.Code, rec.Body.String())
	}
	if calendarWrites.Load() != 0 {
		t.Fatalf("calendars mutated before explicit reselection: writes=%d", calendarWrites.Load())
	}

	// Owner explicitly selects replacement target acct-B (gen 2) with fresh grant!
	selRec := testJSONReq(t, h, http.MethodPost, "/api/activity/sessions/"+sess.ID+"/select-target", testOwnerToken, map[string]any{
		"account": "acct-B", "generation": 2, "target_id": "primary calendar", "target_label": "primary calendar",
		"grant": true, "enable_remote_input": false,
	})
	if selRec.Code != http.StatusOK {
		t.Fatalf("select replacement target = %d %s", selRec.Code, selRec.Body.String())
	}
	var resumed actSession
	_ = json.Unmarshal(selRec.Body.Bytes(), &resumed)
	if resumed.State != actStateActive || resumed.Account != "acct-B" || resumed.Generation != 2 || resumed.GrantID == "" {
		t.Fatalf("reselected session = %+v", resumed)
	}

	// Now executing on acct-B gen 2 succeeds cleanly using the fresh owner grant!
	execB := testJSONReq(t, h, http.MethodPost, "/api/actions/execute", testOwnerToken, map[string]any{
		"intent_id": "cal-fresh-B",
		"action": policy.Action{
			Operation: "organize_private_calendar", Connection: "calendar", Account: "acct-B", Generation: 2,
			Origin: "https://cal.example.test",
			Target: "primary calendar", Payload: "move meeting", Owner: "owner", Effect: true,
		},
	})
	if execB.Code != http.StatusOK || calendarWrites.Load() != 1 {
		t.Fatalf("fresh acct-B execute = %d %s writes=%d", execB.Code, execB.Body.String(), calendarWrites.Load())
	}
}
