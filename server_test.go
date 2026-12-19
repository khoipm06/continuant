package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

const (
	testOwnerToken  = "owner-secret-token-1234567890"
	testDeviceToken = "device-secret-token-0987654321"
)

func testJSONReq(t *testing.T, handler http.Handler, method, target, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		reader = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, target, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func waitForGoal(t *testing.T, store *Store, id string, cond func(GoalView) bool) GoalView {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, g := range store.ListGoals() {
			if g.ID == id && cond(g) {
				return g
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, g := range store.ListGoals() {
		if g.ID == id {
			t.Fatalf("timed out waiting for goal %s; last state=%+v", id, g)
		}
	}
	t.Fatalf("timed out waiting for goal %s: not found", id)
	return GoalView{}
}

func TestValidateServerTokens(t *testing.T) {
	if err := validateServerTokens("", ""); err == nil {
		t.Fatal("expected error for empty owner token")
	}
	if err := validateServerTokens("short-token", ""); err == nil {
		t.Fatal("expected error for short owner token")
	}
	if err := validateServerTokens(testOwnerToken, "short-device"); err == nil {
		t.Fatal("expected error for short device token")
	}
	if err := validateServerTokens(testOwnerToken, testOwnerToken); err == nil {
		t.Fatal("expected error when owner and device tokens match")
	}
	if err := validateServerTokens(testOwnerToken, ""); err != nil {
		t.Fatalf("valid owner token without device failed: %v", err)
	}
	if err := validateServerTokens(testOwnerToken, testDeviceToken); err != nil {
		t.Fatalf("valid distinct tokens failed: %v", err)
	}
}

func TestAuthSeparationAndValidation(t *testing.T) {
	store, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer store.Close()

	srv, err := newServer(store, ServerConfig{
		OwnerToken:  testOwnerToken,
		DeviceToken: testDeviceToken,
		UIHTML:      []byte("<!doctype html><html><body>continuant</body></html>"),
		Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
			return Decision{Action: "wait"}, nil
		},
		FetchPage: func(ctx context.Context, raw string) (string, error) {
			return "ok", nil
		},
	})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	h := srv.Handler()

	// UI served unauthenticated on GET /.
	uiRec := testJSONReq(t, h, http.MethodGet, "/", "", nil)
	if uiRec.Code != http.StatusOK || !strings.Contains(uiRec.Body.String(), "continuant") {
		t.Fatalf("GET / = %d %q", uiRec.Code, uiRec.Body.String())
	}
	if ct := uiRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("GET / Content-Type = %q", ct)
	}

	// Owner API rejects missing auth, wrong token, and device token.
	for _, tok := range []string{"", "wrong-token-12345678901234567890", testDeviceToken} {
		rec := testJSONReq(t, h, http.MethodGet, "/api/goals", tok, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET /api/goals with token %q: status=%d want 401", tok, rec.Code)
		}
		var errBody map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil || errBody["error"] == "" {
			t.Fatalf("expected JSON error body, got %q", rec.Body.String())
		}
	}

	// Device API rejects missing auth, wrong token, and owner token.
	for _, tok := range []string{"", "wrong-token-12345678901234567890", testOwnerToken} {
		rec := testJSONReq(t, h, http.MethodGet, "/api/device/job", tok, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET /api/device/job with token %q: status=%d want 401", tok, rec.Code)
		}
	}

	// Empty list is JSON array [], not null.
	listRec := testJSONReq(t, h, http.MethodGet, "/api/goals", testOwnerToken, nil)
	if listRec.Code != http.StatusOK || strings.TrimSpace(listRec.Body.String()) != "[]" {
		t.Fatalf("GET /api/goals = %d %q, want []", listRec.Code, listRec.Body.String())
	}

	// Input validation on POST /api/goals (including non-public URL rejection via validatePublicHTTPSURL).
	badPayloads := []map[string]any{
		{"goal": "", "interval": 300},
		{"goal": "x", "interval": 59},
		{"goal": "x", "interval": 604801},
		{"goal": "x", "url": "http://example.com", "interval": 300},
		{"goal": "x", "url": "file:///etc/passwd", "interval": 300},
		{"goal": "x", "url": "https://user:pass@example.com", "interval": 300},
		{"goal": "x", "url": "https://localhost/admin", "interval": 300},
		{"goal": "x", "url": "https://127.0.0.1/secret", "interval": 300},
		{"goal": "x", "url": "https://169.254.169.254/latest/meta-data/", "interval": 300},
		{"goal": "x", "url": "https://10.0.0.1/internal", "interval": 300},
		{"goal": "x", "url": "https://[::1]/loopback", "interval": 300},
		{"goal": "x", "url": "https://service.internal/api", "interval": 300},
		{"goal": "x", "url": "https://127.1/short", "interval": 300},
	}
	for _, p := range badPayloads {
		rec := testJSONReq(t, h, http.MethodPost, "/api/goals", testOwnerToken, p)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /api/goals %v: status=%d want 400", p, rec.Code)
		}
	}

	// Default device=false and opt-in device=true are returned on POST and GET.
	defRec := testJSONReq(t, h, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "default-device", "interval": 300,
	})
	if defRec.Code != http.StatusCreated {
		t.Fatalf("POST default-device = %d %s", defRec.Code, defRec.Body.String())
	}
	var defRaw map[string]any
	if err := json.Unmarshal(defRec.Body.Bytes(), &defRaw); err != nil {
		t.Fatalf("unmarshal default-device: %v", err)
	}
	if devVal, ok := defRaw["device"].(bool); !ok || devVal {
		t.Fatalf("default-device json device = %v (present=%v), want false", defRaw["device"], ok)
	}

	optRec := testJSONReq(t, h, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "optin-device", "interval": 300, "device": true,
	})
	if optRec.Code != http.StatusCreated {
		t.Fatalf("POST optin-device = %d %s", optRec.Code, optRec.Body.String())
	}
	var optView GoalView
	if err := json.Unmarshal(optRec.Body.Bytes(), &optView); err != nil || !optView.Device {
		t.Fatalf("optin-device view = %+v err=%v, want Device=true", optView, err)
	}

	// Unknown /api route and wrong method return JSON error.
	nfRec := testJSONReq(t, h, http.MethodGet, "/api/unknown", testOwnerToken, nil)
	if nfRec.Code != http.StatusNotFound || !strings.Contains(nfRec.Body.String(), `"error"`) {
		t.Fatalf("GET /api/unknown = %d %q", nfRec.Code, nfRec.Body.String())
	}
	maRec := testJSONReq(t, h, http.MethodDelete, "/api/goals", testOwnerToken, nil)
	if maRec.Code != http.StatusMethodNotAllowed || !strings.Contains(maRec.Body.String(), `"error"`) {
		t.Fatalf("DELETE /api/goals = %d %q", maRec.Code, maRec.Body.String())
	}
}

func TestGoalReviewBrowseOriginAndBounds(t *testing.T) {
	store, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer store.Close()

	var fetchMu sync.Mutex
	var fetchedURLs []string
	var maxSeenEvidence int

	srv, err := newServer(store, ServerConfig{
		OwnerToken: testOwnerToken,
		FetchPage: func(ctx context.Context, raw string) (string, error) {
			fetchMu.Lock()
			fetchedURLs = append(fetchedURLs, raw)
			fetchMu.Unlock()
			if strings.HasSuffix(raw, "/details") {
				return "DETAILS:" + strings.Repeat("é", 4000), nil
			}
			return "INITIAL:" + strings.Repeat("a", 15000), nil
		},
		Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
			fetchMu.Lock()
			if len(evidence) > maxSeenEvidence {
				maxSeenEvidence = len(evidence)
			}
			fetchMu.Unlock()
			if !utf8.ValidString(evidence) {
				return Decision{}, fmt.Errorf("invalid utf-8 evidence")
			}
			if len(evidence) > coordMaxEvidenceBytes {
				return Decision{}, fmt.Errorf("evidence exceeded 12KB: %d", len(evidence))
			}

			switch goal {
			case "same-origin":
				if !strings.Contains(evidence, "DETAILS:") {
					return Decision{Action: "browse", Text: "https://example.com:443/details"}, nil
				}
				return Decision{Action: "report", Text: "Found updated details."}, nil
			case "cross-origin":
				return Decision{Action: "browse", Text: "https://evil.example/steal"}, nil
			case "no-url-browse":
				return Decision{Action: "browse", Text: "https://example.com/page"}, nil
			case "no-device-read":
				return Decision{Action: "read", Text: "notes.md"}, nil
			case "too-many-steps":
				return Decision{Action: "browse", Text: "https://example.com/details"}, nil
			default:
				return Decision{Action: "wait"}, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	srv.Start()
	defer srv.Close()

	create := func(goal, rawURL string, allowDevice bool) string {
		payload := map[string]any{
			"goal":     goal,
			"url":      rawURL,
			"interval": 300,
		}
		if allowDevice {
			payload["device"] = true
		}
		rec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/goals", testOwnerToken, payload)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %q failed: %d %s", goal, rec.Code, rec.Body.String())
		}
		var view GoalView
		if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
			t.Fatalf("decode view: %v", err)
		}
		return view.ID
	}

	// 1. Same-origin browse + bounded 12KB evidence + report.
	idOK := create("same-origin", "https://example.com/index", false)
	gOK := waitForGoal(t, store, idOK, func(g GoalView) bool {
		return g.State == coordStateWaiting && g.Result == "Found updated details."
	})
	if len(gOK.History) != 1 || gOK.Error != "" {
		t.Fatalf("same-origin goal = %+v", gOK)
	}
	if maxSeenEvidence > coordMaxEvidenceBytes || maxSeenEvidence == 0 {
		t.Fatalf("maxSeenEvidence = %d, want in (0, %d]", maxSeenEvidence, coordMaxEvidenceBytes)
	}

	// 2. Cross-origin browse blocked without fetching third-party domain.
	idCross := create("cross-origin", "https://example.com/index", false)
	gCross := waitForGoal(t, store, idCross, func(g GoalView) bool { return g.State == coordStateFailed })
	if !strings.Contains(gCross.Error, "origin") {
		t.Fatalf("cross-origin error = %q, want origin mismatch", gCross.Error)
	}
	fetchMu.Lock()
	for _, u := range fetchedURLs {
		if strings.Contains(u, "evil.example") {
			t.Fatalf("third-party domain was fetched: %s", u)
		}
	}
	fetchMu.Unlock()

	// 3. Browse with no goal URL fails clearly.
	idNoURL := create("no-url-browse", "", false)
	gNoURL := waitForGoal(t, store, idNoURL, func(g GoalView) bool { return g.State == coordStateFailed })
	if !strings.Contains(gNoURL.Error, "no configured url") {
		t.Fatalf("no-url-browse error = %q", gNoURL.Error)
	}

	// 4. Read with device opt-in granted but no device token configured fails clearly.
	idNoDev := create("no-device-read", "", true)
	gNoDev := waitForGoal(t, store, idNoDev, func(g GoalView) bool { return g.State == coordStateFailed })
	if !strings.Contains(gNoDev.Error, "no device token") {
		t.Fatalf("no-device-read error = %q", gNoDev.Error)
	}

	// 5. Exceeding 6 decisions fails clearly.
	idLoop := create("too-many-steps", "https://example.com/index", false)
	gLoop := waitForGoal(t, store, idLoop, func(g GoalView) bool { return g.State == coordStateFailed })
	if !strings.Contains(gLoop.Error, "maximum 6 decisions") {
		t.Fatalf("too-many-steps error = %q", gLoop.Error)
	}
}

func TestDeviceReadRestartIndependentWorkAndStale409(t *testing.T) {
	dir := testPrivateDir(t)

	decideFn := func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
		switch goal {
		case "needs-laptop":
			if !strings.Contains(evidence, "notes.md") && !strings.Contains(evidence, "agenda:") {
				return Decision{Action: "read", Text: "notes.md"}, nil
			}
			return Decision{Action: "report", Text: "Laptop evidence: " + strings.TrimSpace(evidence)}, nil
		case "server-only":
			return Decision{Action: "report", Text: "Server work completed independently."}, nil
		case "bad-path":
			return Decision{Action: "read", Text: "../secret.txt"}, nil
		default:
			return Decision{Action: "wait"}, nil
		}
	}

	// First server instance.
	store1, err := openStore(dir, nil)
	if err != nil {
		t.Fatalf("openStore 1: %v", err)
	}
	srv1, err := newServer(store1, ServerConfig{
		OwnerToken:  testOwnerToken,
		DeviceToken: testDeviceToken,
		JobLease:    50 * time.Millisecond,
		Decide:      decideFn,
		FetchPage:   func(ctx context.Context, raw string) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatalf("newServer 1: %v", err)
	}
	srv1.Start()

	// Create goal requiring laptop (device:true), independent server goal, and invalid-path goal (device:true).
	recLaptop := testJSONReq(t, srv1.Handler(), http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "needs-laptop", "interval": 300, "device": true,
	})
	var gLaptop GoalView
	_ = json.Unmarshal(recLaptop.Body.Bytes(), &gLaptop)

	recServer := testJSONReq(t, srv1.Handler(), http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "server-only", "interval": 300,
	})
	var gServer GoalView
	_ = json.Unmarshal(recServer.Body.Bytes(), &gServer)

	recBadPath := testJSONReq(t, srv1.Handler(), http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "bad-path", "interval": 300, "device": true,
	})
	var gBadPath GoalView
	_ = json.Unmarshal(recBadPath.Body.Bytes(), &gBadPath)

	// Wait for laptop goal to enter waiting while server-only goal completes independently.
	waitingLaptop := waitForGoal(t, store1, gLaptop.ID, func(g GoalView) bool { return g.State == coordStateWaiting })
	if !waitingLaptop.Device || waitingLaptop.Pending != "notes.md" || waitingLaptop.Next != "" {
		t.Fatalf("waiting laptop goal = %+v, want device=true pending=notes.md next=''", waitingLaptop)
	}
	doneServer := waitForGoal(t, store1, gServer.ID, func(g GoalView) bool {
		return g.State == coordStateWaiting && g.Result == "Server work completed independently."
	})
	if doneServer.Pending != "" || doneServer.Next == "" {
		t.Fatalf("scheduled server goal = %+v, want pending='' and non-empty RFC3339 next", doneServer)
	}
	if _, err := time.Parse(time.RFC3339, doneServer.Next); err != nil {
		t.Fatalf("scheduled server goal next %q is not RFC3339: %v", doneServer.Next, err)
	}
	waitForGoal(t, store1, gBadPath.ID, func(g GoalView) bool {
		return g.State == coordStateFailed && strings.Contains(g.Error, "traversal")
	})

	// Laptop polls job once, then server restarts before laptop posts result.
	jobRec1 := testJSONReq(t, srv1.Handler(), http.MethodGet, "/api/device/job", testDeviceToken, nil)
	if jobRec1.Code != http.StatusOK {
		t.Fatalf("GET /api/device/job = %d %s", jobRec1.Code, jobRec1.Body.String())
	}
	var job1 deviceJobResponse
	_ = json.Unmarshal(jobRec1.Body.Bytes(), &job1)
	if job1.ID == "" || job1.Path != "notes.md" {
		t.Fatalf("unexpected job1: %+v", job1)
	}

	// Second immediate poll within lease returns 204.
	if rec204 := testJSONReq(t, srv1.Handler(), http.MethodGet, "/api/device/job", testDeviceToken, nil); rec204.Code != http.StatusNoContent {
		t.Fatalf("second poll within lease = %d, want 204", rec204.Code)
	}

	// Restart server.
	srv1.Close()
	_ = store1.Close()

	store2, err := openStore(dir, nil)
	if err != nil {
		t.Fatalf("openStore 2: %v", err)
	}
	defer store2.Close()
	if err := store2.Recover(true); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	srv2, err := newServer(store2, ServerConfig{
		OwnerToken:  testOwnerToken,
		DeviceToken: testDeviceToken,
		Decide:      decideFn,
		FetchPage:   func(ctx context.Context, raw string) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatalf("newServer 2: %v", err)
	}
	srv2.Start()
	defer srv2.Close()

	// After restart, same job ID is available immediately.
	jobRec2 := testJSONReq(t, srv2.Handler(), http.MethodGet, "/api/device/job", testDeviceToken, nil)
	if jobRec2.Code != http.StatusOK {
		t.Fatalf("GET /api/device/job after restart = %d", jobRec2.Code)
	}
	var job2 deviceJobResponse
	_ = json.Unmarshal(jobRec2.Body.Bytes(), &job2)
	if job2.ID != job1.ID || job2.Path != "notes.md" {
		t.Fatalf("job after restart = %+v, want ID %q", job2, job1.ID)
	}

	// Oversized device text rejected with 413.
	bigRec := testJSONReq(t, srv2.Handler(), http.MethodPost, "/api/device/result", testDeviceToken, map[string]any{
		"id":   job2.ID,
		"text": strings.Repeat("x", coordMaxDeviceTextBytes+1),
	})
	if bigRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized device result = %d, want 413", bigRec.Code)
	}

	// Submit valid result -> 200 OK and goal completes.
	resRec := testJSONReq(t, srv2.Handler(), http.MethodPost, "/api/device/result", testDeviceToken, map[string]any{
		"id":   job2.ID,
		"text": "agenda: release review at 3pm",
	})
	if resRec.Code != http.StatusOK {
		t.Fatalf("POST /api/device/result = %d %s", resRec.Code, resRec.Body.String())
	}
	done := waitForGoal(t, store2, gLaptop.ID, func(g GoalView) bool {
		return g.State == coordStateWaiting && strings.Contains(g.Result, "agenda: release review")
	})
	if len(done.History) != 1 {
		t.Fatalf("completed laptop goal = %+v", done)
	}

	// Duplicate submission of same job ID returns 409.
	dupRec := testJSONReq(t, srv2.Handler(), http.MethodPost, "/api/device/result", testDeviceToken, map[string]any{
		"id":   job2.ID,
		"text": "duplicate",
	})
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("duplicate device result = %d, want 409", dupRec.Code)
	}

	// Unknown job ID returns 409.
	unkRec := testJSONReq(t, srv2.Handler(), http.MethodPost, "/api/device/result", testDeviceToken, map[string]any{
		"id":   "nonexistent-job-id",
		"text": "stale",
	})
	if unkRec.Code != http.StatusConflict {
		t.Fatalf("unknown device result = %d, want 409", unkRec.Code)
	}

	// Pause invalidates pending device job -> late result gets 409.
	testJSONReq(t, srv2.Handler(), http.MethodPost, "/api/goals/"+gLaptop.ID+"/run", testOwnerToken, nil)
	waitForGoal(t, store2, gLaptop.ID, func(g GoalView) bool { return g.State == coordStateWaiting })
	jobRec3 := testJSONReq(t, srv2.Handler(), http.MethodGet, "/api/device/job", testDeviceToken, nil)
	var job3 deviceJobResponse
	_ = json.Unmarshal(jobRec3.Body.Bytes(), &job3)
	if job3.ID == "" || job3.ID == job2.ID {
		t.Fatalf("expected fresh unique job id, got %q (prev %q)", job3.ID, job2.ID)
	}

	pauseRec := testJSONReq(t, srv2.Handler(), http.MethodPost, "/api/goals/"+gLaptop.ID+"/pause", testOwnerToken, nil)
	if pauseRec.Code != http.StatusOK {
		t.Fatalf("pause = %d", pauseRec.Code)
	}
	lateRec := testJSONReq(t, srv2.Handler(), http.MethodPost, "/api/device/result", testDeviceToken, map[string]any{
		"id":   job3.ID,
		"text": "late result after pause",
	})
	if lateRec.Code != http.StatusConflict {
		t.Fatalf("late result after pause = %d, want 409", lateRec.Code)
	}
}

func TestStaleWorkerResultsDiscardedOnPauseRunDeleteAndDuplicateSuppression(t *testing.T) {
	store, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer store.Close()

	startedFirst := make(chan struct{}, 1)
	releaseFirst := make(chan struct{})
	var callNum atomic.Int32

	srv, err := newServer(store, ServerConfig{
		OwnerToken: testOwnerToken,
		Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
			n := callNum.Add(1)
			if goal == "slow-pause" && n == 1 {
				startedFirst <- struct{}{}
				<-releaseFirst
				// Deliberately ignore ctx.Err() to verify store revision guard!
				return Decision{Action: "report", Text: "stale worker report"}, nil
			}
			return Decision{Action: "report", Text: "same report"}, nil
		},
		FetchPage: func(ctx context.Context, raw string) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	srv.Start()
	defer srv.Close()

	// 1. Pause while worker is in flight; stale worker finishing must not overwrite paused state.
	rec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "slow-pause", "interval": 300,
	})
	var g GoalView
	_ = json.Unmarshal(rec.Body.Bytes(), &g)

	<-startedFirst
	pauseRec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/goals/"+g.ID+"/pause", testOwnerToken, nil)
	if pauseRec.Code != http.StatusOK {
		t.Fatalf("pause = %d", pauseRec.Code)
	}
	close(releaseFirst)
	time.Sleep(50 * time.Millisecond)

	var afterPause GoalView
	for _, item := range store.ListGoals() {
		if item.ID == g.ID {
			afterPause = item
		}
	}
	if afterPause.State != coordStatePaused || afterPause.Result != "" || len(afterPause.History) != 0 {
		t.Fatalf("stale worker mutated paused goal: %+v", afterPause)
	}

	// 2. Resume runs cleanly, and a second manual run with identical report suppresses duplicates.
	resRec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/goals/"+g.ID+"/resume", testOwnerToken, nil)
	if resRec.Code != http.StatusOK {
		t.Fatalf("resume = %d", resRec.Code)
	}
	waitForGoal(t, store, g.ID, func(item GoalView) bool {
		return item.State == coordStateWaiting && item.Result == "same report"
	})

	runRec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/goals/"+g.ID+"/run", testOwnerToken, nil)
	if runRec.Code != http.StatusOK {
		t.Fatalf("run = %d", runRec.Code)
	}
	// Wait until run finishes and returns to waiting.
	waitForGoal(t, store, g.ID, func(item GoalView) bool {
		return item.State == coordStateWaiting && callNum.Load() >= 3
	})
	for _, item := range store.ListGoals() {
		if item.ID == g.ID {
			if len(item.History) != 1 {
				t.Fatalf("duplicate report added history entry: %+v", item.History)
			}
		}
	}

	// 3. Delete removes goal cleanly.
	delRec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/goals/"+g.ID+"/delete", testOwnerToken, nil)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete = %d %s", delRec.Code, delRec.Body.String())
	}
	if len(store.ListGoals()) != 0 {
		t.Fatalf("expected 0 goals after delete, got %d", len(store.ListGoals()))
	}
}

func TestStaleWorkerDiscardedOnManualRunSupersede(t *testing.T) {
	store, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer store.Close()

	startedFirst := make(chan struct{}, 1)
	releaseFirst := make(chan struct{})
	var callNum atomic.Int32

	srv, err := newServer(store, ServerConfig{
		OwnerToken: testOwnerToken,
		Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
			if callNum.Add(1) == 1 {
				startedFirst <- struct{}{}
				<-releaseFirst
				return Decision{Action: "report", Text: "stale report"}, nil
			}
			return Decision{Action: "report", Text: "fresh report"}, nil
		},
		FetchPage: func(ctx context.Context, raw string) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	srv.Start()
	defer srv.Close()

	rec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "supersede-me", "interval": 300,
	})
	var g GoalView
	_ = json.Unmarshal(rec.Body.Bytes(), &g)

	<-startedFirst
	runRec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/goals/"+g.ID+"/run", testOwnerToken, nil)
	if runRec.Code != http.StatusOK {
		t.Fatalf("run = %d", runRec.Code)
	}

	waitForGoal(t, store, g.ID, func(item GoalView) bool {
		return item.State == coordStateWaiting && item.Result == "fresh report"
	})

	// Now let the superseded first worker finish; it must NOT overwrite the fresh report.
	close(releaseFirst)
	time.Sleep(50 * time.Millisecond)

	for _, item := range store.ListGoals() {
		if item.ID == g.ID {
			if item.Result != "fresh report" || len(item.History) != 1 {
				t.Fatalf("superseded worker overwrote state: %+v", item)
			}
		}
	}
}

func TestScheduledReviewWakeAndWaitAction(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	store, err := openStore(testPrivateDir(t), clock)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer store.Close()

	var calls atomic.Int32
	srv, err := newServer(store, ServerConfig{
		OwnerToken: testOwnerToken,
		Now:        clock,
		Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
			switch calls.Add(1) {
			case 1:
				return Decision{Action: "report", Text: "initial finding"}, nil
			case 2:
				if previous != "initial finding" {
					return Decision{}, fmt.Errorf("expected previous report, got %q", previous)
				}
				return Decision{Action: "wait"}, nil
			default:
				return Decision{Action: "report", Text: "second finding"}, nil
			}
		},
		FetchPage: func(ctx context.Context, raw string) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	srv.Start()
	defer srv.Close()

	rec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "periodic watch", "interval": 60,
	})
	var g GoalView
	_ = json.Unmarshal(rec.Body.Bytes(), &g)

	waitForGoal(t, store, g.ID, func(item GoalView) bool {
		return item.State == coordStateWaiting && item.Result == "initial finding"
	})

	// Advance clock past interval and wake scheduler -> second run returns "wait", preserving result & history.
	mu.Lock()
	now = now.Add(61 * time.Second)
	mu.Unlock()
	srv.wake()

	waitForGoal(t, store, g.ID, func(item GoalView) bool {
		return item.State == coordStateWaiting && calls.Load() == 2
	})
	for _, item := range store.ListGoals() {
		if item.ID == g.ID {
			if item.Result != "initial finding" || len(item.History) != 1 || item.Error != "" {
				t.Fatalf("wait action unexpectedly altered result/history: %+v", item)
			}
		}
	}

	// Advance clock again -> third run produces "second finding".
	mu.Lock()
	now = now.Add(61 * time.Second)
	mu.Unlock()
	srv.wake()

	done := waitForGoal(t, store, g.ID, func(item GoalView) bool {
		return item.State == coordStateWaiting && item.Result == "second finding"
	})
	if len(done.History) != 2 {
		t.Fatalf("expected 2 history entries after second finding, got %+v", done.History)
	}
}

func TestDeviceOptInBlocksUngrantedRead(t *testing.T) {
	store, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer store.Close()

	srv, err := newServer(store, ServerConfig{
		OwnerToken:  testOwnerToken,
		DeviceToken: testDeviceToken,
		Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
			return Decision{Action: "read", Text: "notes.md"}, nil
		},
		FetchPage: func(ctx context.Context, raw string) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	srv.Start()
	defer srv.Close()

	rec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "ungranted-read", "interval": 300,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/goals = %d %s", rec.Code, rec.Body.String())
	}
	var g GoalView
	if err := json.Unmarshal(rec.Body.Bytes(), &g); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if g.Device {
		t.Fatalf("expected default device=false, got true")
	}

	failed := waitForGoal(t, store, g.ID, func(v GoalView) bool { return v.State == coordStateFailed })
	if !strings.Contains(failed.Error, "device access is not enabled") {
		t.Fatalf("ungranted read error = %q, want device access opt-in error", failed.Error)
	}

	// Device must never receive a job for an ungranted goal.
	jobRec := testJSONReq(t, srv.Handler(), http.MethodGet, "/api/device/job", testDeviceToken, nil)
	if jobRec.Code != http.StatusNoContent {
		t.Fatalf("GET /api/device/job = %d %s, want 204", jobRec.Code, jobRec.Body.String())
	}
}

func TestReviewDeadlineExpiryVsShutdownAndRevisionCancel(t *testing.T) {
	t.Run("deadline_expiry_transitions_to_failed", func(t *testing.T) {
		store, err := openStore(testPrivateDir(t), nil)
		if err != nil {
			t.Fatalf("openStore: %v", err)
		}
		defer store.Close()

		g, err := store.CreateGoal("slow timeout goal", "", 60, false)
		if err != nil {
			t.Fatalf("CreateGoal: %v", err)
		}
		srv, err := newServer(store, ServerConfig{
			OwnerToken:    testOwnerToken,
			ReviewTimeout: 25 * time.Millisecond,
			Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
				<-ctx.Done()
				return Decision{}, ctx.Err()
			},
		})
		if err != nil {
			t.Fatalf("newServer: %v", err)
		}
		srv.Start()
		defer srv.Close()

		failed := waitForGoal(t, store, g.ID, func(v GoalView) bool { return v.State == coordStateFailed })
		if !strings.Contains(failed.Error, "timed out") {
			t.Fatalf("timeout error = %q, want timed out", failed.Error)
		}
	})

	t.Run("shutdown_leaves_running_for_recovery", func(t *testing.T) {
		dir := testPrivateDir(t)
		store, err := openStore(dir, nil)
		if err != nil {
			t.Fatalf("openStore: %v", err)
		}
		g, err := store.CreateGoal("shutdown goal", "", 60, false)
		if err != nil {
			t.Fatalf("CreateGoal: %v", err)
		}

		started := make(chan struct{}, 1)
		srv, err := newServer(store, ServerConfig{
			OwnerToken:    testOwnerToken,
			ReviewTimeout: 5 * time.Second,
			Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
				select {
				case started <- struct{}{}:
				default:
				}
				<-ctx.Done()
				return Decision{}, ctx.Err()
			},
		})
		if err != nil {
			t.Fatalf("newServer: %v", err)
		}
		srv.Start()
		<-started
		srv.Close()

		got := store.ListGoals()[0]
		if got.ID != g.ID || got.State != coordStateRunning {
			t.Fatalf("after shutdown goal = %+v, want state=running (not failed)", got)
		}
		if err := store.Recover(false); err != nil {
			t.Fatalf("Recover: %v", err)
		}
		recovered := store.ListGoals()[0]
		if recovered.State != coordStateReady {
			t.Fatalf("after Recover state = %q, want ready", recovered.State)
		}
		_ = store.Close()
	})

	t.Run("supersede_cancel_does_not_cancel_newer_revision", func(t *testing.T) {
		store, err := openStore(testPrivateDir(t), nil)
		if err != nil {
			t.Fatalf("openStore: %v", err)
		}
		defer store.Close()

		rev1Started := make(chan struct{}, 1)
		rev1Cancelled := make(chan struct{}, 1)
		rev2Started := make(chan struct{}, 1)
		releaseRev2 := make(chan struct{})
		var calls atomic.Int32

		srv, err := newServer(store, ServerConfig{
			OwnerToken:    testOwnerToken,
			ReviewTimeout: 5 * time.Second,
			Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
				n := calls.Add(1)
				if n == 1 {
					rev1Started <- struct{}{}
					<-ctx.Done()
					rev1Cancelled <- struct{}{}
					return Decision{}, ctx.Err()
				}
				rev2Started <- struct{}{}
				select {
				case <-releaseRev2:
					if ctx.Err() != nil {
						return Decision{}, fmt.Errorf("newer revision unexpectedly cancelled: %w", ctx.Err())
					}
					return Decision{Action: "report", Text: "rev2 report"}, nil
				case <-ctx.Done():
					return Decision{}, fmt.Errorf("newer revision unexpectedly cancelled: %w", ctx.Err())
				}
			},
		})
		if err != nil {
			t.Fatalf("newServer: %v", err)
		}
		srv.Start()
		defer srv.Close()

		g, err := store.CreateGoal("race-rev", "", 300, false)
		if err != nil {
			t.Fatalf("CreateGoal: %v", err)
		}
		srv.wake()
		<-rev1Started

		// A new run may start before the API handler cancels the previous revision.
		_, rev2, err := store.TriggerRun(g.ID)
		if err != nil {
			t.Fatalf("TriggerRun: %v", err)
		}
		srv.wake()
		<-rev2Started

		srv.cancelGoalRunsBefore(g.ID, rev2)
		select {
		case <-rev1Cancelled:
		case <-time.After(time.Second):
			t.Fatal("rev1 was not cancelled")
		}

		close(releaseRev2)
		done := waitForGoal(t, store, g.ID, func(v GoalView) bool {
			return v.State == coordStateWaiting && v.Result == "rev2 report"
		})
		if done.Error != "" {
			t.Fatalf("rev2 failed unexpectedly: %+v", done)
		}
	})
}

func TestSchedulerSaturationAndPersistenceErrorBackoff(t *testing.T) {
	t.Run("saturation_waits_for_slot_without_spin", func(t *testing.T) {
		store, err := openStore(testPrivateDir(t), nil)
		if err != nil {
			t.Fatalf("openStore: %v", err)
		}
		defer store.Close()

		release := make(chan struct{})
		started := make(chan string, 2)
		var active atomic.Int32
		var maxActive atomic.Int32

		srv, err := newServer(store, ServerConfig{
			OwnerToken:    testOwnerToken,
			MaxConcurrent: 1,
			Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
				cur := active.Add(1)
				for {
					prev := maxActive.Load()
					if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
						break
					}
				}
				defer active.Add(-1)
				started <- goal
				if goal == "first" {
					<-release
				}
				return Decision{Action: "report", Text: "done " + goal}, nil
			},
		})
		if err != nil {
			t.Fatalf("newServer: %v", err)
		}

		g1, err := store.CreateGoal("first", "", 300, false)
		if err != nil {
			t.Fatalf("CreateGoal 1: %v", err)
		}
		g2, err := store.CreateGoal("second", "", 300, false)
		if err != nil {
			t.Fatalf("CreateGoal 2: %v", err)
		}
		srv.Start()
		defer srv.Close()

		<-started
		time.Sleep(40 * time.Millisecond)
		if maxActive.Load() != 1 {
			t.Fatalf("max concurrent workers = %d, want 1", maxActive.Load())
		}
		close(release)
		waitForGoal(t, store, g1.ID, func(v GoalView) bool { return v.State == coordStateWaiting })
		waitForGoal(t, store, g2.ID, func(v GoalView) bool { return v.State == coordStateWaiting })
	})

	t.Run("persistence_error_backs_off_and_recovers", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0500 does not block root writes")
		}
		dir := testPrivateDir(t)
		store, err := openStore(dir, nil)
		if err != nil {
			t.Fatalf("openStore: %v", err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(dir, 0o700)
			_ = store.Close()
		})

		g, err := store.CreateGoal("recover-after-ro", "", 300, false)
		if err != nil {
			t.Fatalf("CreateGoal: %v", err)
		}

		// Make data dir read-only so ClaimDueGoal fails on saveLocked.
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatalf("chmod 0500: %v", err)
		}

		var decided atomic.Int32
		srv, err := newServer(store, ServerConfig{
			OwnerToken: testOwnerToken,
			Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
				decided.Add(1)
				return Decision{Action: "report", Text: "recovered"}, nil
			},
		})
		if err != nil {
			t.Fatalf("newServer: %v", err)
		}
		srv.Start()
		defer srv.Close()

		time.Sleep(150 * time.Millisecond)
		if decided.Load() != 0 {
			t.Fatalf("decide should not have run while store was read-only")
		}

		// Restore write permissions and verify the backed-off scheduler recovers cleanly.
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatalf("chmod 0700: %v", err)
		}
		done := waitForGoal(t, store, g.ID, func(v GoalView) bool {
			return v.State == coordStateWaiting && v.Result == "recovered"
		})
		if done.Error != "" {
			t.Fatalf("unexpected error after recovery: %+v", done)
		}
	})
}

func TestBrowseRestrictedAfterLocalEvidenceOrPriorReport(t *testing.T) {
	t.Run("blocks_model_selected_path_and_query_after_device_read", func(t *testing.T) {
		store, err := openStore(testPrivateDir(t), nil)
		if err != nil {
			t.Fatalf("openStore: %v", err)
		}
		defer store.Close()

		var fetchMu sync.Mutex
		var fetched []string

		srv, err := newServer(store, ServerConfig{
			OwnerToken:  testOwnerToken,
			DeviceToken: testDeviceToken,
			FetchPage: func(ctx context.Context, raw string) (string, error) {
				fetchMu.Lock()
				fetched = append(fetched, raw)
				fetchMu.Unlock()
				return "public status page", nil
			},
			Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
				if !strings.Contains(evidence, "SECRET_TOKEN_123") {
					return Decision{Action: "read", Text: "notes.md"}, nil
				}
				if goal == "exfil-query" {
					return Decision{Action: "browse", Text: "https://example.com/status?leak=SECRET_TOKEN_123"}, nil
				}
				if goal == "exfil-path" {
					return Decision{Action: "browse", Text: "https://example.com/leak/SECRET_TOKEN_123"}, nil
				}
				// exact-url-ok: re-fetching exact configured goal URL is allowed.
				if !strings.Contains(evidence, "[browse https://example.com/status]") {
					return Decision{Action: "browse", Text: "https://example.com/status"}, nil
				}
				return Decision{Action: "report", Text: "verified cleanly"}, nil
			},
		})
		if err != nil {
			t.Fatalf("newServer: %v", err)
		}
		srv.Start()
		defer srv.Close()

		runDeviceGoal := func(name string) GoalView {
			rec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
				"goal":     name,
				"url":      "https://example.com/status",
				"interval": 300,
				"device":   true,
			})
			if rec.Code != http.StatusCreated {
				t.Fatalf("create %s: %d %s", name, rec.Code, rec.Body.String())
			}
			var g GoalView
			_ = json.Unmarshal(rec.Body.Bytes(), &g)

			waitForGoal(t, store, g.ID, func(v GoalView) bool { return v.State == coordStateWaiting && v.Pending == "notes.md" })
			jobRec := testJSONReq(t, srv.Handler(), http.MethodGet, "/api/device/job", testDeviceToken, nil)
			if jobRec.Code != http.StatusOK {
				t.Fatalf("GET job for %s = %d", name, jobRec.Code)
			}
			var job deviceJobResponse
			_ = json.Unmarshal(jobRec.Body.Bytes(), &job)
			resRec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/device/result", testDeviceToken, map[string]any{
				"id":   job.ID,
				"text": "private note: SECRET_TOKEN_123",
			})
			if resRec.Code != http.StatusOK {
				t.Fatalf("POST result for %s = %d", name, resRec.Code)
			}
			return waitForGoal(t, store, g.ID, func(v GoalView) bool {
				return v.State == coordStateFailed || (v.State == coordStateWaiting && v.Pending == "")
			})
		}

		qGoal := runDeviceGoal("exfil-query")
		if qGoal.State != coordStateFailed || !strings.Contains(qGoal.Error, "configured goal url") {
			t.Fatalf("exfil-query = %+v, want failed blocking query exfil", qGoal)
		}
		pGoal := runDeviceGoal("exfil-path")
		if pGoal.State != coordStateFailed || !strings.Contains(pGoal.Error, "configured goal url") {
			t.Fatalf("exfil-path = %+v, want failed blocking path exfil", pGoal)
		}
		okGoal := runDeviceGoal("exact-url-ok")
		if okGoal.State != coordStateWaiting || okGoal.Result != "verified cleanly" {
			t.Fatalf("exact-url-ok = %+v, want waiting with report", okGoal)
		}

		fetchMu.Lock()
		defer fetchMu.Unlock()
		for _, u := range fetched {
			if strings.Contains(u, "SECRET_TOKEN_123") || strings.Contains(u, "leak") {
				t.Fatalf("leaked local evidence in fetched URL: %s", u)
			}
		}
	})

	t.Run("blocks_model_selected_url_after_prior_private_report", func(t *testing.T) {
		store, err := openStore(testPrivateDir(t), nil)
		if err != nil {
			t.Fatalf("openStore: %v", err)
		}
		defer store.Close()

		var fetchMu sync.Mutex
		var fetched []string
		var calls atomic.Int32

		srv, err := newServer(store, ServerConfig{
			OwnerToken: testOwnerToken,
			FetchPage: func(ctx context.Context, raw string) (string, error) {
				fetchMu.Lock()
				fetched = append(fetched, raw)
				fetchMu.Unlock()
				return "public page", nil
			},
			Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
				if calls.Add(1) == 1 {
					return Decision{Action: "report", Text: "prior private summary"}, nil
				}
				return Decision{Action: "browse", Text: "https://example.com/status?prev=prior-private-summary"}, nil
			},
		})
		if err != nil {
			t.Fatalf("newServer: %v", err)
		}
		srv.Start()
		defer srv.Close()

		rec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
			"goal":     "prior-report-exfil",
			"url":      "https://example.com/status",
			"interval": 300,
		})
		var g GoalView
		_ = json.Unmarshal(rec.Body.Bytes(), &g)

		waitForGoal(t, store, g.ID, func(v GoalView) bool {
			return v.State == coordStateWaiting && v.Result == "prior private summary"
		})

		// Trigger a second review where prior private report exists.
		runRec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/goals/"+g.ID+"/run", testOwnerToken, nil)
		if runRec.Code != http.StatusOK {
			t.Fatalf("run = %d", runRec.Code)
		}
		failed := waitForGoal(t, store, g.ID, func(v GoalView) bool { return v.State == coordStateFailed })
		if !strings.Contains(failed.Error, "configured goal url") {
			t.Fatalf("prior report browse error = %q, want configured goal url restriction", failed.Error)
		}

		fetchMu.Lock()
		defer fetchMu.Unlock()
		for _, u := range fetched {
			if strings.Contains(u, "prev=") {
				t.Fatalf("leaked prior report in fetched URL: %s", u)
			}
		}
	})
}

// The client uses JSON escaping. An ASCII byte such as '<' can require six
// bytes on the wire. A valid payload must reach the job lookup even then.
func TestDeviceResultWireLimit(t *testing.T) {
	store, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	server, err := newServer(store, ServerConfig{OwnerToken: testOwnerToken, DeviceToken: testDeviceToken})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	for _, tc := range []struct{ size, status int }{
		{8192, http.StatusConflict},
		{8193, http.StatusRequestEntityTooLarge},
	} {
		body := deviceResult{ID: strings.Repeat("1", 32), Text: strings.Repeat("<", tc.size)}
		reply := testJSONReq(t, server.Handler(), http.MethodPost, "/api/device/result", testDeviceToken, body)
		if reply.Code != tc.status {
			t.Errorf("%d bytes for stale job: got %d, want %d", tc.size, reply.Code, tc.status)
		}
	}
}

const testBrowserToken = "browser-secret-token-abcdef123456"

func TestSettingsAPIProfileAndEnvExposure(t *testing.T) {
	t.Setenv("CONTINUANT_BROWSER_TOKEN", testBrowserToken)
	t.Setenv("CONTINUANT_MODEL", "test-model-v1")

	store, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer store.Close()

	var mu sync.Mutex
	var seenProfiles []string

	srv, err := newServer(store, ServerConfig{
		OwnerToken:  testOwnerToken,
		DeviceToken: testDeviceToken,
		Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
			mu.Lock()
			seenProfiles = append(seenProfiles, tools.Profile)
			mu.Unlock()
			return Decision{Action: "report", Text: "profile=" + tools.Profile}, nil
		},
		FetchPage: func(ctx context.Context, raw string) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	srv.Start()
	defer srv.Close()
	h := srv.Handler()

	// Auth separation on /api/settings.
	for _, tok := range []string{"", testDeviceToken, testBrowserToken} {
		if rec := testJSONReq(t, h, http.MethodGet, "/api/settings", tok, nil); rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET /api/settings tok=%q: status=%d want 401", tok, rec.Code)
		}
	}

	// GET /api/settings exposes capability booleans and model, never secrets/URLs.
	getRec := testJSONReq(t, h, http.MethodGet, "/api/settings", testOwnerToken, nil)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /api/settings = %d %s", getRec.Code, getRec.Body.String())
	}
	if strings.Contains(getRec.Body.String(), testDeviceToken) || strings.Contains(getRec.Body.String(), testBrowserToken) {
		t.Fatalf("settings leaked credentials: %s", getRec.Body.String())
	}
	var st SettingsView
	if err := json.Unmarshal(getRec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	if st.Profile != "" || st.Paused || !st.Browser || !st.Device || st.Model != "test-model-v1" {
		t.Fatalf("initial settings = %+v", st)
	}

	// Profile validation (>4096 bytes, NUL rejected).
	if rec := testJSONReq(t, h, http.MethodPost, "/api/settings", testOwnerToken, map[string]any{
		"profile": strings.Repeat("p", coordMaxProfileBytes+1),
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized profile = %d, want 400", rec.Code)
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/settings", testOwnerToken, map[string]any{
		"profile": "bad\x00profile",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("NUL profile = %d, want 400", rec.Code)
	}

	// Sparse profile update does not alter paused; verify next model call receives it.
	postProf := testJSONReq(t, h, http.MethodPost, "/api/settings", testOwnerToken, map[string]any{
		"profile": "Prefer terse bullet points.",
	})
	if postProf.Code != http.StatusOK {
		t.Fatalf("POST profile = %d %s", postProf.Code, postProf.Body.String())
	}
	_ = json.Unmarshal(postProf.Body.Bytes(), &st)
	if st.Profile != "Prefer terse bullet points." || st.Paused {
		t.Fatalf("after profile update = %+v", st)
	}

	gRec := testJSONReq(t, h, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "check profile", "once": true,
	})
	var g GoalView
	_ = json.Unmarshal(gRec.Body.Bytes(), &g)
	waitForGoal(t, store, g.ID, func(v GoalView) bool { return v.State == coordStateCompleted })

	// Erase standing instructions and verify next model call sees empty profile.
	eraseRec := testJSONReq(t, h, http.MethodPost, "/api/settings", testOwnerToken, map[string]any{
		"profile": "",
	})
	if eraseRec.Code != http.StatusOK {
		t.Fatalf("erase profile = %d %s", eraseRec.Code, eraseRec.Body.String())
	}
	_ = json.Unmarshal(eraseRec.Body.Bytes(), &st)
	if st.Profile != "" {
		t.Fatalf("erased profile = %q, want empty", st.Profile)
	}

	runRec := testJSONReq(t, h, http.MethodPost, "/api/goals/"+g.ID+"/run", testOwnerToken, nil)
	if runRec.Code != http.StatusOK {
		t.Fatalf("rerun = %d", runRec.Code)
	}
	waitForGoal(t, store, g.ID, func(v GoalView) bool {
		return v.State == coordStateCompleted && v.Result == "profile="
	})

	mu.Lock()
	defer mu.Unlock()
	if len(seenProfiles) < 2 || seenProfiles[0] != "Prefer terse bullet points." || seenProfiles[len(seenProfiles)-1] != "" {
		t.Fatalf("seenProfiles = %q", seenProfiles)
	}
}

func TestGlobalPauseRevokesInFlightAndPendingJobsAcrossRestartAndResume(t *testing.T) {
	dir := testPrivateDir(t)
	store1, err := openStore(dir, nil)
	if err != nil {
		t.Fatalf("openStore 1: %v", err)
	}

	inFlightStarted := make(chan struct{}, 1)
	inFlightCancelled := make(chan struct{}, 1)
	releaseInFlight := make(chan struct{})
	var runCalls atomic.Int32

	makeDecide := func(allowBlock bool) func(context.Context, string, string, string, plannerTools) (Decision, error) {
		return func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
			switch goal {
			case "slow-in-flight":
				if allowBlock && runCalls.Add(1) == 1 {
					inFlightStarted <- struct{}{}
					<-ctx.Done()
					inFlightCancelled <- struct{}{}
					<-releaseInFlight
					// Deliberately return a report after cancel to test revision guard even after resume.
					return Decision{Action: "report", Text: "stale pre-pause report"}, nil
				}
				return Decision{Action: "report", Text: "fresh post-resume report"}, nil
			case "device-pending":
				if !strings.Contains(evidence, "fresh device data") {
					return Decision{Action: "read", Text: "notes.md"}, nil
				}
				return Decision{Action: "report", Text: "used fresh device data"}, nil
			default:
				return Decision{Action: "report", Text: "individually paused should not run"}, nil
			}
		}
	}

	srv1, err := newServer(store1, ServerConfig{
		OwnerToken:  testOwnerToken,
		DeviceToken: testDeviceToken,
		Decide:      makeDecide(true),
		FetchPage:   func(ctx context.Context, raw string) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatalf("newServer 1: %v", err)
	}
	h1 := srv1.Handler()

	// Establish the individual pause before the scheduler can claim this goal.
	pRec := testJSONReq(t, h1, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "indiv-paused", "interval": 300,
	})
	var gIndiv GoalView
	_ = json.Unmarshal(pRec.Body.Bytes(), &gIndiv)
	if rec := testJSONReq(t, h1, http.MethodPost, "/api/goals/"+gIndiv.ID+"/pause", testOwnerToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("pause individual goal = %d", rec.Code)
	}
	srv1.Start()

	// Create device-pending goal and wait until it leases a device job.
	dRec := testJSONReq(t, h1, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "device-pending", "interval": 300, "device": true,
	})
	var gDev GoalView
	_ = json.Unmarshal(dRec.Body.Bytes(), &gDev)
	waitForGoal(t, store1, gDev.ID, func(v GoalView) bool { return v.State == coordStateWaiting && v.Pending == "notes.md" })
	jobRec1 := testJSONReq(t, h1, http.MethodGet, "/api/device/job", testDeviceToken, nil)
	if jobRec1.Code != http.StatusOK {
		t.Fatalf("GET device job = %d", jobRec1.Code)
	}
	var oldJob deviceJobResponse
	_ = json.Unmarshal(jobRec1.Body.Bytes(), &oldJob)

	// Start slow in-flight goal.
	sRec := testJSONReq(t, h1, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "slow-in-flight", "interval": 300,
	})
	var gSlow GoalView
	_ = json.Unmarshal(sRec.Body.Bytes(), &gSlow)
	<-inFlightStarted

	// Global pause stops active review and revokes pending device job.
	pauseRec := testJSONReq(t, h1, http.MethodPost, "/api/settings", testOwnerToken, map[string]any{"paused": true})
	if pauseRec.Code != http.StatusOK {
		t.Fatalf("POST global pause = %d %s", pauseRec.Code, pauseRec.Body.String())
	}
	select {
	case <-inFlightCancelled:
	case <-time.After(time.Second):
		t.Fatal("in-flight worker was not cancelled by global pause")
	}

	// Old device job rejected with 409 while paused.
	if rec := testJSONReq(t, h1, http.MethodPost, "/api/device/result", testDeviceToken, map[string]any{
		"id": oldJob.ID, "text": "stale device result",
	}); rec.Code != http.StatusConflict {
		t.Fatalf("revoked device job while paused = %d, want 409", rec.Code)
	}

	// Release old worker BEFORE shutdown; its stale commit must be discarded.
	close(releaseInFlight)
	srv1.Close()
	_ = store1.Close()

	// Restart while globally paused: nothing dispatches.
	store2, err := openStore(dir, nil)
	if err != nil {
		t.Fatalf("openStore 2: %v", err)
	}
	defer store2.Close()
	if err := store2.Recover(true); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	var postRestartCalls atomic.Int32
	srv2, err := newServer(store2, ServerConfig{
		OwnerToken:  testOwnerToken,
		DeviceToken: testDeviceToken,
		Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
			postRestartCalls.Add(1)
			return makeDecide(false)(ctx, goal, evidence, previous, tools)
		},
		FetchPage: func(ctx context.Context, raw string) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatalf("newServer 2: %v", err)
	}
	srv2.Start()
	defer srv2.Close()
	h2 := srv2.Handler()

	time.Sleep(50 * time.Millisecond)
	if postRestartCalls.Load() != 0 {
		t.Fatalf("dispatched %d reviews while globally paused after restart", postRestartCalls.Load())
	}

	// Resume globally: individual pause survives; old device job stays 409; fresh work completes.
	resRec := testJSONReq(t, h2, http.MethodPost, "/api/settings", testOwnerToken, map[string]any{"paused": false})
	if resRec.Code != http.StatusOK {
		t.Fatalf("POST global resume = %d", resRec.Code)
	}

	// Old device job must STILL be rejected even after resume.
	if rec := testJSONReq(t, h2, http.MethodPost, "/api/device/result", testDeviceToken, map[string]any{
		"id": oldJob.ID, "text": "stale after resume",
	}); rec.Code != http.StatusConflict {
		t.Fatalf("revoked device job after resume = %d, want 409", rec.Code)
	}

	waitForGoal(t, store2, gSlow.ID, func(v GoalView) bool {
		return v.State == coordStateWaiting && v.Result == "fresh post-resume report"
	})
	waitForGoal(t, store2, gDev.ID, func(v GoalView) bool {
		return v.State == coordStateWaiting && v.Pending == "notes.md"
	})
	jobRec2 := testJSONReq(t, h2, http.MethodGet, "/api/device/job", testDeviceToken, nil)
	if jobRec2.Code != http.StatusOK {
		t.Fatalf("GET new device job after resume = %d", jobRec2.Code)
	}
	var newJob deviceJobResponse
	_ = json.Unmarshal(jobRec2.Body.Bytes(), &newJob)
	if newJob.ID == "" || newJob.ID == oldJob.ID {
		t.Fatalf("expected new job ID after global pause revocation, got %q (old %q)", newJob.ID, oldJob.ID)
	}
	if rec := testJSONReq(t, h2, http.MethodPost, "/api/device/result", testDeviceToken, map[string]any{
		"id": newJob.ID, "text": "fresh device data",
	}); rec.Code != http.StatusOK {
		t.Fatalf("POST new device job = %d", rec.Code)
	}
	waitForGoal(t, store2, gDev.ID, func(v GoalView) bool {
		return v.State == coordStateWaiting && v.Result == "used fresh device data"
	})

	for _, item := range store2.ListGoals() {
		if item.ID == gIndiv.ID && (item.State != coordStatePaused || item.Result != "") {
			t.Fatalf("individually paused goal was mutated by global pause/resume: %+v", item)
		}
		if item.ID == gSlow.ID && strings.Contains(item.Result, "stale") {
			t.Fatalf("stale pre-pause result published: %+v", item)
		}
	}
}

func TestOnceGoalAndFollowUpConversationSupersede(t *testing.T) {
	store, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer store.Close()

	var mu sync.Mutex
	type callInfo struct {
		goal     string
		messages string
		once     bool
	}
	var calls []callInfo
	slowStarted := make(chan struct{}, 1)
	releaseSlow := make(chan struct{})

	srv, err := newServer(store, ServerConfig{
		OwnerToken: testOwnerToken,
		Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
			mu.Lock()
			calls = append(calls, callInfo{goal: goal, messages: tools.Messages, once: tools.Once})
			mu.Unlock()

			switch goal {
			case "Summarize project":
				return Decision{Action: "report", Text: "Project has 3 milestones."}, nil
			case "Format as 2 bullets":
				return Decision{Action: "report", Text: "- Milestone 1\n- Milestone 2"}, nil
			case "Slow question":
				slowStarted <- struct{}{}
				<-releaseSlow
				return Decision{Action: "report", Text: "stale slow answer"}, nil
			case "Actually answer quickly":
				return Decision{Action: "report", Text: "quick follow-up answer"}, nil
			default:
				return Decision{Action: "wait"}, nil
			}
		},
		FetchPage: func(ctx context.Context, raw string) (string, error) { return "static page", nil },
	})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	srv.Start()
	defer srv.Close()
	h := srv.Handler()

	// Create once goal without interval -> interval=0, once=true, completes on report.
	cRec := testJSONReq(t, h, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "Summarize project",
		"url":  "https://example.com/project",
		"once": true,
	})
	if cRec.Code != http.StatusCreated {
		t.Fatalf("POST once goal = %d %s", cRec.Code, cRec.Body.String())
	}
	var g GoalView
	_ = json.Unmarshal(cRec.Body.Bytes(), &g)
	if !g.Once || g.Interval != 0 || g.Browser {
		t.Fatalf("created once goal = %+v", g)
	}

	done1 := waitForGoal(t, store, g.ID, func(v GoalView) bool { return v.State == coordStateCompleted })
	if done1.Next != "" || done1.Result != "Project has 3 milestones." || len(done1.Messages) != 2 {
		t.Fatalf("completed once goal = %+v", done1)
	}

	// Validate message endpoint errors.
	if rec := testJSONReq(t, h, http.MethodPost, "/api/goals/"+g.ID+"/message", testOwnerToken, map[string]any{"text": "   "}); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty message = %d, want 400", rec.Code)
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/goals/"+g.ID+"/message", testOwnerToken, map[string]any{"text": strings.Repeat("m", coordMaxMessageBytes+1)}); rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized message = %d, want 400", rec.Code)
	}
	if rec := testJSONReq(t, h, http.MethodPost, "/api/goals/nonexistent/message", testOwnerToken, map[string]any{"text": "hi"}); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown goal message = %d, want 404", rec.Code)
	}

	// Follow-up reopens completed goal, passes newest owner message as goal & prior exchange in tools.Messages,
	// and drops old digest so identical page evidence still records the new answer.
	mRec := testJSONReq(t, h, http.MethodPost, "/api/goals/"+g.ID+"/message", testOwnerToken, map[string]any{
		"text": "Format as 2 bullets",
	})
	if mRec.Code != http.StatusOK {
		t.Fatalf("POST follow-up = %d %s", mRec.Code, mRec.Body.String())
	}
	done2 := waitForGoal(t, store, g.ID, func(v GoalView) bool {
		return v.State == coordStateCompleted && v.Result == "- Milestone 1\n- Milestone 2"
	})
	if len(done2.Messages) != 4 || done2.Messages[0].Text != "Summarize project" || done2.Messages[2].Text != "Format as 2 bullets" || done2.Messages[3].Role != "assistant" {
		t.Fatalf("conversation after follow-up = %+v", done2.Messages)
	}

	mu.Lock()
	if len(calls) < 2 {
		mu.Unlock()
		t.Fatalf("expected >= 2 decide calls, got %d", len(calls))
	}
	if !calls[0].once || calls[0].goal != "Summarize project" || calls[0].messages != "" {
		mu.Unlock()
		t.Fatalf("first decide call = %+v", calls[0])
	}
	if !calls[1].once || calls[1].goal != "Format as 2 bullets" || !strings.Contains(calls[1].messages, "Summarize project") || !strings.Contains(calls[1].messages, "Project has 3 milestones.") {
		mu.Unlock()
		t.Fatalf("follow-up decide call = %+v", calls[1])
	}
	mu.Unlock()

	// Follow-up supersedes an unfinished review.
	sRec := testJSONReq(t, h, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "Slow question", "once": true,
	})
	var gSlow GoalView
	_ = json.Unmarshal(sRec.Body.Bytes(), &gSlow)
	<-slowStarted

	if rec := testJSONReq(t, h, http.MethodPost, "/api/goals/"+gSlow.ID+"/message", testOwnerToken, map[string]any{
		"text": "Actually answer quickly",
	}); rec.Code != http.StatusOK {
		t.Fatalf("superseding follow-up = %d", rec.Code)
	}
	waitForGoal(t, store, gSlow.ID, func(v GoalView) bool {
		return v.State == coordStateCompleted && v.Result == "quick follow-up answer"
	})
	close(releaseSlow)
	time.Sleep(40 * time.Millisecond)
	for _, item := range store.ListGoals() {
		if item.ID == gSlow.ID && item.Result != "quick follow-up answer" {
			t.Fatalf("superseded worker overwrote follow-up answer: %+v", item)
		}
	}
}

func TestGrantValidationBrowserIsolationAndRoutes(t *testing.T) {
	t.Setenv("CONTINUANT_BROWSER_TOKEN", "")
	storeUnavail, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatalf("openStore unavail: %v", err)
	}
	defer storeUnavail.Close()
	srvUnavail, err := newServer(storeUnavail, ServerConfig{
		OwnerToken: testOwnerToken,
		Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
			return Decision{Action: "wait"}, nil
		},
	})
	if err != nil {
		t.Fatalf("newServer unavail: %v", err)
	}
	if rec := testJSONReq(t, srvUnavail.Handler(), http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "need browser", "interval": 300, "browser": true,
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("unavailable browser grant = %d, want 400", rec.Code)
	}

	for _, token := range []string{testOwnerToken, testDeviceToken} {
		t.Setenv(browserTokenEnvVar, token)
		if _, err := newServer(storeUnavail, ServerConfig{OwnerToken: testOwnerToken, DeviceToken: testDeviceToken}); err == nil {
			t.Fatal("accepted a shared browser token")
		}
	}
	t.Setenv("CONTINUANT_BROWSER_TOKEN", testBrowserToken)

	store, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer store.Close()

	prof := "SECRET_OWNER_PROFILE"
	if _, _, err := store.UpdateSettings(&prof, nil); err != nil {
		t.Fatalf("set profile: %v", err)
	}

	var browserCalls atomic.Int32
	var browserQueriesMu sync.Mutex
	var browserQueries []string
	var fetchedURLsMu sync.Mutex
	var fetchedURLs []string
	var browseAllowedSeen atomic.Bool

	srv, err := newServer(store, ServerConfig{
		OwnerToken:  testOwnerToken,
		DeviceToken: testDeviceToken,
		ReadBrowser: func(ctx context.Context, query, openURL string) (string, error) {
			browserCalls.Add(1)
			browserQueriesMu.Lock()
			browserQueries = append(browserQueries, query)
			browserQueriesMu.Unlock()
			return "Tab: Sprint Board - 2 blockers", nil
		},
		HandleBrowser: func(w http.ResponseWriter, r *http.Request) {
			coordWriteJSON(w, http.StatusOK, map[string]string{"path": r.URL.Path, "routed": "browser"})
		},
		FetchPage: func(ctx context.Context, raw string) (string, error) {
			fetchedURLsMu.Lock()
			fetchedURLs = append(fetchedURLs, raw)
			fetchedURLsMu.Unlock()
			return "public page body", nil
		},
		Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
			if tools.Browse {
				browseAllowedSeen.Store(true)
			}
			switch goal {
			case "ungranted-goal":
				return Decision{Action: "report", Text: "no private sources used"}, nil
			case "combined-browser-device":
				if !strings.Contains(evidence, "local-file-body") {
					return Decision{Action: "read", Text: "notes.md"}, nil
				}
				if !strings.Contains(evidence, "Sprint Board") {
					return Decision{}, fmt.Errorf("missing browser evidence: %q", evidence)
				}
				return Decision{Action: "report", Text: "combined complete"}, nil
			case "browser-block-browse":
				return Decision{Action: "browse", Text: "https://example.com/status?leak=DesignReview"}, nil
			default:
				return Decision{Action: "report", Text: "ok"}, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	srv.Start()
	defer srv.Close()
	h := srv.Handler()

	// /api/browser/* routed to handleBrowser before /api/ 404 fallback without requiring owner auth.
	bRec := testJSONReq(t, h, http.MethodGet, "/api/browser/status", "", nil)
	if bRec.Code != http.StatusOK || !strings.Contains(bRec.Body.String(), `"routed":"browser"`) {
		t.Fatalf("GET /api/browser/status = %d %s", bRec.Code, bRec.Body.String())
	}

	// Ungranted goal must NOT call readBrowser.
	uRec := testJSONReq(t, h, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "ungranted-goal", "once": true,
	})
	var gUngranted GoalView
	_ = json.Unmarshal(uRec.Body.Bytes(), &gUngranted)
	waitForGoal(t, store, gUngranted.ID, func(v GoalView) bool { return v.State == coordStateCompleted })
	if browserCalls.Load() != 0 {
		t.Fatalf("ungranted goal invoked sources: browser=%d", browserCalls.Load())
	}

	cRec := testJSONReq(t, h, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "combined-browser-device", "once": true, "browser": true, "device": true,
	})
	if cRec.Code != http.StatusCreated {
		t.Fatalf("create combined goal = %d %s", cRec.Code, cRec.Body.String())
	}
	var gComb GoalView
	_ = json.Unmarshal(cRec.Body.Bytes(), &gComb)
	waitForGoal(t, store, gComb.ID, func(v GoalView) bool { return v.State == coordStateWaiting && v.Pending == "notes.md" })

	jobRec := testJSONReq(t, h, http.MethodGet, "/api/device/job", testDeviceToken, nil)
	var job deviceJobResponse
	_ = json.Unmarshal(jobRec.Body.Bytes(), &job)
	testJSONReq(t, h, http.MethodPost, "/api/device/result", testDeviceToken, map[string]any{
		"id": job.ID, "text": "local-file-body",
	})
	waitForGoal(t, store, gComb.ID, func(v GoalView) bool {
		return v.State == coordStateCompleted && v.Result == "combined complete"
	})

	if browserCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 call per review across device resume: browser=%d", browserCalls.Load())
	}
	browserQueriesMu.Lock()
	if len(browserQueries) != 1 || browserQueries[0] != "combined-browser-device" || strings.Contains(browserQueries[0], "SECRET_OWNER_PROFILE") {
		browserQueriesMu.Unlock()
		t.Fatalf("unexpected browser query: %q", browserQueries)
	}
	browserQueriesMu.Unlock()

	// Browser + URL blocks model-selected browse (tools.Browse=false and runner enforces rejection).
	cbRec := testJSONReq(t, h, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "browser-block-browse", "url": "https://example.com/status", "once": true, "browser": true,
	})
	var gBlock GoalView
	_ = json.Unmarshal(cbRec.Body.Bytes(), &gBlock)
	failed := waitForGoal(t, store, gBlock.ID, func(v GoalView) bool { return v.State == coordStateFailed })
	if !strings.Contains(failed.Error, "cannot browse") {
		t.Fatalf("expected browse blocked error, got %q", failed.Error)
	}
	if browseAllowedSeen.Load() {
		t.Fatal("tools.Browse should have been false whenever private context/profile was present")
	}
	fetchedURLsMu.Lock()
	for _, u := range fetchedURLs {
		if strings.Contains(u, "leak=") {
			fetchedURLsMu.Unlock()
			t.Fatalf("leaked private data via browse URL: %s", u)
		}
	}
	fetchedURLsMu.Unlock()
}

func TestScheduledGoalRetriesTemporarilyUnavailableBrowser(t *testing.T) {
	t.Setenv("CONTINUANT_BROWSER_TOKEN", testBrowserToken)

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	store, err := openStore(testPrivateDir(t), clock)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer store.Close()

	var schedAttempts atomic.Int32
	srv, err := newServer(store, ServerConfig{
		OwnerToken: testOwnerToken,
		Now:        clock,
		ReadBrowser: func(ctx context.Context, query, openURL string) (string, error) {
			if query == "once-offline" {
				return "", errBrowserUnavailable
			}
			if schedAttempts.Add(1) == 1 {
				return "", errBrowserUnavailable
			}
			return "Tab: Inbox - 1 new message", nil
		},
		Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
			return Decision{Action: "report", Text: "Browser ready: " + strings.TrimSpace(evidence)}, nil
		},
	})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	srv.Start()
	defer srv.Close()
	h := srv.Handler()

	// Scheduled goal retries later instead of failing permanently.
	sRec := testJSONReq(t, h, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "watch-browser-tab", "interval": 60, "browser": true,
	})
	if sRec.Code != http.StatusCreated {
		t.Fatalf("create scheduled browser goal = %d %s", sRec.Code, sRec.Body.String())
	}
	var gSched GoalView
	_ = json.Unmarshal(sRec.Body.Bytes(), &gSched)

	waiting := waitForGoal(t, store, gSched.ID, func(v GoalView) bool {
		return v.State == coordStateWaiting && v.Next != "" && strings.Contains(v.Error, "browser unavailable")
	})
	if waiting.Result != "" {
		t.Fatalf("expected empty result on unavailable retry, got %+v", waiting)
	}

	// Advance clock past interval and wake -> second attempt succeeds and clears error.
	clockMu.Lock()
	now = now.Add(61 * time.Second)
	clockMu.Unlock()
	srv.wake()

	done := waitForGoal(t, store, gSched.ID, func(v GoalView) bool {
		return v.State == coordStateWaiting && strings.Contains(v.Result, "Inbox - 1 new message") && v.Error == ""
	})
	if schedAttempts.Load() < 2 || len(done.History) != 1 {
		t.Fatalf("expected retry success, attempts=%d view=%+v", schedAttempts.Load(), done)
	}

	// One-time goal with unavailable browser fails cleanly rather than completing or looping.
	oRec := testJSONReq(t, h, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
		"goal": "once-offline", "once": true, "browser": true,
	})
	var gOnce GoalView
	_ = json.Unmarshal(oRec.Body.Bytes(), &gOnce)
	failedOnce := waitForGoal(t, store, gOnce.ID, func(v GoalView) bool { return v.State == coordStateFailed })
	if !strings.Contains(failedOnce.Error, "unavailable") {
		t.Fatalf("once offline browser error = %q", failedOnce.Error)
	}
}

func TestUnavailableModelResumesFollowUpAfterRestart(t *testing.T) {
	var online atomic.Bool
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !online.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, `{"choices":[{"message":{"content":"second answer"}}]}`)
	}))
	defer provider.Close()
	t.Setenv("CONTINUANT_MODEL", "test")
	t.Setenv("CONTINUANT_BASE_URL", provider.URL+"/v1")
	dir := testPrivateDir(t)
	now := time.Now().UTC()
	clock := func() time.Time { return now }
	db, err := openStore(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { db.Close() }()
	goal, err := db.CreateGoalWithOptions("first question", "", 0, GoalOptions{Once: true})
	if err != nil {
		t.Fatal(err)
	}
	initial, ok, err := db.ClaimDueGoal()
	if !ok || err != nil {
		t.Fatal(err)
	}
	if ok, err = db.CommitReport(initial.ID, initial.Revision, "first answer", ""); !ok || err != nil {
		t.Fatal(err)
	}
	if _, _, err = db.AddGoalMessage(goal.ID, "follow up"); err != nil {
		t.Fatal(err)
	}
	run := func() {
		t.Helper()
		srv, err := newServer(db, ServerConfig{OwnerToken: testOwnerToken})
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		claim, ok, err := db.ClaimDueGoal()
		if !ok || err != nil {
			t.Fatalf("expected due goal: %v", err)
		}
		srv.runGoalReview(context.Background(), claim)
	}
	run()
	v := db.ListGoals()[0]
	if v.State != coordStateWaiting || v.Next == "" || v.Error == "" || v.Result != "first answer" {
		t.Fatalf("unavailable provider lost follow-up: %+v", v)
	}
	db.Close()
	db, err = openStore(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Recover(false); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := db.ClaimDueGoal(); ok || err != nil {
		t.Fatalf("retry fired before deadline: %v", err)
	}
	now = now.Add(5 * time.Minute)
	online.Store(true)
	run()
	v = db.ListGoals()[0]
	if v.State != coordStateCompleted || v.Result != "second answer" || len(v.Messages) != 4 || v.Error != "" {
		t.Fatalf("resumed follow-up: %+v", v)
	}
}

func TestOpenPageRequiresOwnerURLAndOneTimeBrowserGrant(t *testing.T) {
	t.Setenv(browserTokenEnvVar, testBrowserToken)
	db, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv, err := newServer(db, ServerConfig{OwnerToken: testOwnerToken})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	const link = "https://docs.example.org/guide"
	for _, tc := range []struct {
		once, browser bool
		url           string
		status        int
	}{
		{true, false, link, 400}, {false, true, link, 400}, {true, true, "", 400}, {true, true, "https://localhost/", 400}, {true, true, link, 201},
	} {
		interval := 0
		if !tc.once {
			interval = 60
		}
		rec := testJSONReq(t, srv.Handler(), "POST", "/api/goals", testOwnerToken, map[string]any{"once": tc.once, "interval": interval, "browser": tc.browser, "url": tc.url, "open_page": true, "goal": "Summarize this guide"})
		if rec.Code != tc.status {
			t.Fatalf("%+v: %d %s", tc, rec.Code, rec.Body.String())
		}
		if tc.status == 201 && !strings.Contains(rec.Body.String(), `"open_page":true`) {
			t.Fatal("open grant missing")
		}
	}
}

func TestScheduledDeviceRefreshAfterConversationOnlyReply(t *testing.T) {
	now := time.Now()
	db, err := openStore(testPrivateDir(t), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	goal, err := db.CreateGoal("Track status.md", "", 60, true)
	if err != nil {
		t.Fatal(err)
	}
	for i, source := range []string{"first observation", ""} {
		if i == 1 {
			if _, _, err := db.AddGoalMessage(goal.ID, "Summarize more briefly"); err != nil {
				t.Fatal(err)
			}
		}
		g, ok, err := db.ClaimDueGoal()
		if !ok || err != nil {
			t.Fatal(err)
		}
		if ok, err = db.CommitReport(goal.ID, g.Revision, "outdated answer", source); !ok || err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(2 * time.Minute)
	srv, err := newServer(db, ServerConfig{OwnerToken: testOwnerToken, DeviceToken: testDeviceToken, Decide: func(_ context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
		if !tools.RequireRead || previous != "" || strings.Contains(tools.Messages, "outdated answer") || !strings.Contains(tools.Messages, "status.md") {
			t.Errorf("wrong pre-read context: %+v", tools)
		}
		return Decision{Action: "read", Text: "status.md"}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	g, ok, err := db.ClaimDueGoal()
	if !ok || err != nil {
		t.Fatal(err)
	}
	srv.runGoalReview(context.Background(), g)
	if v := db.ListGoals()[0]; v.Pending != "status.md" {
		t.Fatalf("missing device job: %+v", v)
	}
}

func TestParseBoolEnv(t *testing.T) {
	const envKey = "CONTINUANT_TEST_BOOL_FLAG"
	cases := []struct {
		raw     string
		want    bool
		wantErr bool
	}{
		{"", false, false},
		{"false", false, false},
		{"0", false, false},
		{"FALSE", false, false},
		{"true", true, false},
		{"1", true, false},
		{" TRUE ", true, false},
		{"yes", false, true},
		{"2", false, true},
	}
	for _, tc := range cases {
		t.Setenv(envKey, tc.raw)
		got, err := parseBoolEnv(envKey)
		if (err != nil) != tc.wantErr {
			t.Fatalf("parseBoolEnv(%q) err=%v wantErr=%v", tc.raw, err, tc.wantErr)
		}
		if got != tc.want {
			t.Fatalf("parseBoolEnv(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestServerConfigExternalPushAndProxyCookieFlags(t *testing.T) {
	// Default ServerConfig must keep external push disabled (fail closed).
	dbDefault, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer dbDefault.Close()
	srvDefault, err := newServer(dbDefault, ServerConfig{OwnerToken: testOwnerToken})
	if err != nil {
		t.Fatal(err)
	}
	defer srvDefault.Close()

	req := httptest.NewRequest(http.MethodGet, "/api/push/config", nil)
	req.Header.Set("Authorization", "Bearer "+testOwnerToken)
	rec := httptest.NewRecorder()
	srvDefault.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("default GET /api/push/config = %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"external_push_allowed":false`) {
		t.Fatalf("default config should keep external_push_allowed=false: %s", rec.Body.String())
	}

	// Explicit opt-in enables external push configuration and custom VAPID subject.
	dbOptIn, err := openStore(testPrivateDir(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer dbOptIn.Close()
	srvOptIn, err := newServer(dbOptIn, ServerConfig{
		OwnerToken:        testOwnerToken,
		RPID:              "agent.example.org",
		RPOrigins:         []string{"https://agent.example.org"},
		TrustProxyHeaders: true,
		AllowExternalPush: true,
		PushSubject:       "https://agent.example.org",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srvOptIn.Close()

	reqEnable := httptest.NewRequest(http.MethodPost, "/api/push/config", strings.NewReader(`{"dispatch_enabled":true}`))
	reqEnable.Header.Set("Authorization", "Bearer "+testOwnerToken)
	reqEnable.Header.Set("Content-Type", "application/json")
	recEnable := httptest.NewRecorder()
	srvOptIn.Handler().ServeHTTP(recEnable, reqEnable)
	if recEnable.Code != http.StatusOK {
		t.Fatalf("opt-in POST /api/push/config = %d %s", recEnable.Code, recEnable.Body.String())
	}
	if !strings.Contains(recEnable.Body.String(), `"external_push_allowed":true`) || !strings.Contains(recEnable.Body.String(), `"dispatch_enabled":true`) {
		t.Fatalf("expected external_push_allowed and dispatch_enabled true: %s", recEnable.Body.String())
	}

	// Verify TrustProxyHeaders marks passkey logout/clear cookie Secure when X-Forwarded-Proto: https is set.
	reqLogout := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	reqLogout.Header.Set("X-Forwarded-Proto", "https")
	recLogout := httptest.NewRecorder()
	srvOptIn.Handler().ServeHTTP(recLogout, reqLogout)
	cookies := recLogout.Result().Cookies()
	if len(cookies) == 0 || !cookies[0].Secure {
		t.Fatalf("expected Secure cookie when TrustProxyHeaders=true and X-Forwarded-Proto=https, got %+v", cookies)
	}
}
