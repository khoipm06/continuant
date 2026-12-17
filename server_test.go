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
	store, err := openStore(t.TempDir(), nil)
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
	store, err := openStore(t.TempDir(), nil)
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
	dir := t.TempDir()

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
	store, err := openStore(t.TempDir(), nil)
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
	store, err := openStore(t.TempDir(), nil)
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

	store, err := openStore(t.TempDir(), clock)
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
	store, err := openStore(t.TempDir(), nil)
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
		store, err := openStore(t.TempDir(), nil)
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
		dir := t.TempDir()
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
		store, err := openStore(t.TempDir(), nil)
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
		store, err := openStore(t.TempDir(), nil)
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
		dir := t.TempDir()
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
		store, err := openStore(t.TempDir(), nil)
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
		store, err := openStore(t.TempDir(), nil)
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
	store, err := openStore(t.TempDir(), nil)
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
