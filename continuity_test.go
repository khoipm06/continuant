package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestContinuityInferenceOutageRestartPreservesEvidenceAndStepBudget(t *testing.T) {
	t.Run("multi_source_evidence_and_outages_across_restarts", func(t *testing.T) {
		var mu sync.Mutex
		now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}

		var modelCalls atomic.Int32
		var seenEvidence []string
		provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req brainChatRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			call := modelCalls.Add(1)
			userPrompt := req.Messages[len(req.Messages)-1].Content
			mu.Lock()
			seenEvidence = append(seenEvidence, userPrompt)
			mu.Unlock()

			respond := func(dec Decision) {
				b, _ := json.Marshal(dec)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []map[string]any{{"message": map[string]string{"content": string(b)}}},
				})
			}

			switch call {
			case 1:
				respond(Decision{Action: "browse", Text: "https://example.com/details"})
			case 2:
				respond(Decision{Action: "read", Text: "notes.md"})
			case 3:
				w.WriteHeader(http.StatusTooManyRequests)
			case 4:
				w.WriteHeader(http.StatusServiceUnavailable)
			case 5:
				w.WriteHeader(http.StatusBadGateway)
			default:
				respond(Decision{Action: "report", Text: "Final report with local and details evidence."})
			}
		}))
		defer provider.Close()

		t.Setenv("CONTINUANT_MODEL", "test-model")
		t.Setenv("CONTINUANT_BASE_URL", provider.URL+"/v1")
		t.Setenv("CONTINUANT_API_KEY", "")

		var fetchMu sync.Mutex
		fetchCounts := map[string]int{}
		fetchFn := func(ctx context.Context, raw string) (string, error) {
			fetchMu.Lock()
			fetchCounts[raw]++
			fetchMu.Unlock()
			if strings.HasSuffix(raw, "/details") {
				return "DETAILS_BODY: blocker cleared", nil
			}
			return "INITIAL_BODY: release v2", nil
		}

		dir := testPrivateDir(t)
		store1, err := openStore(dir, clock)
		if err != nil {
			t.Fatalf("openStore 1: %v", err)
		}
		srv1, err := newServer(store1, ServerConfig{
			OwnerToken:  testOwnerToken,
			DeviceToken: testDeviceToken,
			Now:         clock,
			FetchPage:   fetchFn,
		})
		if err != nil {
			t.Fatalf("newServer 1: %v", err)
		}
		srv1.Start()

		createRec := testJSONReq(t, srv1.Handler(), http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
			"goal":     "Summarize status and local notes",
			"url":      "https://example.com/status",
			"interval": 300,
			"device":   true,
		})
		if createRec.Code != http.StatusCreated {
			t.Fatalf("create goal = %d %s", createRec.Code, createRec.Body.String())
		}
		var g GoalView
		_ = json.Unmarshal(createRec.Body.Bytes(), &g)

		// Step 1: initial URL fetched, model requests device read.
		waitForGoal(t, store1, g.ID, func(v GoalView) bool {
			return v.State == coordStateWaiting && v.Pending == "notes.md"
		})
		jobRec := testJSONReq(t, srv1.Handler(), http.MethodGet, "/api/device/job", testDeviceToken, nil)
		if jobRec.Code != http.StatusOK {
			t.Fatalf("GET device job = %d", jobRec.Code)
		}
		var job deviceJobResponse
		_ = json.Unmarshal(jobRec.Body.Bytes(), &job)
		if resRec := testJSONReq(t, srv1.Handler(), http.MethodPost, "/api/device/result", testDeviceToken, map[string]any{
			"id":   job.ID,
			"text": "LOCAL_NOTES: milestone 4 ready",
		}); resRec.Code != http.StatusOK {
			t.Fatalf("POST device result = %d", resRec.Code)
		}

		// Step 2: browse details succeeds, Step 3 hits HTTP 429 -> queues retry 1 (1m).
		retry1 := waitForGoal(t, store1, g.ID, func(v GoalView) bool {
			return v.State == coordStateWaiting && v.Pending == "" && v.Next != "" && v.Error != ""
		})
		wantNext1 := clock().Add(time.Minute).Format(time.RFC3339)
		if retry1.Next != wantNext1 {
			t.Fatalf("retry1 Next = %q, want %q", retry1.Next, wantNext1)
		}

		// Restart BEFORE retry 1 deadline; verify retry does not fire early.
		srv1.Close()
		_ = store1.Close()

		store2, err := openStore(dir, clock)
		if err != nil {
			t.Fatalf("openStore 2: %v", err)
		}
		if err := store2.Recover(true); err != nil {
			t.Fatalf("Recover 2: %v", err)
		}
		srv2, err := newServer(store2, ServerConfig{
			OwnerToken:  testOwnerToken,
			DeviceToken: testDeviceToken,
			Now:         clock,
			FetchPage:   fetchFn,
		})
		if err != nil {
			t.Fatalf("newServer 2: %v", err)
		}
		srv2.Start()

		time.Sleep(40 * time.Millisecond)
		if modelCalls.Load() != 3 {
			t.Fatalf("model called early before retry1 deadline: calls=%d, want 3", modelCalls.Load())
		}

		// Advance past 1m -> retry 1 runs and hits HTTP 503 -> queues retry 2 (2m).
		mu.Lock()
		now = now.Add(time.Minute)
		mu.Unlock()
		srv2.wake()

		retry2 := waitForGoal(t, store2, g.ID, func(v GoalView) bool {
			return modelCalls.Load() >= 4 && v.State == coordStateWaiting && strings.Contains(v.Error, "2/3")
		})
		wantNext2 := clock().Add(2 * time.Minute).Format(time.RFC3339)
		if retry2.Next != wantNext2 {
			t.Fatalf("retry2 Next = %q, want %q", retry2.Next, wantNext2)
		}

		// Advance past 2m while server is DOWN, then restart -> Recover promotes overdue retry to ready.
		srv2.Close()
		_ = store2.Close()

		mu.Lock()
		now = now.Add(2 * time.Minute)
		mu.Unlock()

		store3, err := openStore(dir, clock)
		if err != nil {
			t.Fatalf("openStore 3: %v", err)
		}
		defer store3.Close()
		if err := store3.Recover(true); err != nil {
			t.Fatalf("Recover 3: %v", err)
		}
		srv3, err := newServer(store3, ServerConfig{
			OwnerToken:  testOwnerToken,
			DeviceToken: testDeviceToken,
			Now:         clock,
			FetchPage:   fetchFn,
		})
		if err != nil {
			t.Fatalf("newServer 3: %v", err)
		}
		srv3.Start()
		defer srv3.Close()

		// Retry 2 runs immediately after restart and hits HTTP 502 -> queues retry 3 (4m).
		retry3 := waitForGoal(t, store3, g.ID, func(v GoalView) bool {
			return modelCalls.Load() >= 5 && v.State == coordStateWaiting && strings.Contains(v.Error, "3/3")
		})
		wantNext3 := clock().Add(4 * time.Minute).Format(time.RFC3339)
		if retry3.Next != wantNext3 {
			t.Fatalf("retry3 Next = %q, want %q", retry3.Next, wantNext3)
		}

		// Advance past 4m -> retry 3 succeeds and reports!
		mu.Lock()
		now = now.Add(4 * time.Minute)
		mu.Unlock()
		srv3.wake()

		done := waitForGoal(t, store3, g.ID, func(v GoalView) bool {
			return v.State == coordStateWaiting && v.Result == "Final report with local and details evidence." && v.Error == ""
		})
		if len(done.History) != 1 || done.Pending != "" {
			t.Fatalf("unexpected completed view: %+v", done)
		}

		// Verify initial URL and details URL were each fetched only once (no lost session).
		fetchMu.Lock()
		if fetchCounts["https://example.com/status"] != 1 || fetchCounts["https://example.com/details"] != 1 {
			fetchMu.Unlock()
			t.Fatalf("unexpected fetch counts across restarts: %+v", fetchCounts)
		}
		fetchMu.Unlock()

		// Verify final model call after multiple outages and restarts still received all collected evidence.
		mu.Lock()
		lastPrompt := seenEvidence[len(seenEvidence)-1]
		mu.Unlock()
		for _, want := range []string{"INITIAL_BODY: release v2", "LOCAL_NOTES: milestone 4 ready", "DETAILS_BODY: blocker cleared"} {
			if !strings.Contains(lastPrompt, want) {
				t.Fatalf("post-restart model prompt lost evidence %q:\n%s", want, lastPrompt)
			}
		}
	})

	t.Run("step_budget_preserved_across_outage_and_restart", func(t *testing.T) {
		var mu sync.Mutex
		now := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}

		var calls atomic.Int32
		decideFn := func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
			n := calls.Add(1)
			// 4 browse steps (1..4), then outage on attempt 5, then browse on 6 and 7 -> hits 6-decision limit!
			if n == 5 {
				return Decision{}, errModelUnavailable
			}
			return Decision{Action: "browse", Text: fmt.Sprintf("https://example.com/page-%d", n)}, nil
		}
		fetchFn := func(ctx context.Context, raw string) (string, error) {
			return "page " + raw, nil
		}

		dir := testPrivateDir(t)
		store1, err := openStore(dir, clock)
		if err != nil {
			t.Fatalf("openStore 1: %v", err)
		}
		srv1, err := newServer(store1, ServerConfig{
			OwnerToken: testOwnerToken,
			Now:        clock,
			Decide:     decideFn,
			FetchPage:  fetchFn,
		})
		if err != nil {
			t.Fatalf("newServer 1: %v", err)
		}
		srv1.Start()

		rec := testJSONReq(t, srv1.Handler(), http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
			"goal": "step-budget-check", "url": "https://example.com/start", "once": true,
		})
		var g GoalView
		_ = json.Unmarshal(rec.Body.Bytes(), &g)

		waitForGoal(t, store1, g.ID, func(v GoalView) bool {
			return v.State == coordStateWaiting && v.Next != "" && calls.Load() == 5
		})
		srv1.Close()
		_ = store1.Close()

		// Restart after retry deadline; 4 steps were already used, so only 2 steps remain (5th browse + 6th -> fail!).
		mu.Lock()
		now = now.Add(time.Minute)
		mu.Unlock()

		store2, err := openStore(dir, clock)
		if err != nil {
			t.Fatalf("openStore 2: %v", err)
		}
		defer store2.Close()
		if err := store2.Recover(false); err != nil {
			t.Fatalf("Recover 2: %v", err)
		}
		srv2, err := newServer(store2, ServerConfig{
			OwnerToken: testOwnerToken,
			Now:        clock,
			Decide:     decideFn,
			FetchPage:  fetchFn,
		})
		if err != nil {
			t.Fatalf("newServer 2: %v", err)
		}
		srv2.Start()
		defer srv2.Close()

		failed := waitForGoal(t, store2, g.ID, func(v GoalView) bool { return v.State == coordStateFailed })
		if !strings.Contains(failed.Error, "maximum 6 decisions") {
			t.Fatalf("expected 6-decision limit failure, got: %+v", failed)
		}
		// 4 pre-outage steps + 1 outage attempt + 2 post-restart steps = 7 calls total (6th decision hit cap).
		if got := calls.Load(); got != 7 {
			t.Fatalf("decide calls = %d, want 7 (4 prior + 1 outage + 2 remaining budget)", got)
		}
	})
}

func TestContinuityBoundedRetriesExhaustionAndTemporaryVariants(t *testing.T) {
	t.Run("persistent_outage_exhausts_bounded_retries_across_restart", func(t *testing.T) {
		var mu sync.Mutex
		now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}

		var calls atomic.Int32
		provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch calls.Add(1) {
			case 1:
				w.WriteHeader(http.StatusServiceUnavailable)
			case 2:
				w.WriteHeader(http.StatusTooManyRequests)
			case 3:
				w.WriteHeader(http.StatusGatewayTimeout)
			default:
				w.WriteHeader(http.StatusInternalServerError)
			}
		}))
		defer provider.Close()

		t.Setenv("CONTINUANT_MODEL", "test-model")
		t.Setenv("CONTINUANT_BASE_URL", provider.URL+"/v1")
		t.Setenv("CONTINUANT_API_KEY", "")

		dir := testPrivateDir(t)
		store1, err := openStore(dir, clock)
		if err != nil {
			t.Fatalf("openStore 1: %v", err)
		}
		srv1, err := newServer(store1, ServerConfig{
			OwnerToken: testOwnerToken,
			Now:        clock,
		})
		if err != nil {
			t.Fatalf("newServer 1: %v", err)
		}
		srv1.Start()

		rec := testJSONReq(t, srv1.Handler(), http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
			"goal": "Always out", "once": true,
		})
		var g GoalView
		_ = json.Unmarshal(rec.Body.Bytes(), &g)

		// Attempt 1 (503) -> retry 1 queued (1m).
		waitForGoal(t, store1, g.ID, func(v GoalView) bool {
			return calls.Load() >= 1 && v.State == coordStateWaiting && v.Next != ""
		})
		srv1.Close()
		_ = store1.Close()

		// Restart and drive retries 2, 3, and exhaustion.
		mu.Lock()
		now = now.Add(time.Minute)
		mu.Unlock()

		store2, err := openStore(dir, clock)
		if err != nil {
			t.Fatalf("openStore 2: %v", err)
		}
		defer store2.Close()
		if err := store2.Recover(false); err != nil {
			t.Fatalf("Recover 2: %v", err)
		}
		srv2, err := newServer(store2, ServerConfig{
			OwnerToken: testOwnerToken,
			Now:        clock,
		})
		if err != nil {
			t.Fatalf("newServer 2: %v", err)
		}
		srv2.Start()
		defer srv2.Close()

		// Attempt 2 (429) -> retry 2 queued (2m).
		waitForGoal(t, store2, g.ID, func(v GoalView) bool {
			return calls.Load() >= 2 && v.State == coordStateWaiting && strings.Contains(v.Error, "2/3")
		})
		mu.Lock()
		now = now.Add(2 * time.Minute)
		mu.Unlock()
		srv2.wake()

		// Attempt 3 (504) -> retry 3 queued (4m).
		waitForGoal(t, store2, g.ID, func(v GoalView) bool {
			return calls.Load() >= 3 && v.State == coordStateWaiting && strings.Contains(v.Error, "3/3")
		})
		mu.Lock()
		now = now.Add(4 * time.Minute)
		mu.Unlock()
		srv2.wake()

		// Attempt 4 (500) exceeds coordMaxInferenceRetries -> fails permanently.
		failed := waitForGoal(t, store2, g.ID, func(v GoalView) bool { return v.State == coordStateFailed })
		if failed.Next != "" || !strings.Contains(failed.Error, "after 3 retries") {
			t.Fatalf("exhausted view = %+v, want failed after 3 retries", failed)
		}

		// No more retries even if time advances.
		mu.Lock()
		now = now.Add(10 * time.Minute)
		mu.Unlock()
		srv2.wake()
		time.Sleep(40 * time.Millisecond)
		if got := calls.Load(); got != 4 {
			t.Fatalf("expected 4 total attempts, got %d", got)
		}
	})

	t.Run("step_timeout_and_eof_are_temporary", func(t *testing.T) {
		var mu sync.Mutex
		now := time.Date(2026, 12, 18, 12, 30, 0, 0, time.UTC)
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}

		var calls atomic.Int32
		provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch calls.Add(1) {
			case 1:
				// Exceed StepTimeout while ReviewTimeout stays alive.
				select {
				case <-time.After(250 * time.Millisecond):
				case <-r.Context().Done():
				}
			case 2:
				// Drop connection abruptly (EOF).
				if hj, ok := w.(http.Hijacker); ok {
					conn, _, err := hj.Hijack()
					if err == nil {
						_ = conn.Close()
						return
					}
				}
				w.WriteHeader(http.StatusBadGateway)
			default:
				io.WriteString(w, `{"choices":[{"message":{"content":"recovered after timeout and eof"}}]}`)
			}
		}))
		defer provider.Close()

		t.Setenv("CONTINUANT_MODEL", "test-model")
		t.Setenv("CONTINUANT_BASE_URL", provider.URL+"/v1")
		t.Setenv("CONTINUANT_API_KEY", "")

		store, err := openStore(testPrivateDir(t), clock)
		if err != nil {
			t.Fatalf("openStore: %v", err)
		}
		defer store.Close()

		srv, err := newServer(store, ServerConfig{
			OwnerToken:    testOwnerToken,
			Now:           clock,
			StepTimeout:   75 * time.Millisecond,
			ReviewTimeout: 3 * time.Second,
		})
		if err != nil {
			t.Fatalf("newServer: %v", err)
		}
		srv.Start()
		defer srv.Close()

		rec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
			"goal": "Slow then EOF then OK", "once": true,
		})
		var g GoalView
		_ = json.Unmarshal(rec.Body.Bytes(), &g)

		waitForGoal(t, store, g.ID, func(v GoalView) bool {
			return calls.Load() >= 1 && v.State == coordStateWaiting && v.Next != ""
		})
		mu.Lock()
		now = now.Add(time.Minute)
		mu.Unlock()
		srv.wake()

		waitForGoal(t, store, g.ID, func(v GoalView) bool {
			return calls.Load() >= 2 && v.State == coordStateWaiting && strings.Contains(v.Error, "2/3")
		})
		mu.Lock()
		now = now.Add(2 * time.Minute)
		mu.Unlock()
		srv.wake()

		done := waitForGoal(t, store, g.ID, func(v GoalView) bool {
			return v.State == coordStateCompleted && v.Result == "recovered after timeout and eof"
		})
		if done.Error != "" {
			t.Fatalf("unexpected error after recovery: %+v", done)
		}
	})

	t.Run("connection_refused_is_temporary", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		closedAddr := ln.Addr().String()
		_ = ln.Close()

		t.Setenv("CONTINUANT_MODEL", "test-model")
		t.Setenv("CONTINUANT_BASE_URL", "http://"+closedAddr+"/v1")
		t.Setenv("CONTINUANT_API_KEY", "")

		store, err := openStore(testPrivateDir(t), nil)
		if err != nil {
			t.Fatalf("openStore: %v", err)
		}
		defer store.Close()

		srv, err := newServer(store, ServerConfig{OwnerToken: testOwnerToken})
		if err != nil {
			t.Fatalf("newServer: %v", err)
		}
		srv.Start()
		defer srv.Close()

		rec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
			"goal": "Provider unreachable", "once": true,
		})
		var g GoalView
		_ = json.Unmarshal(rec.Body.Bytes(), &g)

		waiting := waitForGoal(t, store, g.ID, func(v GoalView) bool {
			return v.State == coordStateWaiting && v.Next != "" && v.Error != ""
		})
		if !strings.Contains(waiting.Error, "Retrying automatically") {
			t.Fatalf("connection refused error = %q, want automatic retry", waiting.Error)
		}
	})
}

func TestContinuityPermanentErrorsFailImmediatelyWithoutRetry(t *testing.T) {
	cases := []struct {
		name         string
		status       int
		body         string
		redirect     bool
		wantCalls    int32
		wantErrMatch string
	}{
		{
			name:         "http_400_bad_request",
			status:       http.StatusBadRequest,
			body:         `{"error":{"type":"invalid_request_error","message":"unsupported model"}}`,
			wantCalls:    1,
			wantErrMatch: "HTTP 400",
		},
		{
			name:         "http_401_unauthorized_scrubs_key",
			status:       http.StatusUnauthorized,
			body:         `{"error":{"message":"bad key sk-secret-key-123456"}}`,
			wantCalls:    1,
			wantErrMatch: "HTTP 401",
		},
		{
			name:         "http_403_forbidden",
			status:       http.StatusForbidden,
			body:         `{"error":"forbidden"}`,
			wantCalls:    1,
			wantErrMatch: "HTTP 403",
		},
		{
			name:         "http_404_not_found",
			status:       http.StatusNotFound,
			body:         `{"error":"not found"}`,
			wantCalls:    1,
			wantErrMatch: "HTTP 404",
		},
		{
			name:         "unexpected_redirect",
			redirect:     true,
			wantCalls:    1,
			wantErrMatch: "unexpected redirect",
		},
		{
			name:         "invalid_json_decision_with_tools",
			status:       http.StatusOK,
			body:         `{"choices":[{"message":{"content":"not-json-decision"}}]}`,
			wantCalls:    2, // brain.go performs 1 corrective attempt within the single review step
			wantErrMatch: "JSON object",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if tc.redirect {
					http.Redirect(w, r, "https://example.org/other", http.StatusFound)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer provider.Close()

			t.Setenv("CONTINUANT_MODEL", "test-model")
			t.Setenv("CONTINUANT_BASE_URL", provider.URL+"/v1")
			t.Setenv("CONTINUANT_API_KEY", "sk-secret-key-123456")

			store, err := openStore(testPrivateDir(t), nil)
			if err != nil {
				t.Fatalf("openStore: %v", err)
			}
			defer store.Close()

			srv, err := newServer(store, ServerConfig{
				OwnerToken:  testOwnerToken,
				DeviceToken: testDeviceToken,
			})
			if err != nil {
				t.Fatalf("newServer: %v", err)
			}
			srv.Start()
			defer srv.Close()

			// Enable device on the invalid-json case so brain uses the JSON planner loop.
			rec := testJSONReq(t, srv.Handler(), http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
				"goal": "permanent failure test", "once": true, "device": tc.name == "invalid_json_decision_with_tools",
			})
			var g GoalView
			_ = json.Unmarshal(rec.Body.Bytes(), &g)

			failed := waitForGoal(t, store, g.ID, func(v GoalView) bool { return v.State == coordStateFailed })
			if failed.Next != "" || !strings.Contains(failed.Error, tc.wantErrMatch) {
				t.Fatalf("permanent failure view = %+v, want error containing %q and empty next", failed, tc.wantErrMatch)
			}
			if strings.Contains(failed.Error, "sk-secret-key-123456") {
				t.Fatalf("error leaked API key: %q", failed.Error)
			}
			time.Sleep(40 * time.Millisecond)
			if got := calls.Load(); got != tc.wantCalls {
				t.Fatalf("provider calls = %d, want %d (must not queue inference retries)", got, tc.wantCalls)
			}
		})
	}
}

func TestContinuityPauseAndRevisionCancellationDuringOutages(t *testing.T) {
	t.Run("global_and_individual_pause_preserve_cancellation_across_restart", func(t *testing.T) {
		var mu sync.Mutex
		now := time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC)
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}

		inFlightStarted := make(chan struct{}, 1)
		releaseInFlight := make(chan struct{})
		var inFlightCalls atomic.Int32
		var queuedCalls atomic.Int32
		var indivCalls atomic.Int32

		decideFn := func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
			switch goal {
			case "in-flight-outage":
				if inFlightCalls.Add(1) == 1 {
					inFlightStarted <- struct{}{}
					<-releaseInFlight
					// Ignore ctx.Done() deliberately to verify store revision/pause guards!
					return Decision{}, errModelUnavailable
				}
				return Decision{Action: "report", Text: "post-resume answer"}, nil

			case "queued-retry-goal":
				if queuedCalls.Add(1) == 1 {
					return Decision{}, errModelUnavailable
				}
				return Decision{Action: "report", Text: "resumed queued retry: " + strings.TrimSpace(evidence)}, nil

			case "indiv-paused-retry":
				indivCalls.Add(1)
				return Decision{}, errModelUnavailable

			default:
				return Decision{Action: "wait"}, nil
			}
		}
		fetchFn := func(ctx context.Context, raw string) (string, error) {
			return "fetched-evidence", nil
		}

		dir := testPrivateDir(t)
		store1, err := openStore(dir, clock)
		if err != nil {
			t.Fatalf("openStore 1: %v", err)
		}
		srv1, err := newServer(store1, ServerConfig{
			OwnerToken: testOwnerToken,
			Now:        clock,
			Decide:     decideFn,
			FetchPage:  fetchFn,
		})
		if err != nil {
			t.Fatalf("newServer 1: %v", err)
		}
		srv1.Start()
		h1 := srv1.Handler()

		// Goal A: hits 503 and queues retry, then paused individually.
		aRec := testJSONReq(t, h1, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
			"goal": "indiv-paused-retry", "once": true,
		})
		var gIndiv GoalView
		_ = json.Unmarshal(aRec.Body.Bytes(), &gIndiv)
		waitForGoal(t, store1, gIndiv.ID, func(v GoalView) bool {
			return v.State == coordStateWaiting && v.Next != ""
		})
		if rec := testJSONReq(t, h1, http.MethodPost, "/api/goals/"+gIndiv.ID+"/pause", testOwnerToken, nil); rec.Code != http.StatusOK {
			t.Fatalf("pause individual = %d", rec.Code)
		}

		// Goal B: fetches URL, hits 503, queues retry with session evidence.
		bRec := testJSONReq(t, h1, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
			"goal": "queued-retry-goal", "url": "https://example.com/ev", "once": true,
		})
		var gQueued GoalView
		_ = json.Unmarshal(bRec.Body.Bytes(), &gQueued)
		waitForGoal(t, store1, gQueued.ID, func(v GoalView) bool {
			return v.State == coordStateWaiting && v.Next != ""
		})

		// Goal C: in-flight worker paused globally just before returning errModelUnavailable.
		cRec := testJSONReq(t, h1, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
			"goal": "in-flight-outage", "once": true,
		})
		var gInFlight GoalView
		_ = json.Unmarshal(cRec.Body.Bytes(), &gInFlight)
		<-inFlightStarted

		if rec := testJSONReq(t, h1, http.MethodPost, "/api/settings", testOwnerToken, map[string]any{"paused": true}); rec.Code != http.StatusOK {
			t.Fatalf("global pause = %d", rec.Code)
		}
		close(releaseInFlight)
		time.Sleep(50 * time.Millisecond)

		for _, item := range store1.ListGoals() {
			if item.ID == gInFlight.ID && (item.State != coordStateReady || item.Error != "") {
				t.Fatalf("stale 503 mutated globally paused goal: %+v", item)
			}
		}

		// Restart while globally paused and advance past retry deadline: nothing dispatches.
		srv1.Close()
		_ = store1.Close()

		mu.Lock()
		now = now.Add(5 * time.Minute)
		mu.Unlock()

		store2, err := openStore(dir, clock)
		if err != nil {
			t.Fatalf("openStore 2: %v", err)
		}
		defer store2.Close()
		if err := store2.Recover(false); err != nil {
			t.Fatalf("Recover 2: %v", err)
		}
		srv2, err := newServer(store2, ServerConfig{
			OwnerToken: testOwnerToken,
			Now:        clock,
			Decide:     decideFn,
			FetchPage:  fetchFn,
		})
		if err != nil {
			t.Fatalf("newServer 2: %v", err)
		}
		srv2.Start()
		defer srv2.Close()
		h2 := srv2.Handler()

		time.Sleep(50 * time.Millisecond)
		if queuedCalls.Load() != 1 || indivCalls.Load() != 1 || inFlightCalls.Load() != 1 {
			t.Fatalf("goals dispatched while globally paused: queued=%d indiv=%d inflight=%d",
				queuedCalls.Load(), indivCalls.Load(), inFlightCalls.Load())
		}

		// Global resume: Goal B resumes with preserved evidence, Goal C finishes fresh, Goal A stays paused!
		if rec := testJSONReq(t, h2, http.MethodPost, "/api/settings", testOwnerToken, map[string]any{"paused": false}); rec.Code != http.StatusOK {
			t.Fatalf("global resume = %d", rec.Code)
		}

		waitForGoal(t, store2, gQueued.ID, func(v GoalView) bool {
			return v.State == coordStateCompleted && strings.Contains(v.Result, "fetched-evidence")
		})
		waitForGoal(t, store2, gInFlight.ID, func(v GoalView) bool {
			return v.State == coordStateCompleted && v.Result == "post-resume answer"
		})
		time.Sleep(40 * time.Millisecond)
		for _, item := range store2.ListGoals() {
			if item.ID == gIndiv.ID && item.State != coordStatePaused {
				t.Fatalf("individually paused goal resumed unexpectedly: %+v", item)
			}
		}
		if indivCalls.Load() != 1 {
			t.Fatalf("individually paused goal ran again: calls=%d", indivCalls.Load())
		}
	})

	t.Run("followup_supersedes_queued_retry_and_stale_outage_worker", func(t *testing.T) {
		var mu sync.Mutex
		now := time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC)
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}

		slowStarted := make(chan struct{}, 1)
		releaseSlow := make(chan struct{})
		var slowCalls atomic.Int32

		store, err := openStore(testPrivateDir(t), clock)
		if err != nil {
			t.Fatalf("openStore: %v", err)
		}
		defer store.Close()

		srv, err := newServer(store, ServerConfig{
			OwnerToken: testOwnerToken,
			Now:        clock,
			Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
				switch goal {
				case "Initial prompt":
					return Decision{Action: "report", Text: "Initial answer"}, nil
				case "Queued outage follow-up":
					return Decision{}, errModelUnavailable
				case "Superseding queued follow-up":
					return Decision{Action: "report", Text: "Updated answer after queued retry"}, nil
				case "In-flight outage follow-up":
					if slowCalls.Add(1) == 1 {
						slowStarted <- struct{}{}
						<-releaseSlow
						// Ignore ctx cancellation to test revision guard on CommitInferenceRetry.
						return Decision{}, errors.Join(errModelUnavailable, errors.New("stale outage"))
					}
					return Decision{Action: "report", Text: "unexpected"}, nil
				case "Latest instruction":
					return Decision{Action: "report", Text: "Latest answer wins"}, nil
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
		h := srv.Handler()

		// 1. Follow-up queues retry on outage, then newer follow-up supersedes queued retry immediately.
		cRec := testJSONReq(t, h, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
			"goal": "Initial prompt", "once": true,
		})
		var g GoalView
		_ = json.Unmarshal(cRec.Body.Bytes(), &g)
		waitForGoal(t, store, g.ID, func(v GoalView) bool { return v.State == coordStateCompleted })

		if rec := testJSONReq(t, h, http.MethodPost, "/api/goals/"+g.ID+"/message", testOwnerToken, map[string]any{
			"text": "Queued outage follow-up",
		}); rec.Code != http.StatusOK {
			t.Fatalf("follow-up 1 = %d", rec.Code)
		}
		waitForGoal(t, store, g.ID, func(v GoalView) bool {
			return v.State == coordStateWaiting && v.Next != ""
		})

		if rec := testJSONReq(t, h, http.MethodPost, "/api/goals/"+g.ID+"/message", testOwnerToken, map[string]any{
			"text": "Superseding queued follow-up",
		}); rec.Code != http.StatusOK {
			t.Fatalf("follow-up 2 = %d", rec.Code)
		}
		done1 := waitForGoal(t, store, g.ID, func(v GoalView) bool {
			return v.State == coordStateCompleted && v.Result == "Updated answer after queued retry"
		})
		if done1.Error != "" {
			t.Fatalf("unexpected error after superseding queued retry: %+v", done1)
		}

		// 2. Follow-up supersedes in-flight worker whose stale 503 returns late.
		if rec := testJSONReq(t, h, http.MethodPost, "/api/goals/"+g.ID+"/message", testOwnerToken, map[string]any{
			"text": "In-flight outage follow-up",
		}); rec.Code != http.StatusOK {
			t.Fatalf("follow-up 3 = %d", rec.Code)
		}
		<-slowStarted

		if rec := testJSONReq(t, h, http.MethodPost, "/api/goals/"+g.ID+"/message", testOwnerToken, map[string]any{
			"text": "Latest instruction",
		}); rec.Code != http.StatusOK {
			t.Fatalf("follow-up 4 = %d", rec.Code)
		}
		waitForGoal(t, store, g.ID, func(v GoalView) bool {
			return v.State == coordStateCompleted && v.Result == "Latest answer wins"
		})

		close(releaseSlow)
		time.Sleep(50 * time.Millisecond)
		for _, item := range store.ListGoals() {
			if item.ID == g.ID && (item.State != coordStateCompleted || item.Result != "Latest answer wins" || item.Error != "") {
				t.Fatalf("stale outage worker overwrote superseded goal: %+v", item)
			}
		}
	})
}

func TestContinuityBoundedSpecialistsAndDeviceRevocation(t *testing.T) {
	t.Run("specialists_bounded_parallelism_shared_budget_and_parent_cancel", func(t *testing.T) {
		store, err := openStore(testPrivateDir(t), nil)
		if err != nil {
			t.Fatalf("openStore: %v", err)
		}
		defer store.Close()

		srv, err := newServer(store, ServerConfig{OwnerToken: testOwnerToken})
		if err != nil {
			t.Fatalf("newServer: %v", err)
		}
		defer srv.Close()

		g, err := store.CreateGoalWithOptions("parallel-research", "", 0, GoalOptions{
			Once:           true,
			MaxSteps:       4,
			MaxSpecialists: 2,
		})
		if err != nil {
			t.Fatalf("CreateGoalWithOptions: %v", err)
		}
		rec, ok, err := store.ClaimDueGoalWithAttempt(time.Minute, 10*time.Second)
		if err != nil || !ok {
			t.Fatalf("ClaimDueGoalWithAttempt: %v %v", ok, err)
		}

		var active atomic.Int32
		var maxActive atomic.Int32
		runCtx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)

		tasks := []SpecialistTask{
			{
				Name: "s1", Budget: 1,
				Run: func(ctx context.Context, budget int) (string, int, error) {
					c := active.Add(1)
					for prev := maxActive.Load(); c > prev && !maxActive.CompareAndSwap(prev, c); prev = maxActive.Load() {
					}
					defer active.Add(-1)
					time.Sleep(25 * time.Millisecond)
					return "r1", 1, nil
				},
			},
			{
				Name: "s2", Budget: 1,
				Run: func(ctx context.Context, budget int) (string, int, error) {
					c := active.Add(1)
					for prev := maxActive.Load(); c > prev && !maxActive.CompareAndSwap(prev, c); prev = maxActive.Load() {
					}
					defer active.Add(-1)
					time.Sleep(25 * time.Millisecond)
					return "r2", 1, nil
				},
			},
			{
				Name: "s3", Budget: 2,
				Run: func(ctx context.Context, budget int) (string, int, error) {
					c := active.Add(1)
					for prev := maxActive.Load(); c > prev && !maxActive.CompareAndSwap(prev, c); prev = maxActive.Load() {
					}
					defer active.Add(-1)
					return "r3", 2, nil
				},
			},
			{
				Name: "s4-over-budget", Budget: 1,
				Run: func(ctx context.Context, budget int) (string, int, error) {
					return "should-not-run", 1, nil
				},
			},
		}
		res, err := srv.RunSpecialists(runCtx, rec, tasks)
		if err != nil {
			t.Fatalf("RunSpecialists: %v", err)
		}
		if maxActive.Load() > 2 {
			t.Fatalf("specialist concurrency = %d, want <= 2", maxActive.Load())
		}
		if !res[0].Committed || !res[1].Committed || !res[2].Committed {
			t.Fatalf("first three specialists should commit: %+v", res)
		}
		if !errors.Is(res[3].Err, errBudgetExhausted) {
			t.Fatalf("4th specialist err = %v, want errBudgetExhausted", res[3].Err)
		}

		// Now test parent pause cancelling an in-flight specialist and rejecting late commit.
		_, _, err = store.TriggerRun(g.ID)
		if err != nil {
			t.Fatalf("TriggerRun: %v", err)
		}
		rec2, ok, err := store.ClaimDueGoalWithAttempt(time.Minute, 10*time.Second)
		if err != nil || !ok {
			t.Fatalf("ClaimDueGoalWithAttempt 2: %v %v", ok, err)
		}
		started := make(chan struct{}, 1)
		parentCtx, cancelParent := context.WithCancelCause(context.Background())
		srv.registerRun(rec2.ID, rec2.Revision, cancelParent)

		doneCh := make(chan []SpecialistResult, 1)
		go func() {
			r, _ := srv.RunSpecialists(parentCtx, rec2, []SpecialistTask{{
				Name: "cancelled-specialist", Budget: 1,
				Run: func(ctx context.Context, budget int) (string, int, error) {
					started <- struct{}{}
					<-ctx.Done()
					return "late-output", 1, nil
				},
			}})
			doneCh <- r
		}()
		<-started
		_, newRev, err := store.PauseGoal(rec2.ID)
		if err != nil {
			t.Fatalf("PauseGoal: %v", err)
		}
		srv.cancelGoalRunsBefore(rec2.ID, newRev)

		out := <-doneCh
		if len(out) != 1 || out[0].Committed {
			t.Fatalf("paused parent specialist unexpectedly committed: %+v", out)
		}
	})

	t.Run("device_revocation_persists_across_restart_and_blocks_resume", func(t *testing.T) {
		dir := testPrivateDir(t)
		store1, err := openStore(dir, nil)
		if err != nil {
			t.Fatalf("openStore 1: %v", err)
		}
		srv1, err := newServer(store1, ServerConfig{
			OwnerToken:  testOwnerToken,
			DeviceToken: testDeviceToken,
			Decide: func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error) {
				return Decision{Action: "read", Text: "notes.md"}, nil
			},
		})
		if err != nil {
			t.Fatalf("newServer 1: %v", err)
		}
		srv1.Start()
		h1 := srv1.Handler()

		cRec := testJSONReq(t, h1, http.MethodPost, "/api/goals", testOwnerToken, map[string]any{
			"goal": "needs-device", "once": true, "device": true,
		})
		var g GoalView
		_ = json.Unmarshal(cRec.Body.Bytes(), &g)
		waitForGoal(t, store1, g.ID, func(v GoalView) bool { return v.State == coordStateWaiting && v.Pending == "notes.md" })

		jobRec := testJSONReq(t, h1, http.MethodGet, "/api/device/job", testDeviceToken, nil)
		if jobRec.Code != http.StatusOK {
			t.Fatalf("initial GET /api/device/job = %d", jobRec.Code)
		}
		var job deviceJobResponse
		_ = json.Unmarshal(jobRec.Body.Bytes(), &job)

		// Revoke device connection.
		if _, revoked, err := store1.RevokeConnection("device"); err != nil {
			t.Fatalf("RevokeConnection: %v", err)
		} else {
			for id, rev := range revoked {
				srv1.cancelGoalRunsBefore(id, rev)
			}
		}

		// Revoked device is immediately rejected on both poll and result.
		if rec := testJSONReq(t, h1, http.MethodGet, "/api/device/job", testDeviceToken, nil); rec.Code != http.StatusUnauthorized {
			t.Fatalf("revoked device GET /api/device/job = %d, want 401", rec.Code)
		}
		if rec := testJSONReq(t, h1, http.MethodPost, "/api/device/result", testDeviceToken, map[string]any{"id": job.ID, "text": "late"}); rec.Code != http.StatusUnauthorized {
			t.Fatalf("revoked device POST /api/device/result = %d, want 401", rec.Code)
		}

		// Resume rechecks grants and fails with 409 while device is revoked.
		if rec := testJSONReq(t, h1, http.MethodPost, "/api/goals/"+g.ID+"/resume", testOwnerToken, nil); rec.Code != http.StatusConflict {
			t.Fatalf("resume with revoked device = %d, want 409", rec.Code)
		}

		srv1.Close()
		_ = store1.Close()

		// Restart: device revocation persists.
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
		})
		if err != nil {
			t.Fatalf("newServer 2: %v", err)
		}
		defer srv2.Close()
		if rec := testJSONReq(t, srv2.Handler(), http.MethodGet, "/api/device/job", testDeviceToken, nil); rec.Code != http.StatusUnauthorized {
			t.Fatalf("revoked device after restart = %d, want 401", rec.Code)
		}
		// Explicitly re-selecting device with fresh generation allows resume again.
		if _, err := store2.SelectConnection("device", "device-repaired-v2", "Laptop", "laptop-2", ""); err != nil {
			t.Fatalf("SelectConnection: %v", err)
		}
		if rec := testJSONReq(t, srv2.Handler(), http.MethodPost, "/api/goals/"+g.ID+"/resume", testOwnerToken, nil); rec.Code != http.StatusOK {
			t.Fatalf("resume after fresh device selection = %d %s", rec.Code, rec.Body.String())
		}
	})
}
