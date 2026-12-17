package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

const (
	browserTestOwnerToken  = "owner-secret-token-1234567890"
	browserTestDeviceToken = "device-secret-token-1234567890"
	browserTestToken       = "browser-secret-token-1234567890"
)

func newTestBrowserBroker(t *testing.T, cfg browserBrokerConfig) (*browserBroker, *httptest.Server) {
	t.Helper()
	if cfg.LoadTokens == nil {
		cfg.LoadTokens = func() (string, string, string) {
			return browserTestToken, browserTestOwnerToken, browserTestDeviceToken
		}
	}
	b := newBrowserBroker(cfg)
	srv := httptest.NewServer(http.HandlerFunc(b.serveHTTP))
	t.Cleanup(srv.Close)
	return b, srv
}

func doBrowserHTTP(t *testing.T, client *http.Client, method, url, token string, body any, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			reader = strings.NewReader(v)
		case []byte:
			reader = bytes.NewReader(v)
		default:
			data, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
			reader = bytes.NewReader(data)
		}
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, raw
}

func TestBrowserTokenValidation(t *testing.T) {
	cases := []struct {
		name    string
		browser string
		owner   string
		device  string
		wantErr bool
	}{
		{
			name:    "valid distinct token",
			browser: "browser-secret-token-1234567890",
			owner:   browserTestOwnerToken,
			device:  browserTestDeviceToken,
			wantErr: false,
		},
		{
			name:    "empty token",
			browser: "",
			owner:   browserTestOwnerToken,
			wantErr: true,
		},
		{
			name:    "too short 23 bytes",
			browser: strings.Repeat("a", 23),
			owner:   browserTestOwnerToken,
			wantErr: true,
		},
		{
			name:    "exact minimum 24 bytes",
			browser: strings.Repeat("b", 24),
			owner:   browserTestOwnerToken,
			wantErr: false,
		},
		{
			name:    "contains space",
			browser: "browser secret token 123456",
			owner:   browserTestOwnerToken,
			wantErr: true,
		},
		{
			name:    "contains newline",
			browser: "browser-secret-token-1234\n",
			owner:   browserTestOwnerToken,
			wantErr: true,
		},
		{
			name:    "non-ascii rejected",
			browser: "browser-secret-token-1234é",
			owner:   browserTestOwnerToken,
			wantErr: true,
		},
		{
			name:    "matches owner token",
			browser: browserTestOwnerToken,
			owner:   browserTestOwnerToken,
			device:  browserTestDeviceToken,
			wantErr: true,
		},
		{
			name:    "matches device token",
			browser: browserTestDeviceToken,
			owner:   browserTestOwnerToken,
			device:  browserTestDeviceToken,
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := browserValidateToken(tc.browser, tc.owner, tc.device)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for %s: %v", tc.name, err)
			}
			if err != nil && len(tc.browser) >= 8 && strings.Contains(err.Error(), tc.browser) {
				t.Fatalf("error message leaked token value: %v", err)
			}
		})
	}
}

func TestBrowserAuthAndCORS(t *testing.T) {
	_, srv := newTestBrowserBroker(t, browserBrokerConfig{})
	client := srv.Client()

	// Unauthenticated requests must be rejected before routing.
	for _, tc := range []struct {
		method string
		path   string
		token  string
	}{
		{http.MethodGet, "/api/browser/status", ""},
		{http.MethodGet, "/api/browser/poll", ""},
		{http.MethodPost, "/api/browser/result", ""},
		{http.MethodGet, "/api/browser/unknown", ""},
		{http.MethodGet, "/api/browser/status", browserTestOwnerToken},
		{http.MethodGet, "/api/browser/poll", browserTestDeviceToken},
		{http.MethodGet, "/api/browser/poll", "wrong-token-that-is-over-24-bytes"},
	} {
		resp, _ := doBrowserHTTP(t, client, tc.method, srv.URL+tc.path, tc.token, nil, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s %s with token=%q: got %d, want 401", tc.method, tc.path, tc.token, resp.StatusCode)
		}
		if resp.Header.Get("WWW-Authenticate") != "Bearer" {
			t.Fatalf("missing WWW-Authenticate Bearer header")
		}
		if resp.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("unexpected ACAO header without extension origin: %q", resp.Header.Get("Access-Control-Allow-Origin"))
		}
	}

	// Security headers + valid auth.
	resp, _ := doBrowserHTTP(t, client, http.MethodGet, srv.URL+"/api/browser/status", browserTestToken, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status got %d, want 200", resp.StatusCode)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" ||
		resp.Header.Get("Cache-Control") != "no-store" ||
		resp.Header.Get("X-Frame-Options") != "DENY" ||
		resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing defensive headers: %+v", resp.Header)
	}

	// Authenticated unknown subpath -> 404; wrong method -> 405.
	resp, _ = doBrowserHTTP(t, client, http.MethodGet, srv.URL+"/api/browser/nope", browserTestToken, nil, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown subpath got %d, want 404", resp.StatusCode)
	}
	resp, _ = doBrowserHTTP(t, client, http.MethodPost, srv.URL+"/api/browser/poll", browserTestToken, nil, nil)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST poll got %d, want 405", resp.StatusCode)
	}
	resp, _ = doBrowserHTTP(t, client, http.MethodGet, srv.URL+"/api/browser/result", browserTestToken, nil, nil)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET result got %d, want 405", resp.StatusCode)
	}

	// No public CORS for web origins or malformed extension origins.
	for _, badOrigin := range []string{
		"https://evil.example",
		"http://localhost:3000",
		"null",
		"chrome-extension://short",
		"chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/path",
		"chrome-extension://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	} {
		resp, _ = doBrowserHTTP(t, client, http.MethodOptions, srv.URL+"/api/browser/poll", "", nil, map[string]string{
			"Origin": badOrigin,
		})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("OPTIONS origin=%q: got %d, want 403", badOrigin, resp.StatusCode)
		}
		if acao := resp.Header.Get("Access-Control-Allow-Origin"); acao != "" {
			t.Fatalf("OPTIONS origin=%q emitted ACAO=%q", badOrigin, acao)
		}

		resp, _ = doBrowserHTTP(t, client, http.MethodGet, srv.URL+"/api/browser/status", browserTestToken, nil, map[string]string{
			"Origin": badOrigin,
		})
		if acao := resp.Header.Get("Access-Control-Allow-Origin"); acao != "" {
			t.Fatalf("GET origin=%q emitted ACAO=%q", badOrigin, acao)
		}
	}

	// Valid chrome-extension:// origin gets exact ACAO (never * or credentials).
	extOrigin := "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
	resp, _ = doBrowserHTTP(t, client, http.MethodOptions, srv.URL+"/api/browser/poll", "", nil, map[string]string{
		"Origin": extOrigin,
	})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("valid ext OPTIONS got %d, want 204", resp.StatusCode)
	}
	if resp.Header.Get("Access-Control-Allow-Origin") != extOrigin {
		t.Fatalf("ACAO=%q, want %q", resp.Header.Get("Access-Control-Allow-Origin"), extOrigin)
	}
	if resp.Header.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("must not set Access-Control-Allow-Credentials")
	}
	if resp.Header.Get("Vary") != "Origin" {
		t.Fatalf("Vary=%q, want Origin", resp.Header.Get("Vary"))
	}

	// Unconfigured / colliding token must reject even valid extension OPTIONS and GET.
	_, badSrv := newTestBrowserBroker(t, browserBrokerConfig{
		LoadTokens: func() (string, string, string) {
			return browserTestOwnerToken, browserTestOwnerToken, browserTestDeviceToken
		},
	})
	resp, _ = doBrowserHTTP(t, badSrv.Client(), http.MethodGet, badSrv.URL+"/api/browser/status", browserTestOwnerToken, nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("colliding browser token got %d, want 401", resp.StatusCode)
	}
}

func TestBrowserBrokerRoundTripSanitizationAndBounds(t *testing.T) {
	b, srv := newTestBrowserBroker(t, browserBrokerConfig{
		RequestTimeout: 5 * time.Second,
		LeaseDuration:  2 * time.Second,
	})
	client := srv.Client()

	// Empty poll returns 204.
	resp, _ := doBrowserHTTP(t, client, http.MethodGet, srv.URL+"/api/browser/poll", browserTestToken, nil, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("empty poll got %d, want 204", resp.StatusCode)
	}

	// Start long-poll concurrently BEFORE readBrowser arrives; it should wake immediately.
	pollDone := make(chan browserPollResponse, 1)
	go func() {
		r, raw := doBrowserHTTP(t, client, http.MethodGet, srv.URL+"/api/browser/poll?wait=5", browserTestToken, nil, nil)
		if r.StatusCode != http.StatusOK {
			t.Errorf("long-poll got %d, want 200", r.StatusCode)
			return
		}
		var job browserPollResponse
		if err := json.Unmarshal(raw, &job); err != nil {
			t.Errorf("decode poll job: %v", err)
			return
		}
		pollDone <- job
	}()

	time.Sleep(25 * time.Millisecond)

	readResCh := make(chan struct {
		text string
		err  error
	}, 1)
	go func() {
		txt, err := b.read(context.Background(), "Check the release checklist status", "")
		readResCh <- struct {
			text string
			err  error
		}{txt, err}
	}()

	var job browserPollResponse
	select {
	case job = <-pollDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for long-poll to receive request")
	}

	if job.ID == "" || job.OpenURL != "" || job.Query != "Check the release checklist status" {
		t.Fatalf("unexpected job payload: %+v", job)
	}

	// Invalid tab URL (http://) must be rejected with 400 and NOT consume the live request.
	resp, _ = doBrowserHTTP(t, client, http.MethodPost, srv.URL+"/api/browser/result", browserTestToken, browserResultPayload{
		ID: job.ID,
		Tabs: []browserTabResult{{
			Title:   "Insecure",
			URL:     "http://insecure.example/page",
			Origin:  "http://insecure.example",
			Excerpt: "nope",
		}},
		PermittedOrigins: 1,
	}, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("non-https tab url got %d, want 400", resp.StatusCode)
	}

	// Mismatched origin must also be rejected with 400 and NOT consume the live request.
	resp, _ = doBrowserHTTP(t, client, http.MethodPost, srv.URL+"/api/browser/result", browserTestToken, browserResultPayload{
		ID: job.ID,
		Tabs: []browserTabResult{{
			Title:   "Mismatch",
			URL:     "https://actual.example/page",
			Origin:  "https://granted.example",
			Excerpt: "nope",
		}},
		PermittedOrigins: 1,
	}, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("origin mismatch got %d, want 400", resp.StatusCode)
	}

	// Valid submission containing secrets & huge text -> accepted, sanitized, redacted, bounded.
	hugeExcerpt := "Release v2.4 is green. Secret leak test: " + browserTestToken +
		" and Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig and api_key=supersecret12345. " +
		strings.Repeat("日本語テスト ", 600)
	resp, _ = doBrowserHTTP(t, client, http.MethodPost, srv.URL+"/api/browser/result", browserTestToken, browserResultPayload{
		ID: job.ID,
		Tabs: []browserTabResult{{
			Title:   "Release Checklist\x00  v2.4",
			URL:     "https://docs.example.com/release?id=42&access_token=topsecret&api_key=abc#frag_secret",
			Origin:  "https://docs.example.com",
			Excerpt: hugeExcerpt,
		}},
		MatchedCount:     1,
		ScannedCount:     312,
		PermittedOrigins: 2,
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid result got %d, want 200", resp.StatusCode)
	}

	res := <-readResCh
	if res.err != nil {
		t.Fatalf("read returned unexpected error: %v", res.err)
	}
	if !utf8.ValidString(res.text) {
		t.Fatal("returned text is not valid UTF-8")
	}
	if len(res.text) > browserMaxEvidenceBytes {
		t.Fatalf("returned text length %d exceeds limit %d", len(res.text), browserMaxEvidenceBytes)
	}
	for _, forbidden := range []string{
		browserTestToken,
		"eyJhbGciOiJIUzI1NiJ9",
		"supersecret12345",
		"topsecret",
		"frag_secret",
	} {
		if strings.Contains(res.text, forbidden) {
			t.Fatalf("returned text leaked forbidden string %q:\n%s", forbidden, res.text)
		}
	}
	if !strings.Contains(res.text, "https://docs.example.com/release?id=42") {
		t.Fatalf("expected sanitized URL with safe query param id=42, got:\n%s", res.text)
	}
	if !strings.Contains(res.text, "Release v2.4 is green.") || !strings.Contains(res.text, "312 scanned") {
		t.Fatalf("expected visible text and scan count, got:\n%s", res.text)
	}
}

func TestBrowserBrokerStaleDuplicateAndUnknownRejection(t *testing.T) {
	var mu sync.Mutex
	fakeNow := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return fakeNow
	}

	b, srv := newTestBrowserBroker(t, browserBrokerConfig{
		RequestTimeout: 500 * time.Millisecond,
		LeaseDuration:  250 * time.Millisecond,
		Now:            nowFn,
	})
	client := srv.Client()

	// Unknown ID -> 409.
	resp, _ := doBrowserHTTP(t, client, http.MethodPost, srv.URL+"/api/browser/result", browserTestToken, browserResultPayload{
		ID:               "0123456789abcdef0123456789abcdef",
		PermittedOrigins: 1,
	}, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("unknown ID got %d, want 409", resp.StatusCode)
	}

	// Oversized body -> 413.
	resp, _ = doBrowserHTTP(t, client, http.MethodPost, srv.URL+"/api/browser/result", browserTestToken,
		`{"id":"abc","tabs":[{"title":"t","url":"https://a.example","excerpt":"`+strings.Repeat("x", browserMaxResultBodyBytes+100)+`"}]}`, nil)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body got %d, want 413", resp.StatusCode)
	}

	// Live request: unleased submission rejected, first valid submission accepted, duplicate rejected.
	doneCh := make(chan error, 1)
	go func() {
		_, err := b.read(context.Background(), "duplicate test query", "")
		doneCh <- err
	}()

	// Wait for request to be queued.
	var unleasedID string
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		b.mu.Lock()
		if len(b.order) == 1 {
			unleasedID = b.order[0]
		}
		b.mu.Unlock()
		if unleasedID != "" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if unleasedID == "" {
		t.Fatal("request did not enqueue")
	}

	// Posting before polling (unleased) -> 409.
	resp, _ = doBrowserHTTP(t, client, http.MethodPost, srv.URL+"/api/browser/result", browserTestToken, browserResultPayload{
		ID:               unleasedID,
		PermittedOrigins: 1,
		ScannedCount:     10,
	}, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("unleased ID got %d, want 409", resp.StatusCode)
	}

	// Poll to lease it.
	resp, raw := doBrowserHTTP(t, client, http.MethodGet, srv.URL+"/api/browser/poll", browserTestToken, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("poll got %d, want 200", resp.StatusCode)
	}
	var job browserPollResponse
	if err := json.Unmarshal(raw, &job); err != nil {
		t.Fatalf("decode job: %v", err)
	}

	// First valid result -> 200.
	resp, _ = doBrowserHTTP(t, client, http.MethodPost, srv.URL+"/api/browser/result", browserTestToken, browserResultPayload{
		ID:               job.ID,
		PermittedOrigins: 1,
		ScannedCount:     10,
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first result got %d, want 200", resp.StatusCode)
	}
	if err := <-doneCh; err != nil {
		t.Fatalf("read failed: %v", err)
	}

	// Duplicate result for same ID -> 409.
	resp, _ = doBrowserHTTP(t, client, http.MethodPost, srv.URL+"/api/browser/result", browserTestToken, browserResultPayload{
		ID:               job.ID,
		PermittedOrigins: 1,
		ScannedCount:     10,
	}, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate result got %d, want 409", resp.StatusCode)
	}

	// Stale/expired request rejection via fake clock advancement.
	expCh := make(chan error, 1)
	go func() {
		_, err := b.read(context.Background(), "expiry test query", "")
		expCh <- err
	}()
	time.Sleep(20 * time.Millisecond)

	resp, raw = doBrowserHTTP(t, client, http.MethodGet, srv.URL+"/api/browser/poll", browserTestToken, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("poll for expiry test got %d, want 200", resp.StatusCode)
	}
	var expJob browserPollResponse
	if err := json.Unmarshal(raw, &expJob); err != nil {
		t.Fatalf("decode expiry job: %v", err)
	}

	// Advance fake clock past 500ms lifetime.
	mu.Lock()
	fakeNow = fakeNow.Add(time.Second)
	mu.Unlock()

	resp, _ = doBrowserHTTP(t, client, http.MethodPost, srv.URL+"/api/browser/result", browserTestToken, browserResultPayload{
		ID:               expJob.ID,
		PermittedOrigins: 1,
		ScannedCount:     5,
	}, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expired result got %d, want 409", resp.StatusCode)
	}

	err := <-expCh
	if !errors.Is(err, errBrowserUnavailable) {
		t.Fatalf("expected errBrowserUnavailable, got %v", err)
	}
}

func TestBrowserBrokerPromptContextCancellation(t *testing.T) {
	b, srv := newTestBrowserBroker(t, browserBrokerConfig{
		RequestTimeout: 30 * time.Second,
		LeaseDuration:  10 * time.Second,
	})
	client := srv.Client()

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := b.read(ctx, "cancel promptly test", "")
		errCh <- err
	}()

	time.Sleep(20 * time.Millisecond)

	resp, raw := doBrowserHTTP(t, client, http.MethodGet, srv.URL+"/api/browser/poll", browserTestToken, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("poll got %d, want 200", resp.StatusCode)
	}
	var job browserPollResponse
	if err := json.Unmarshal(raw, &job); err != nil {
		t.Fatalf("decode job: %v", err)
	}

	cancelStart := time.Now()
	cancel()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if elapsed := time.Since(cancelStart); elapsed > 200*time.Millisecond {
			t.Fatalf("context cancellation took too long: %v", elapsed)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("readBrowser did not honor context cancellation promptly")
	}

	// Late reply after cancellation must be rejected with 409.
	resp, _ = doBrowserHTTP(t, client, http.MethodPost, srv.URL+"/api/browser/result", browserTestToken, browserResultPayload{
		ID:               job.ID,
		PermittedOrigins: 1,
		ScannedCount:     1,
	}, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("late reply after cancel got %d, want 409", resp.StatusCode)
	}
}

func TestBrowserBrokerLeaseRedeliveryAfterDisconnect(t *testing.T) {
	b, srv := newTestBrowserBroker(t, browserBrokerConfig{
		RequestTimeout: 2 * time.Second,
		LeaseDuration:  50 * time.Millisecond,
	})
	client := srv.Client()

	resCh := make(chan struct {
		text string
		err  error
	}, 1)
	go func() {
		text, err := b.read(context.Background(), "reconnect freshness test", "")
		resCh <- struct {
			text string
			err  error
		}{text, err}
	}()

	time.Sleep(20 * time.Millisecond)

	// First extension leases the request and disconnects before replying.
	resp, raw := doBrowserHTTP(t, client, http.MethodGet, srv.URL+"/api/browser/poll", browserTestToken, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first poll got %d, want 200", resp.StatusCode)
	}
	var job1 browserPollResponse
	if err := json.Unmarshal(raw, &job1); err != nil {
		t.Fatalf("decode job1: %v", err)
	}

	// Immediate poll while leased gets 204.
	resp, _ = doBrowserHTTP(t, client, http.MethodGet, srv.URL+"/api/browser/poll", browserTestToken, nil, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("poll during active lease got %d, want 204", resp.StatusCode)
	}

	// Wait for lease to expire; reconnected extension receives the live request.
	time.Sleep(70 * time.Millisecond)
	resp, raw = doBrowserHTTP(t, client, http.MethodGet, srv.URL+"/api/browser/poll", browserTestToken, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("redelivery poll got %d, want 200", resp.StatusCode)
	}
	var job2 browserPollResponse
	if err := json.Unmarshal(raw, &job2); err != nil {
		t.Fatalf("decode job2: %v", err)
	}
	if job2.ID != job1.ID {
		t.Fatalf("expected same live request ID %q, got %q", job1.ID, job2.ID)
	}

	// Reconnected extension posts fresh content.
	resp, _ = doBrowserHTTP(t, client, http.MethodPost, srv.URL+"/api/browser/result", browserTestToken, browserResultPayload{
		ID: job2.ID,
		Tabs: []browserTabResult{{
			Title:   "Live Status",
			URL:     "https://status.example.com/fresh",
			Origin:  "https://status.example.com",
			Excerpt: "Fresh value after reconnect: 99%",
		}},
		MatchedCount:     1,
		ScannedCount:     40,
		PermittedOrigins: 1,
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reconnected result got %d, want 200", resp.StatusCode)
	}

	res := <-resCh
	if res.err != nil {
		t.Fatalf("readBrowser failed: %v", res.err)
	}
	if !strings.Contains(res.text, "Fresh value after reconnect: 99%") {
		t.Fatalf("unexpected result text: %s", res.text)
	}

	// Late duplicate from old disconnected attempt gets 409.
	resp, _ = doBrowserHTTP(t, client, http.MethodPost, srv.URL+"/api/browser/result", browserTestToken, browserResultPayload{
		ID: job1.ID,
		Tabs: []browserTabResult{{
			Title:   "Stale Status",
			URL:     "https://status.example.com/old",
			Origin:  "https://status.example.com",
			Excerpt: "Stale value: 10%",
		}},
		PermittedOrigins: 1,
	}, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("stale duplicate got %d, want 409", resp.StatusCode)
	}
}

func TestBrowserPackageFunctionsEnvIntegration(t *testing.T) {
	t.Setenv("CONTINUANT_TOKEN", browserTestOwnerToken)
	t.Setenv("CONTINUANT_DEVICE_TOKEN", browserTestDeviceToken)

	// Unconfigured browser token -> readBrowser returns error immediately.
	t.Setenv("CONTINUANT_BROWSER_TOKEN", "")
	if _, err := readBrowser(context.Background(), "check docs", ""); err == nil {
		t.Fatal("expected error when CONTINUANT_BROWSER_TOKEN is unset")
	}

	// Duplicate of owner token -> rejected.
	t.Setenv("CONTINUANT_BROWSER_TOKEN", browserTestOwnerToken)
	if _, err := readBrowser(context.Background(), "check docs", ""); err == nil {
		t.Fatal("expected error when CONTINUANT_BROWSER_TOKEN equals CONTINUANT_TOKEN")
	}

	// Valid distinct token -> full round-trip via package handleBrowser + readBrowser.
	t.Setenv("CONTINUANT_BROWSER_TOKEN", browserTestToken)
	srv := httptest.NewServer(http.HandlerFunc(handleBrowser))
	defer srv.Close()

	resCh := make(chan struct {
		text string
		err  error
	}, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		txt, err := readBrowser(ctx, "package integration check", "https://work.example.com/board")
		resCh <- struct {
			text string
			err  error
		}{txt, err}
	}()

	resp, raw := doBrowserHTTP(t, srv.Client(), http.MethodGet, srv.URL+"/api/browser/poll?wait=3", browserTestToken, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("package handleBrowser poll got %d, want 200", resp.StatusCode)
	}
	var job browserPollResponse
	if err := json.Unmarshal(raw, &job); err != nil {
		t.Fatalf("decode job: %v", err)
	}

	if job.OpenURL != "https://work.example.com/board" || !strings.Contains(string(raw), `"open_url":`) {
		t.Fatalf("wrong navigation target: %s", raw)
	}
	resp, _ = doBrowserHTTP(t, srv.Client(), http.MethodPost, srv.URL+"/api/browser/result", browserTestToken, browserResultPayload{
		ID: job.ID,
		Tabs: []browserTabResult{{
			Title:   "Integration Tab",
			URL:     "https://work.example.com/board",
			Origin:  "https://work.example.com",
			Excerpt: "All checks passing",
		}},
		MatchedCount:     1,
		ScannedCount:     150,
		PermittedOrigins: 1,
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("package handleBrowser result got %d, want 200", resp.StatusCode)
	}

	res := <-resCh
	if res.err != nil {
		t.Fatalf("package readBrowser failed: %v", res.err)
	}
	if !strings.Contains(res.text, "All checks passing") {
		t.Fatalf("unexpected text: %s", res.text)
	}
}

func TestBrowserExtensionArtifactsAndSafetyInvariants(t *testing.T) {
	extDir := "extension"
	manifestBytes, err := os.ReadFile(filepath.Join(extDir, "manifest.json"))
	if err != nil {
		t.Fatalf("read extension/manifest.json: %v", err)
	}

	var manifest struct {
		ManifestVersion         int      `json:"manifest_version"`
		Incognito               string   `json:"incognito"`
		Permissions             []string `json:"permissions"`
		HostPermissions         []string `json:"host_permissions"`
		OptionalHostPermissions []string `json:"optional_host_permissions"`
		Background              struct {
			ServiceWorker string `json:"service_worker"`
		} `json:"background"`
		OptionsUI struct {
			Page string `json:"page"`
		} `json:"options_ui"`
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatalf("parse manifest.json: %v", err)
	}
	if manifest.ManifestVersion != 3 {
		t.Fatalf("manifest_version = %d, want 3", manifest.ManifestVersion)
	}
	if manifest.Incognito != "not_allowed" {
		t.Fatalf("incognito = %q, want not_allowed", manifest.Incognito)
	}
	if len(manifest.HostPermissions) != 0 {
		t.Fatalf("extension must be opt-in with empty host_permissions, got %v", manifest.HostPermissions)
	}
	for _, perm := range manifest.Permissions {
		switch perm {
		case "cookies", "activeTab", "history", "bookmarks", "webRequest", "<all_urls>":
			t.Fatalf("forbidden permission %q in manifest.json", perm)
		}
	}
	for _, file := range []string{manifest.Background.ServiceWorker, manifest.OptionsUI.Page, "lib.js", "options.js", "README.md"} {
		if _, err := os.Stat(filepath.Join(extDir, file)); err != nil {
			t.Fatalf("expected extension file %s: %v", file, err)
		}
	}

	htmlBytes, err := os.ReadFile(filepath.Join(extDir, "options.html"))
	if err != nil {
		t.Fatalf("read options.html: %v", err)
	}
	htmlStr := string(htmlBytes)
	if strings.Contains(htmlStr, "onclick=") || strings.Contains(htmlStr, "onsubmit=") {
		t.Fatal("options.html must not contain inline event handlers")
	}

	for _, jsFile := range []string{"lib.js", "background.js", "options.js"} {
		raw, err := os.ReadFile(filepath.Join(extDir, jsFile))
		if err != nil {
			t.Fatalf("read %s: %v", jsFile, err)
		}
		src := string(raw)
		for _, forbidden := range []string{
			"chrome.storage.sync",
			"chrome.cookies",
			"document.cookie",
			"chrome.tabs.update",
			"chrome.windows.update",
			"eval(",
			"new Function",
			"innerHTML",
		} {
			if strings.Contains(src, forbidden) {
				t.Fatalf("%s contains forbidden API/pattern %q", jsFile, forbidden)
			}
		}
	}
}

func TestBrowserNavigationLeaseIsNotReissued(t *testing.T) {
	b, _ := newTestBrowserBroker(t, browserBrokerConfig{LeaseDuration: time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.read(ctx, "check", "https://example.org/guide")
	job, ok := b.leaseRequest(ctx, time.Second)
	if !ok || job.OpenURL != "https://example.org/guide" {
		t.Fatal("missing navigation")
	}
	time.Sleep(5 * time.Millisecond)
	if _, ok = b.leaseRequest(ctx, 0); ok {
		t.Fatal("duplicate navigation")
	}
}
