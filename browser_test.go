package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/khoipm06/continuant/policy"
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

// ---------------------------------------------------------------------------
// US3 (T007 / SC-3): Browser Isolation, Explicit Grants, Revocation During
// Navigation, Account Replacement, Handback, API Preference & Workflow Replay
// ---------------------------------------------------------------------------

type stubIsolatedRunner struct {
	mu    sync.Mutex
	calls int
	fn    func(ctx context.Context, profileDir, rawURL string) (IsolatedBrowserPage, error)
}

func (r *stubIsolatedRunner) FetchIsolated(ctx context.Context, profileDir, rawURL string) (IsolatedBrowserPage, error) {
	r.mu.Lock()
	r.calls++
	fn := r.fn
	r.mu.Unlock()
	if fn != nil {
		return fn(ctx, profileDir, rawURL)
	}
	return IsolatedBrowserPage{
		URL:        rawURL,
		Origin:     "https://docs.example.com",
		Title:      "Isolated Docs",
		Text:       "Public status OK",
		Anchors:    []string{"status-table-v1"},
		StatusCode: http.StatusOK,
		Source:     ProfileServerIsolated,
	}, nil
}

type stubAPIAdapter struct {
	mu    sync.Mutex
	calls int
	page  IsolatedBrowserPage
	err   error
}

func (a *stubAPIAdapter) FetchAPI(_ context.Context, rawURL string) (IsolatedBrowserPage, error) {
	a.mu.Lock()
	a.calls++
	a.mu.Unlock()
	if a.err != nil {
		return IsolatedBrowserPage{}, a.err
	}
	p := a.page
	if p.URL == "" {
		p.URL = rawURL
	}
	return p, nil
}

func TestBrowserSC3DefaultServerIsolatedVsExplicitClientGrant(t *testing.T) {
	store := newTestPolicyStore(t)
	now := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	hub := NewOwnerControlHub(clock)
	broker, _ := newTestBrowserBroker(t, browserBrokerConfig{
		RequestTimeout: 5 * time.Second,
		ControlGate:    hub,
		Now:            clock,
	})
	runner := &stubIsolatedRunner{}

	mgr := NewBrowserSessionManager(store, hub, clock)
	if _, err := mgr.RegisterConnection(BrowserConnectionConfig{
		ConnectionID:   "browser:server",
		Profile:        ProfileServerIsolated,
		AccountID:      "sandbox-browser",
		DisplayName:    "Isolated Server Browser",
		TargetID:       "iso-browser-1",
		IsolatedRunner: runner,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RegisterConnection(BrowserConnectionConfig{
		ConnectionID: "browser:client",
		Profile:      ProfileClientGranted,
		AccountID:    "chrome-acct-1",
		DisplayName:  "Work Chrome",
		TargetID:     "chrome-profile-1",
		Broker:       broker,
	}); err != nil {
		t.Fatal(err)
	}

	// Default session uses isolated server browser with disposable 0700 profile dir.
	isoSess, err := mgr.OpenSession(context.Background(), BrowserSessionRequest{})
	if err != nil {
		t.Fatalf("default OpenSession failed: %v", err)
	}
	if isoSess.Profile != ProfileServerIsolated {
		t.Fatalf("default profile = %q, want %q", isoSess.Profile, ProfileServerIsolated)
	}
	if isoSess.ProfileDir == "" {
		t.Fatal("expected disposable ProfileDir for isolated server browser")
	}
	if info, err := os.Stat(isoSess.ProfileDir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("ProfileDir stat = %v %v", info, err)
	}
	page, err := mgr.FetchIsolatedPage(context.Background(), isoSess.ID, "https://docs.example.com/status")
	if err != nil {
		t.Fatalf("FetchIsolatedPage: %v", err)
	}
	if page.Source != ProfileServerIsolated || !strings.Contains(page.Text, "Public status OK") {
		t.Fatalf("unexpected isolated page: %+v", page)
	}
	if err := mgr.CloseSession(isoSess.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(isoSess.ProfileDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("disposable ProfileDir %q was not removed on close", isoSess.ProfileDir)
	}

	// Client browser fails closed until owner controls are authorized AND explicit task + grant exist.
	if _, err := mgr.OpenSession(context.Background(), BrowserSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "browser:client",
		Origin:              "https://docs.example.com",
		Operation:           "tab_search",
		ExplicitTaskRequest: true,
		Revision:            1,
	}); !errors.Is(err, ErrOwnerControlsUnauthorized) {
		t.Fatalf("client open without owner auth = %v, want ErrOwnerControlsUnauthorized", err)
	}

	// Authorize owner controls with target selected.
	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-1",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
		SelectedTarget:  "chrome-profile-1",
	}); err != nil {
		t.Fatal(err)
	}

	// Implicit client request (ExplicitTaskRequest=false) rejected.
	if _, err := mgr.OpenSession(context.Background(), BrowserSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "browser:client",
		Origin:              "https://docs.example.com",
		Operation:           "tab_search",
		ExplicitTaskRequest: false,
		Revision:            1,
	}); !errors.Is(err, policy.ErrApprovalRequired) {
		t.Fatalf("implicit client open = %v, want ErrApprovalRequired", err)
	}

	// Cross-profile open never silently switches targets.
	if _, err := mgr.OpenSession(context.Background(), BrowserSessionRequest{
		Profile:      ProfileServerIsolated,
		ConnectionID: "browser:client",
	}); !errors.Is(err, ErrTargetSwitchBlocked) {
		t.Fatalf("cross-profile open = %v, want ErrTargetSwitchBlocked", err)
	}
}

func TestBrowserSC3Search300TabsOnlyAfterExplicitGrant(t *testing.T) {
	store := newTestPolicyStore(t)
	now := time.Date(2026, 12, 18, 8, 10, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	hub := NewOwnerControlHub(clock)
	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-300",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
		SelectedTarget:  "chrome-300",
	}); err != nil {
		t.Fatal(err)
	}

	broker, srv := newTestBrowserBroker(t, browserBrokerConfig{
		RequestTimeout: 5 * time.Second,
		ControlGate:    hub,
		Now:            clock,
	})
	mgr := NewBrowserSessionManager(store, hub, clock)
	if _, err := mgr.RegisterConnection(BrowserConnectionConfig{
		ConnectionID: "browser:client",
		Profile:      ProfileClientGranted,
		AccountID:    "acct-chrome",
		DisplayName:  "Chrome 300 Tabs",
		TargetID:     "chrome-300",
		Broker:       broker,
	}); err != nil {
		t.Fatal(err)
	}

	// Before explicit grant: rejected, zero poll jobs queued.
	if _, err := mgr.OpenSession(context.Background(), BrowserSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "browser:client",
		Origin:              "https://docs.example.com",
		Operation:           "tab_search",
		ExplicitTaskRequest: true,
		Revision:            1,
	}); !errors.Is(err, policy.ErrApprovalRequired) {
		t.Fatalf("search without grant = %v, want ErrApprovalRequired", err)
	}
	resp, _ := doBrowserHTTP(t, srv.Client(), http.MethodGet, srv.URL+"/api/browser/poll", browserTestToken, nil, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("ungranted poll got %d, want 204", resp.StatusCode)
	}

	// Explicitly grant tab_search for https://docs.example.com.
	if _, err := mgr.GrantClientBrowser(BrowserGrantRequest{
		GrantID:      "grant-tab-search",
		ConnectionID: "browser:client",
		AccountID:    "acct-chrome",
		TargetID:     "chrome-300",
		Operation:    "tab_search",
		Origin:       "https://docs.example.com",
		Revision:     1,
	}); err != nil {
		t.Fatal(err)
	}
	sess, err := mgr.OpenSession(context.Background(), BrowserSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "browser:client",
		Origin:              "https://docs.example.com",
		Operation:           "tab_search",
		ExplicitTaskRequest: true,
		Revision:            1,
	})
	if err != nil {
		t.Fatalf("OpenSession after explicit grant: %v", err)
	}

	resCh := make(chan struct {
		text string
		err  error
	}, 1)
	go func() {
		txt, err := mgr.ExecuteClientTask(context.Background(), sess.ID, "quarterly roadmap review", "")
		resCh <- struct {
			text string
			err  error
		}{txt, err}
	}()

	resp, raw := doBrowserHTTP(t, srv.Client(), http.MethodGet, srv.URL+"/api/browser/poll?wait=2", browserTestToken, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("poll got %d, want 200", resp.StatusCode)
	}
	var job browserPollResponse
	if err := json.Unmarshal(raw, &job); err != nil {
		t.Fatal(err)
	}

	resp, _ = doBrowserHTTP(t, srv.Client(), http.MethodPost, srv.URL+"/api/browser/result", browserTestToken, browserResultPayload{
		ID:         job.ID,
		Generation: job.Generation,
		Tabs: []browserTabResult{
			{
				Title:   "Q4 Roadmap Review",
				URL:     "https://docs.example.com/q4-roadmap",
				Origin:  "https://docs.example.com",
				Excerpt: "Milestone dates confirmed for Q4.",
			},
		},
		MatchedCount:     2,
		ScannedCount:     300,
		PermittedOrigins: 1,
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("result post got %d, want 200", resp.StatusCode)
	}

	out := <-resCh
	if out.err != nil {
		t.Fatalf("ExecuteClientTask failed: %v", out.err)
	}
	if !strings.Contains(out.text, "300 scanned") || !strings.Contains(out.text, "Milestone dates confirmed") {
		t.Fatalf("unexpected 300-tab search result: %s", out.text)
	}
}

func TestBrowserSC3RevokeDuringNavigationZeroFurtherExtraction(t *testing.T) {
	store := newTestPolicyStore(t)
	now := time.Date(2026, 12, 18, 8, 20, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	hub := NewOwnerControlHub(clock)
	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-nav",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
		SelectedTarget:  "chrome-nav",
	}); err != nil {
		t.Fatal(err)
	}

	broker, srv := newTestBrowserBroker(t, browserBrokerConfig{
		RequestTimeout: 5 * time.Second,
		ControlGate:    hub,
		Now:            clock,
	})
	mgr := NewBrowserSessionManager(store, hub, clock)
	if _, err := mgr.RegisterConnection(BrowserConnectionConfig{
		ConnectionID: "browser:client",
		Profile:      ProfileClientGranted,
		AccountID:    "acct-nav",
		DisplayName:  "Work Chrome",
		TargetID:     "chrome-nav",
		Broker:       broker,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.GrantClientBrowser(BrowserGrantRequest{
		GrantID:      "grant-nav",
		ConnectionID: "browser:client",
		AccountID:    "acct-nav",
		TargetID:     "chrome-nav",
		Operation:    "navigate",
		Origin:       "https://portal.example.com",
		Revision:     1,
	}); err != nil {
		t.Fatal(err)
	}
	sess, err := mgr.OpenSession(context.Background(), BrowserSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "browser:client",
		Origin:              "https://portal.example.com",
		Operation:           "navigate",
		ExplicitTaskRequest: true,
		Revision:            1,
	})
	if err != nil {
		t.Fatal(err)
	}

	resCh := make(chan struct {
		text string
		err  error
	}, 1)
	go func() {
		txt, err := mgr.ExecuteClientTask(context.Background(), sess.ID, "open portal report", "https://portal.example.com/report")
		resCh <- struct {
			text string
			err  error
		}{txt, err}
	}()

	// Extension leases navigation job; while page is navigating, owner revokes the origin!
	resp, raw := doBrowserHTTP(t, srv.Client(), http.MethodGet, srv.URL+"/api/browser/poll?wait=2", browserTestToken, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("poll got %d, want 200", resp.StatusCode)
	}
	var job browserPollResponse
	if err := json.Unmarshal(raw, &job); err != nil {
		t.Fatal(err)
	}

	if err := mgr.RevokeOrigin("browser:client", "https://portal.example.com", "owner revoked mid-navigation"); err != nil {
		t.Fatalf("RevokeOrigin: %v", err)
	}

	out := <-resCh
	if !errors.Is(out.err, ErrSessionRevoked) && !errors.Is(out.err, context.Canceled) {
		t.Fatalf("navigation after revoke = %v, want ErrSessionRevoked", out.err)
	}
	if out.text != "" {
		t.Fatalf("expected zero extracted text after revocation, got %q", out.text)
	}

	// Late extraction posted by extension MUST be rejected with 409 Conflict!
	resp, _ = doBrowserHTTP(t, srv.Client(), http.MethodPost, srv.URL+"/api/browser/result", browserTestToken, browserResultPayload{
		ID:         job.ID,
		Generation: job.Generation,
		Tabs: []browserTabResult{{
			Title:   "Private Report",
			URL:     "https://portal.example.com/report",
			Origin:  "https://portal.example.com",
			Excerpt: "SENSITIVE_DATA_MUST_NOT_LEAK",
		}},
		MatchedCount:     1,
		ScannedCount:     1,
		PermittedOrigins: 1,
	}, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("late extraction post after revoke got %d, want 409", resp.StatusCode)
	}

	// Re-using revoked session or opening a new session fails closed.
	if _, err := mgr.ExecuteClientTask(context.Background(), sess.ID, "again", "https://portal.example.com/report"); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("post-revoke ExecuteClientTask = %v, want ErrSessionRevoked", err)
	}
	if _, err := mgr.OpenSession(context.Background(), BrowserSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "browser:client",
		Origin:              "https://portal.example.com",
		Operation:           "navigate",
		ExplicitTaskRequest: true,
		Revision:            1,
	}); !errors.Is(err, policy.ErrApprovalRequired) {
		t.Fatalf("re-open after origin revoke = %v, want ErrApprovalRequired", err)
	}
}

func TestBrowserSC3AccountReplacementIdenticalDisplayNameHaltsSession(t *testing.T) {
	store := newTestPolicyStore(t)
	now := time.Date(2026, 12, 18, 8, 30, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	hub := NewOwnerControlHub(clock)
	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-rep",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
		SelectedTarget:  "cal-target-A",
	}); err != nil {
		t.Fatal(err)
	}

	broker, srv := newTestBrowserBroker(t, browserBrokerConfig{
		RequestTimeout: 5 * time.Second,
		ControlGate:    hub,
		Now:            clock,
	})
	mgr := NewBrowserSessionManager(store, hub, clock)
	if _, err := mgr.RegisterConnection(BrowserConnectionConfig{
		ConnectionID: "browser:calendar",
		Profile:      ProfileClientGranted,
		AccountID:    "acct-A",
		DisplayName:  "Primary Calendar",
		TargetID:     "cal-target-A",
		Broker:       broker,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.GrantClientBrowser(BrowserGrantRequest{
		GrantID:      "grant-cal-A",
		ConnectionID: "browser:calendar",
		AccountID:    "acct-A",
		TargetID:     "cal-target-A",
		Operation:    "navigate",
		Origin:       "https://calendar.example.com",
		Revision:     1,
	}); err != nil {
		t.Fatal(err)
	}
	sess, err := mgr.OpenSession(context.Background(), BrowserSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "browser:calendar",
		Origin:              "https://calendar.example.com",
		Operation:           "navigate",
		ExplicitTaskRequest: true,
		Revision:            1,
	})
	if err != nil {
		t.Fatal(err)
	}

	resCh := make(chan error, 1)
	go func() {
		_, err := mgr.ExecuteClientTask(context.Background(), sess.ID, "open primary calendar", "https://calendar.example.com/primary")
		resCh <- err
	}()

	resp, raw := doBrowserHTTP(t, srv.Client(), http.MethodGet, srv.URL+"/api/browser/poll?wait=2", browserTestToken, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("poll got %d, want 200", resp.StatusCode)
	}
	var job browserPollResponse
	_ = json.Unmarshal(raw, &job)

	// Replace account A with account B using IDENTICAL display name "Primary Calendar"!
	gen2, err := mgr.ReplaceConnection("browser:calendar", "acct-B", "Primary Calendar", "cal-target-B")
	if err != nil {
		t.Fatal(err)
	}
	if gen2 != 2 {
		t.Fatalf("gen = %d, want 2", gen2)
	}

	if err := <-resCh; !errors.Is(err, ErrTargetReplaced) && !errors.Is(err, ErrSessionRevoked) && !errors.Is(err, context.Canceled) {
		t.Fatalf("in-flight nav after replacement = %v", err)
	}

	view, _ := mgr.Session(sess.ID)
	if view.State != BrowserStateTargetReplaced || !view.RequiresReselection || view.StoppedTarget == "" {
		t.Fatalf("unexpected replaced browser session view: %+v", view)
	}

	// Late result from pre-replacement generation rejected with 409.
	resp, _ = doBrowserHTTP(t, srv.Client(), http.MethodPost, srv.URL+"/api/browser/result", browserTestToken, browserResultPayload{
		ID:         job.ID,
		Generation: job.Generation,
		Tabs: []browserTabResult{{
			Title:   "Primary Calendar",
			URL:     "https://calendar.example.com/primary",
			Origin:  "https://calendar.example.com",
			Excerpt: "Stale data",
		}},
		PermittedOrigins: 1,
	}, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("late result after replacement got %d, want 409", resp.StatusCode)
	}

	// Replacement account requires fresh target selection AND fresh grant.
	if _, err := mgr.OpenSession(context.Background(), BrowserSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "browser:calendar",
		Origin:              "https://calendar.example.com",
		Operation:           "navigate",
		ExplicitTaskRequest: true,
		Revision:            1,
	}); !errors.Is(err, policy.ErrApprovalRequired) {
		t.Fatalf("open replacement without fresh grant = %v, want ErrApprovalRequired", err)
	}
}

func TestBrowserSC3HandbackLoginMFACAPTCHAWithoutBypass(t *testing.T) {
	cases := []struct {
		name   string
		url    string
		title  string
		body   string
		status int
		want   HandbackReason
	}{
		{
			name:   "login_password_input",
			url:    "https://app.example.com/workspace",
			title:  "Welcome",
			body:   `<form><input type="password" name="pw"></form>`,
			status: 200,
			want:   HandbackLogin,
		},
		{
			name:   "login_endpoint_401",
			url:    "https://app.example.com/login?token=secret123",
			title:  "Sign in",
			body:   "Please authenticate",
			status: 401,
			want:   HandbackLogin,
		},
		{
			name:   "mfa_prompt",
			url:    "https://app.example.com/challenge",
			title:  "Two-Factor Authentication",
			body:   "Enter the 6-digit code from your authenticator app.",
			status: 200,
			want:   HandbackMFA,
		},
		{
			name:   "captcha_turnstile",
			url:    "https://app.example.com/docs",
			title:  "Just a moment...",
			body:   `<div class="cf-turnstile"></div> Verify you are human.`,
			status: 403,
			want:   HandbackCAPTCHA,
		},
		{
			name:   "antibot_429",
			url:    "https://app.example.com/feed",
			title:  "Access Denied",
			body:   "Automated access blocked by bot detection.",
			status: 429,
			want:   HandbackAntiBot,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := DetectBrowserHandback(tc.url, tc.title, tc.body, tc.status)
			if !ok || got != tc.want {
				t.Fatalf("DetectBrowserHandback = (%q, %v), want (%q, true)", got, ok, tc.want)
			}

			store := newTestPolicyStore(t)
			hub := NewOwnerControlHub(nil)
			runner := &stubIsolatedRunner{
				fn: func(_ context.Context, _, rawURL string) (IsolatedBrowserPage, error) {
					return IsolatedBrowserPage{
						URL:        rawURL,
						Origin:     "https://app.example.com",
						Title:      tc.title,
						Text:       tc.body,
						StatusCode: tc.status,
						Source:     ProfileServerIsolated,
					}, nil
				},
			}
			mgr := NewBrowserSessionManager(store, hub, nil)
			if _, err := mgr.RegisterConnection(BrowserConnectionConfig{
				ConnectionID:   "browser:iso",
				Profile:        ProfileServerIsolated,
				AccountID:      "sandbox",
				DisplayName:    "Isolated",
				TargetID:       "iso-1",
				IsolatedRunner: runner,
			}); err != nil {
				t.Fatal(err)
			}
			sess, err := mgr.OpenSession(context.Background(), BrowserSessionRequest{})
			if err != nil {
				t.Fatal(err)
			}

			_, err = mgr.FetchIsolatedPage(context.Background(), sess.ID, tc.url)
			if !errors.Is(err, ErrHandbackRequired) {
				t.Fatalf("FetchIsolatedPage = %v, want ErrHandbackRequired", err)
			}
			if runner.calls != 1 {
				t.Fatalf("runner calls = %d, want 1 (must never retry/bypass anti-bot or auth gates)", runner.calls)
			}
			view, _ := mgr.Session(sess.ID)
			if view.State != BrowserStateHandback || view.HandbackReason != tc.want {
				t.Fatalf("session state = %+v, want handback/%s", view, tc.want)
			}
			if strings.Contains(view.HandbackURL, "secret123") {
				t.Fatalf("HandbackURL leaked sensitive query parameter: %q", view.HandbackURL)
			}
		})
	}
}

func TestBrowserFR3PreferAPIsAndFailClosedWorkflowReplay(t *testing.T) {
	store := newTestPolicyStore(t)
	hub := NewOwnerControlHub(nil)
	runner := &stubIsolatedRunner{
		fn: func(_ context.Context, _, rawURL string) (IsolatedBrowserPage, error) {
			if strings.HasSuffix(rawURL, "/changed") {
				return IsolatedBrowserPage{
					URL:        rawURL,
					Origin:     "https://docs.example.com",
					Title:      "Redesigned Page",
					Text:       "Totally different layout",
					Anchors:    []string{"layout-v2"},
					StatusCode: 200,
					Source:     ProfileServerIsolated,
				}, nil
			}
			return IsolatedBrowserPage{
				URL:        rawURL,
				Origin:     "https://docs.example.com",
				Title:      "Release Page",
				Text:       "Version 2.4 stable",
				Anchors:    []string{"release-table-v1"},
				StatusCode: 200,
				Source:     ProfileServerIsolated,
			}, nil
		},
	}
	api := &stubAPIAdapter{
		page: IsolatedBrowserPage{
			Origin:     "https://api-docs.example.com",
			Title:      "API Release Feed",
			Text:       `{"version":"2.4"}`,
			Anchors:    []string{"version"},
			StatusCode: 200,
		},
	}

	mgr := NewBrowserSessionManager(store, hub, nil)
	if _, err := mgr.RegisterConnection(BrowserConnectionConfig{
		ConnectionID:   "browser:iso",
		Profile:        ProfileServerIsolated,
		AccountID:      "sandbox",
		DisplayName:    "Isolated",
		TargetID:       "iso-1",
		IsolatedRunner: runner,
	}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.RegisterAPIAdapter("https://api-docs.example.com", api); err != nil {
		t.Fatal(err)
	}

	sess, err := mgr.OpenSession(context.Background(), BrowserSessionRequest{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.CloseSession(sess.ID)

	// 1. Prefer APIs over browser rendering.
	resAPI, err := mgr.ReplayWorkflow(context.Background(), sess.ID, BrowserWorkflow{
		ID:      "wf-api",
		Name:    "Check API Feed",
		Version: 1,
		Origin:  "https://api-docs.example.com",
		Steps: []BrowserWorkflowStep{
			{Kind: BrowserStepNavigate, URL: "https://api-docs.example.com/v1/releases"},
			{Kind: BrowserStepAssertAnchor, ExpectedAnchor: "version"},
			{Kind: BrowserStepExtract},
		},
	})
	if err != nil {
		t.Fatalf("API workflow failed: %v", err)
	}
	if !resAPI.UsedAPI || api.calls != 1 || runner.calls != 0 {
		t.Fatalf("expected API preference: usedAPI=%v apiCalls=%d runnerCalls=%d", resAPI.UsedAPI, api.calls, runner.calls)
	}

	// 2. Deterministic replay succeeds on matching UI anchor.
	resOK, err := mgr.ReplayWorkflow(context.Background(), sess.ID, BrowserWorkflow{
		ID:      "wf-ok",
		Name:    "Check Release",
		Version: 1,
		Origin:  "https://docs.example.com",
		Steps: []BrowserWorkflowStep{
			{Kind: BrowserStepNavigate, URL: "https://docs.example.com/releases"},
			{Kind: BrowserStepAssertAnchor, ExpectedAnchor: "release-table-v1"},
			{Kind: BrowserStepExtract},
		},
	})
	if err != nil || resOK.CompletedSteps != 3 {
		t.Fatalf("matching workflow = (%+v, %v)", resOK, err)
	}

	// 3. Fail closed when UI layout changes (missing anchor).
	if _, err := mgr.ReplayWorkflow(context.Background(), sess.ID, BrowserWorkflow{
		ID:      "wf-changed",
		Name:    "Check Release Changed",
		Version: 1,
		Origin:  "https://docs.example.com",
		Steps: []BrowserWorkflowStep{
			{Kind: BrowserStepNavigate, URL: "https://docs.example.com/changed"},
			{Kind: BrowserStepAssertAnchor, ExpectedAnchor: "release-table-v1"},
			{Kind: BrowserStepExtract},
		},
	}); !errors.Is(err, ErrWorkflowLayoutChanged) {
		t.Fatalf("changed UI workflow = %v, want ErrWorkflowLayoutChanged", err)
	}

	// 4. Reject writes on general browsing workers.
	if _, err := mgr.ReplayWorkflow(context.Background(), sess.ID, BrowserWorkflow{
		ID:      "wf-write",
		Name:    "Attempt Write",
		Version: 1,
		Origin:  "https://docs.example.com",
		Steps: []BrowserWorkflowStep{
			{Kind: BrowserStepNavigate, URL: "https://docs.example.com/releases"},
			{Kind: BrowserStepWrite, Payload: "submit form"},
		},
	}); !errors.Is(err, ErrBrowserWriteRejected) {
		t.Fatalf("write step on browser worker = %v, want ErrBrowserWriteRejected", err)
	}
}

func TestBrowserExtensionSC3NodeSuite(t *testing.T) {
	nodePath, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available in PATH")
	}
	cmd := exec.Command(nodePath, filepath.Join("extension", "extension_test.js"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("extension_test.js failed: %v\n%s", err, out)
	}
}

func TestServerIsolatedHTTPBrowserSSRFRedirectAndHandback(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>Public Docs</title></head><body><h1>Hello</h1><p>Safe text</p></body></html>`))
		case "/login-form":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>Portal</title></head><body><form><input type="password" name="p"></form></body></html>`))
		case "/captcha":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>Check</title></head><body><div class="cf-turnstile"></div>Verify you are human</body></html>`))
		case "/redirect-other":
			http.Redirect(w, r, "https://other.example.net/steal", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	srvAddr := srv.Listener.Addr().String()
	fetcher := &webFetcher{
		lookupIP: func(_ context.Context, _ string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
		},
		dialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srvAddr)
		},
		tlsConfig: srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone(),
	}
	iso := &ServerIsolatedHTTPBrowser{Fetcher: fetcher}

	// Non-public loopback URL must fail SSRF check immediately.
	if _, err := iso.FetchIsolated(context.Background(), "", "https://127.0.0.1/secret"); err == nil {
		t.Fatal("expected SSRF block for 127.0.0.1")
	}

	// Public HTTPS page extracts clean visible text.
	page, err := iso.FetchIsolated(context.Background(), "", "https://docs.example.com/ok")
	if err != nil {
		t.Fatalf("FetchIsolated /ok: %v", err)
	}
	if page.Title != "Public Docs" || !strings.Contains(page.Text, "Safe text") {
		t.Fatalf("unexpected page: %+v", page)
	}

	// Login password input triggers HandbackLogin without exposing body text.
	lp, err := iso.FetchIsolated(context.Background(), "", "https://docs.example.com/login-form")
	if !errors.Is(err, ErrHandbackRequired) || lp.HandbackReason != HandbackLogin || lp.Text != "" {
		t.Fatalf("login form = (%+v, %v), want ErrHandbackRequired/login with empty text", lp, err)
	}

	// CAPTCHA page triggers HandbackCAPTCHA without bypass.
	cp, err := iso.FetchIsolated(context.Background(), "", "https://docs.example.com/captcha")
	if !errors.Is(err, ErrHandbackRequired) || cp.HandbackReason != HandbackCAPTCHA || cp.Text != "" {
		t.Fatalf("captcha = (%+v, %v), want ErrHandbackRequired/captcha with empty text", cp, err)
	}

	// Cross-origin redirect is blocked (no silent target switch).
	if _, err := iso.FetchIsolated(context.Background(), "", "https://docs.example.com/redirect-other"); !errors.Is(err, ErrTargetSwitchBlocked) {
		t.Fatalf("cross-origin redirect = %v, want ErrTargetSwitchBlocked", err)
	}
}

func TestBrowserSessionManagerHTTPHandler(t *testing.T) {
	store := newTestPolicyStore(t)
	now := time.Date(2026, 12, 18, 11, 15, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	hub := NewOwnerControlHub(clock)
	broker, _ := newTestBrowserBroker(t, browserBrokerConfig{ControlGate: hub, Now: clock})

	mgr := NewBrowserSessionManager(store, hub, clock)
	if _, err := mgr.RegisterConnection(BrowserConnectionConfig{
		ConnectionID: "browser:client",
		Profile:      ProfileClientGranted,
		AccountID:    "acct-http",
		DisplayName:  "Chrome HTTP",
		TargetID:     "chrome-http-1",
		Broker:       broker,
	}); err != nil {
		t.Fatal(err)
	}
	h := mgr.Handler()

	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// Fails closed before owner controls authorized.
	if w := doReq(http.MethodPost, "/api/browser-sessions/grants", `{"grant_id":"g1","connection_id":"browser:client","account_id":"acct-http","target_id":"chrome-http-1","operation":"navigate","origin":"https://docs.example.com","revision":1}`); w.Code != http.StatusForbidden {
		t.Fatalf("grant before owner auth = %d %s, want 403", w.Code, w.Body.String())
	}

	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID: "owner-1", ControlID: "ctrl-brw-http",
		ActivityVisible: true, StopArmed: true, HandbackReady: true,
		SelectedTarget: "chrome-http-1",
	}); err != nil {
		t.Fatal(err)
	}

	if w := doReq(http.MethodPost, "/api/browser-sessions/grants", `{"grant_id":"g1","connection_id":"browser:client","account_id":"acct-http","target_id":"chrome-http-1","operation":"navigate","origin":"https://docs.example.com","revision":1}`); w.Code != http.StatusCreated {
		t.Fatalf("grant = %d %s", w.Code, w.Body.String())
	}
	w := doReq(http.MethodPost, "/api/browser-sessions", `{"profile":"client_granted","connection_id":"browser:client","origin":"https://docs.example.com","operation":"navigate","explicit_task_request":true,"revision":1}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("open session = %d %s", w.Code, w.Body.String())
	}
	var view BrowserSessionView
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if w := doReq(http.MethodPost, "/api/browser-sessions/origins/revoke", `{"connection_id":"browser:client","origin":"https://docs.example.com","reason":"owner revoked"}`); w.Code != http.StatusOK {
		t.Fatalf("revoke origin = %d %s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodGet, "/api/browser-sessions/"+view.ID, ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"revoked"`) {
		t.Fatalf("session after revoke = %d %s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodPost, "/api/browser-sessions/connections/browser:client/replace", `{"account_id":"acct-http-2","display_name":"Chrome HTTP","target_id":"chrome-http-2"}`); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"requires_reselection":true`) {
		t.Fatalf("replace connection = %d %s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodGet, "/api/browser-sessions/activity", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "revoke_origin") {
		t.Fatalf("activity = %d %s", w.Code, w.Body.String())
	}
}

// Regression for P0 #2: heartbeat expiry inside browserBroker.submitResult while an active
// BrowserSessionManager stop callback is registered MUST NOT self-deadlock on b.mu.
func TestBrowserBrokerSubmitResultHeartbeatExpiryNoDeadlock(t *testing.T) {
	store := newTestPolicyStore(t)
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

	hub := NewOwnerControlHub(clock)
	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-brw-hb",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
		SelectedTarget:  "chrome-hb",
		HeartbeatTTL:    5 * time.Second,
	}); err != nil {
		t.Fatal(err)
	}

	broker, srv := newTestBrowserBroker(t, browserBrokerConfig{
		Now:            clock,
		RequestTimeout: 30 * time.Second,
	})
	broker.SetControlGate(hub)

	mgr := NewBrowserSessionManager(store, hub, clock)
	if _, err := mgr.RegisterConnection(BrowserConnectionConfig{
		ConnectionID: "browser:hb",
		Profile:      ProfileClientGranted,
		AccountID:    "acct-hb",
		DisplayName:  "Chrome HB",
		TargetID:     "chrome-hb",
		Broker:       broker,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.GrantClientBrowser(BrowserGrantRequest{
		GrantID:      "grant-brw-hb",
		ConnectionID: "browser:hb",
		AccountID:    "acct-hb",
		TargetID:     "chrome-hb",
		Operation:    "tab_search",
		Origin:       "https://docs.example.com",
		Revision:     1,
	}); err != nil {
		t.Fatal(err)
	}
	sess, err := mgr.OpenSession(context.Background(), BrowserSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "browser:hb",
		Origin:              "https://docs.example.com",
		Operation:           "tab_search",
		ExplicitTaskRequest: true,
		Revision:            1,
	})
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}

	taskErrCh := make(chan error, 1)
	go func() {
		_, err := mgr.ExecuteClientTask(context.Background(), sess.ID, "quarterly roadmap", "")
		taskErrCh <- err
	}()

	resp, raw := doBrowserHTTP(t, srv.Client(), http.MethodGet, srv.URL+"/api/browser/poll?wait=2", browserTestToken, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("poll got %d, want 200", resp.StatusCode)
	}
	var job browserPollResponse
	if err := json.Unmarshal(raw, &job); err != nil {
		t.Fatal(err)
	}

	// Expire the owner heartbeat AFTER polling, BEFORE submitting the extension result!
	advance(6 * time.Second)

	type submitRes struct {
		status int
		body   string
	}
	submitCh := make(chan submitRes, 1)
	go func() {
		r, b := doBrowserHTTP(t, srv.Client(), http.MethodPost, srv.URL+"/api/browser/result", browserTestToken, browserResultPayload{
			ID:         job.ID,
			Generation: job.Generation,
			Tabs: []browserTabResult{{
				Title:   "Roadmap",
				URL:     "https://docs.example.com/roadmap",
				Origin:  "https://docs.example.com",
				Excerpt: "Q4 milestones",
			}},
			PermittedOrigins: 1,
		}, nil)
		submitCh <- submitRes{status: r.StatusCode, body: string(b)}
	}()

	select {
	case sr := <-submitCh:
		if sr.status != http.StatusConflict || !strings.Contains(sr.body, "owner controls inactive") {
			t.Fatalf("submitResult after heartbeat expiry = %d (%s), want 409 owner controls inactive", sr.status, sr.body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DEADLOCK: browserBroker.submitResult deadlocked on owner heartbeat expiry")
	}

	select {
	case taskErr := <-taskErrCh:
		if !errors.Is(taskErr, ErrControlLoss) && !errors.Is(taskErr, ErrOwnerStopped) && !errors.Is(taskErr, context.Canceled) {
			t.Fatalf("ExecuteClientTask err = %v, want control loss/stop", taskErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ExecuteClientTask did not unblock after heartbeat expiry")
	}
}

// Regression for P1 #6: BrowserSessionManager.ReplaceConnection MUST update policy.Store's
// ConnectionBinding.Account so subsequent grants and proposals bind to the new account.
func TestBrowserReplaceConnectionUpdatesPolicyConnectionAccount(t *testing.T) {
	store := newTestPolicyStore(t)
	now := time.Date(2026, 12, 18, 9, 15, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	if _, err := store.BindConnection("browser:acct", "acct-A", "Primary Calendar", "", ""); err != nil {
		t.Fatalf("BindConnection: %v", err)
	}
	hub := NewOwnerControlHub(clock)
	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-brw-rep",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
		SelectedTarget:  "cal-A",
	}); err != nil {
		t.Fatal(err)
	}
	broker, _ := newTestBrowserBroker(t, browserBrokerConfig{Now: clock})
	broker.SetControlGate(hub)

	mgr := NewBrowserSessionManager(store, hub, clock)
	if _, err := mgr.RegisterConnection(BrowserConnectionConfig{
		ConnectionID: "browser:acct",
		Profile:      ProfileClientGranted,
		AccountID:    "acct-A",
		DisplayName:  "Primary Calendar",
		TargetID:     "cal-A",
		Broker:       broker,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.GrantClientBrowser(BrowserGrantRequest{
		GrantID:      "grant-brw-A",
		ConnectionID: "browser:acct",
		AccountID:    "acct-A",
		TargetID:     "cal-A",
		Operation:    "navigate",
		Origin:       "https://calendar.example.com",
		Revision:     1,
	}); err != nil {
		t.Fatal(err)
	}

	gen2, err := mgr.ReplaceConnection("browser:acct", "acct-B", "Primary Calendar", "cal-B")
	if err != nil {
		t.Fatalf("ReplaceConnection: %v", err)
	}
	if gen2 != 2 {
		t.Fatalf("gen2 = %d, want 2", gen2)
	}
	binding, ok := store.Connection("browser:acct")
	if !ok || binding.Account != "acct-B" || binding.Generation != 2 {
		t.Fatalf("policy ConnectionBinding after ReplaceConnection = %+v (ok=%v), want Account=acct-B Generation=2", binding, ok)
	}

	// Reselect target and issue fresh grant for acct-B -> must succeed against updated policy binding.
	if err := hub.SelectTarget("ctrl-brw-rep", "cal-B"); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.GrantClientBrowser(BrowserGrantRequest{
		GrantID:      "grant-brw-B",
		ConnectionID: "browser:acct",
		AccountID:    "acct-B",
		TargetID:     "cal-B",
		Operation:    "navigate",
		Origin:       "https://calendar.example.com",
		Revision:     1,
	}); err != nil {
		t.Fatalf("GrantClientBrowser for acct-B after ReplaceConnection failed: %v", err)
	}
	if _, err := mgr.OpenSession(context.Background(), BrowserSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "browser:acct",
		Origin:              "https://calendar.example.com",
		Operation:           "navigate",
		ExplicitTaskRequest: true,
		Revision:            1,
	}); err != nil {
		t.Fatalf("OpenSession for acct-B after fresh grant failed: %v", err)
	}
}

// Regression for P1 #11: tab_search (without openURL) MUST reject extension results from
// origins other than req.targetOrigin, and failed GrantClientBrowser persistence MUST NOT
// leave in-memory origin permissions or broker allowlist mutated.
func TestBrowserTabSearchOriginScopeAndGrantPersistRollback(t *testing.T) {
	store := newTestPolicyStore(t)
	now := time.Date(2026, 12, 18, 9, 30, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	hub := NewOwnerControlHub(clock)
	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-p11",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
		SelectedTarget:  "chrome-p11",
	}); err != nil {
		t.Fatal(err)
	}

	broker, srv := newTestBrowserBroker(t, browserBrokerConfig{
		Now:            clock,
		RequestTimeout: 30 * time.Second,
	})
	broker.SetControlGate(hub)

	mgr := NewBrowserSessionManager(store, hub, clock)
	if _, err := mgr.RegisterConnection(BrowserConnectionConfig{
		ConnectionID: "browser:p11",
		Profile:      ProfileClientGranted,
		AccountID:    "acct-p11",
		DisplayName:  "Chrome P11",
		TargetID:     "chrome-p11",
		Broker:       broker,
	}); err != nil {
		t.Fatal(err)
	}

	// Part 1: Failed policy.Store.GrantOwner (e.g. non-owner subject rejected by policy)
	// MUST NOT mutate permittedOrigins, openOrigins, or broker revoked/allowed state.
	if err := broker.RevokeOrigin("https://secret-bank.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.GrantClientBrowser(BrowserGrantRequest{
		GrantID:      "bad-grant",
		ConnectionID: "browser:p11",
		AccountID:    "acct-p11",
		TargetID:     "chrome-p11",
		Operation:    "navigate",
		Origin:       "https://secret-bank.example.com",
		Revision:     1,
		Owner:        "untrusted-agent",
	}); !errors.Is(err, policy.ErrDenied) {
		t.Fatalf("GrantClientBrowser with non-owner = %v, want policy.ErrDenied", err)
	}
	mgr.mu.Lock()
	c := mgr.conns["browser:p11"]
	permLeaked := c.permittedOrigins["https://secret-bank.example.com"]
	openLeaked := c.openOrigins["https://secret-bank.example.com"]
	mgr.mu.Unlock()
	if permLeaked || openLeaked {
		t.Fatalf("failed GrantClientBrowser mutated in-memory origin permissions: permitted=%v open=%v", permLeaked, openLeaked)
	}
	broker.mu.Lock()
	stillRevoked := broker.revokedOrigins["https://secret-bank.example.com"]
	broker.mu.Unlock()
	if !stillRevoked {
		t.Fatal("failed GrantClientBrowser cleared broker revokedOrigins via premature AllowOrigin")
	}

	// Part 2: Grant tab_search ONLY for https://docs.example.com (no openURL).
	if _, err := mgr.GrantClientBrowser(BrowserGrantRequest{
		GrantID:      "grant-docs-search",
		ConnectionID: "browser:p11",
		AccountID:    "acct-p11",
		TargetID:     "chrome-p11",
		Operation:    "tab_search",
		Origin:       "https://docs.example.com",
		Revision:     1,
	}); err != nil {
		t.Fatal(err)
	}
	sess, err := mgr.OpenSession(context.Background(), BrowserSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "browser:p11",
		Origin:              "https://docs.example.com",
		Operation:           "tab_search",
		ExplicitTaskRequest: true,
		Revision:            1,
	})
	if err != nil {
		t.Fatal(err)
	}

	type taskOut struct {
		text string
		err  error
	}
	outCh := make(chan taskOut, 1)
	go func() {
		txt, err := mgr.ExecuteClientTask(context.Background(), sess.ID, "architecture notes", "")
		outCh <- taskOut{text: txt, err: err}
	}()

	resp, raw := doBrowserHTTP(t, srv.Client(), http.MethodGet, srv.URL+"/api/browser/poll?wait=2", browserTestToken, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("poll got %d, want 200", resp.StatusCode)
	}
	var job browserPollResponse
	if err := json.Unmarshal(raw, &job); err != nil {
		t.Fatal(err)
	}

	// Extension attempts to return a tab from a DIFFERENT origin (https://other.example.com) during tab_search -> 409!
	badResp, badBody := doBrowserHTTP(t, srv.Client(), http.MethodPost, srv.URL+"/api/browser/result", browserTestToken, browserResultPayload{
		ID:         job.ID,
		Generation: job.Generation,
		Tabs: []browserTabResult{{
			Title:   "Private Inbox",
			URL:     "https://other.example.com/inbox",
			Origin:  "https://other.example.com",
			Excerpt: "Confidential cross-origin leak",
		}},
		PermittedOrigins: 1,
	}, nil)
	if badResp.StatusCode != http.StatusConflict {
		t.Fatalf("cross-origin tab_search result = %d (%s), want 409 Conflict", badResp.StatusCode, badBody)
	}

	// Legitimate matching-origin result for https://docs.example.com still succeeds!
	okResp, okBody := doBrowserHTTP(t, srv.Client(), http.MethodPost, srv.URL+"/api/browser/result", browserTestToken, browserResultPayload{
		ID:         job.ID,
		Generation: job.Generation,
		Tabs: []browserTabResult{{
			Title:   "Architecture Notes",
			URL:     "https://docs.example.com/arch",
			Origin:  "https://docs.example.com",
			Excerpt: "Scoped docs content",
		}},
		PermittedOrigins: 1,
	}, nil)
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("matching-origin tab_search result = %d (%s), want 200", okResp.StatusCode, okBody)
	}

	out := <-outCh
	if out.err != nil || !strings.Contains(out.text, "Scoped docs content") || strings.Contains(out.text, "Confidential cross-origin leak") {
		t.Fatalf("unexpected ExecuteClientTask output: %+v", out)
	}
}

// Regression for P1 #6: GrantClientBrowser and OpenSession must populate matching
// Device and Origin fields on policy.Action when the connection binding pins them,
// while still failing closed on mismatched origin or mutated device binding.
func TestBrowserClientGrantBindsConnectionDeviceAndOrigin(t *testing.T) {
	store := newTestPolicyStore(t)
	now := time.Date(2026, 12, 18, 9, 45, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	if _, err := store.BindConnection("browser:bound", "acct-A", "Work Chrome", "laptop-work", "https://calendar.example.com"); err != nil {
		t.Fatalf("BindConnection pinned: %v", err)
	}
	if _, err := store.BindConnection("browser:devonly", "acct-D", "Dev Chrome", "laptop-dev", ""); err != nil {
		t.Fatalf("BindConnection device-only: %v", err)
	}

	hub := NewOwnerControlHub(clock)
	if _, err := hub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner-1",
		ControlID:       "ctrl-bound-brw",
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
		SelectedTarget:  "cal-bound-A",
	}); err != nil {
		t.Fatal(err)
	}
	broker, _ := newTestBrowserBroker(t, browserBrokerConfig{Now: clock})
	broker.SetControlGate(hub)

	mgr := NewBrowserSessionManager(store, hub, clock)
	if _, err := mgr.RegisterConnection(BrowserConnectionConfig{
		ConnectionID: "browser:bound",
		Profile:      ProfileClientGranted,
		AccountID:    "acct-A",
		DisplayName:  "Work Chrome",
		TargetID:     "cal-bound-A",
		Broker:       broker,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RegisterConnection(BrowserConnectionConfig{
		ConnectionID: "browser:devonly",
		Profile:      ProfileClientGranted,
		AccountID:    "acct-D",
		DisplayName:  "Dev Chrome",
		TargetID:     "dev-tab-1",
		Broker:       broker,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Mismatched origin against pinned connection binding MUST fail closed with policy.ErrStale.
	if _, err := mgr.GrantClientBrowser(BrowserGrantRequest{
		GrantID:      "grant-wrong-origin",
		ConnectionID: "browser:bound",
		AccountID:    "acct-A",
		TargetID:     "cal-bound-A",
		Operation:    "navigate",
		Origin:       "https://evil.example.com",
		Revision:     1,
	}); !errors.Is(err, policy.ErrStale) {
		t.Fatalf("GrantClientBrowser with mismatched origin = %v, want policy.ErrStale", err)
	}

	// 2. Matching origin against pinned device+origin binding succeeds and binds Device+Origin.
	act, err := mgr.GrantClientBrowser(BrowserGrantRequest{
		GrantID:      "grant-pinned-ok",
		ConnectionID: "browser:bound",
		AccountID:    "acct-A",
		TargetID:     "cal-bound-A",
		Operation:    "navigate",
		Origin:       "https://calendar.example.com",
		Revision:     1,
	})
	if err != nil {
		t.Fatalf("GrantClientBrowser matching pinned binding: %v", err)
	}
	if act.Device != "laptop-work" || act.Origin != "https://calendar.example.com" {
		t.Fatalf("action Device/Origin = (%q, %q), want (laptop-work, https://calendar.example.com)", act.Device, act.Origin)
	}
	sess, err := mgr.OpenSession(context.Background(), BrowserSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "browser:bound",
		Origin:              "https://calendar.example.com",
		Operation:           "navigate",
		ExplicitTaskRequest: true,
		Revision:            1,
	})
	if err != nil {
		t.Fatalf("OpenSession matching pinned binding: %v", err)
	}

	// 3. Changing the connection binding's Device invalidates active sessions and old grants.
	if _, err := store.BindConnection("browser:bound", "acct-A", "Work Chrome", "laptop-other", "https://calendar.example.com"); err != nil {
		t.Fatalf("rebind device: %v", err)
	}
	if _, err := mgr.ExecuteClientTask(context.Background(), sess.ID, "agenda", "https://calendar.example.com/day"); !errors.Is(err, policy.ErrStale) {
		t.Fatalf("ExecuteClientTask after device rebind = %v, want policy.ErrStale", err)
	}
	if _, err := mgr.OpenSession(context.Background(), BrowserSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "browser:bound",
		Origin:              "https://calendar.example.com",
		Operation:           "navigate",
		ExplicitTaskRequest: true,
		Revision:            1,
	}); !errors.Is(err, policy.ErrApprovalRequired) {
		t.Fatalf("OpenSession after device rebind without fresh grant = %v, want policy.ErrApprovalRequired", err)
	}

	// 4. Device-only connection binding (empty Origin) works across granted origins.
	if err := hub.SelectTarget("ctrl-bound-brw", "dev-tab-1"); err != nil {
		t.Fatal(err)
	}
	devAct, err := mgr.GrantClientBrowser(BrowserGrantRequest{
		GrantID:      "grant-devonly-ok",
		ConnectionID: "browser:devonly",
		AccountID:    "acct-D",
		TargetID:     "dev-tab-1",
		Operation:    "tab_search",
		Origin:       "https://docs.example.com",
		Revision:     1,
	})
	if err != nil {
		t.Fatalf("GrantClientBrowser device-only binding: %v", err)
	}
	if devAct.Device != "laptop-dev" || devAct.Origin != "https://docs.example.com" {
		t.Fatalf("device-only action Device/Origin = (%q, %q), want (laptop-dev, https://docs.example.com)", devAct.Device, devAct.Origin)
	}
	if _, err := mgr.OpenSession(context.Background(), BrowserSessionRequest{
		Profile:             ProfileClientGranted,
		ConnectionID:        "browser:devonly",
		Origin:              "https://docs.example.com",
		Operation:           "tab_search",
		ExplicitTaskRequest: true,
		Revision:            1,
	}); err != nil {
		t.Fatalf("OpenSession device-only binding: %v", err)
	}
}
