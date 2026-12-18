package us3_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	sc3OwnerToken   = "us3-acceptance-owner-token-1234567890"
	sc3DeviceToken  = "us3-acceptance-device-token-1234567890"
	sc3BrowserToken = "us3-acceptance-browser-token-1234567890"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Clean(filepath.Join(wd, "..", "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("locate repo root %s: %v", root, err)
	}
	return root
}

func buildServerBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "continuant-us3")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Dir = repoRoot(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build continuant binary: %v\n%s", err, out)
	}
	return bin
}

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func startServerProcess(t *testing.T, bin, dataDir string) (string, func()) {
	t.Helper()
	if err := os.Chmod(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	addr := freeLoopbackAddr(t)
	cmd := exec.Command(bin, "serve", "-listen", addr, "-data", dataDir)
	cmd.Env = append(os.Environ(),
		"CONTINUANT_TOKEN="+sc3OwnerToken,
		"CONTINUANT_DEVICE_TOKEN="+sc3DeviceToken,
		"CONTINUANT_BROWSER_TOKEN="+sc3BrowserToken,
		"CONTINUANT_MODEL=test-model",
		"CONTINUANT_BASE_URL=http://127.0.0.1:1/v1",
	)
	var logs bytes.Buffer
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	baseURL := "http://" + addr

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, baseURL+"/api/settings", nil)
		req.Header.Set("Authorization", "Bearer "+sc3OwnerToken)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				stopped := false
				stop := func() {
					if stopped {
						return
					}
					stopped = true
					_ = cmd.Process.Signal(syscall.SIGTERM)
					done := make(chan error, 1)
					go func() { done <- cmd.Wait() }()
					select {
					case <-done:
					case <-time.After(5 * time.Second):
						_ = cmd.Process.Kill()
						<-done
					}
				}
				t.Cleanup(stop)
				return baseURL, stop
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	t.Fatalf("server did not start at %s; logs:\n%s", addr, logs.String())
	return "", nil
}

func doAPI(t *testing.T, method, url, token string, body any) (int, http.Header, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, data
}

// T007 / SC-3 live-server real-binary acceptance test:
// Auth boundary -> fail-closed before owner control grant -> explicit owner activation bridge ->
// isolated server browser/desktop + explicit client browser grant -> mid-navigation emergency stop
// & SSE disconnect control-loss -> identical-label account replacement without silent target switch.
func TestSC3WebAndDesktopLiveServerControlGrantRevokeAndReplacement(t *testing.T) {
	bin := buildServerBinary(t)
	dataDir := t.TempDir()
	baseURL, _ := startServerProcess(t, bin, dataDir)

	// 1. Unauthenticated / wrong-token / device-token access to /api/desktop/* and /api/browser-sessions/* fails closed (401).
	for _, ep := range []struct{ method, path string }{
		{http.MethodGet, "/api/desktop/activity"},
		{http.MethodPost, "/api/desktop/sessions"},
		{http.MethodPost, "/api/desktop/grants"},
		{http.MethodPost, "/api/desktop/stop"},
		{http.MethodGet, "/api/browser-sessions/activity"},
		{http.MethodPost, "/api/browser-sessions"},
		{http.MethodPost, "/api/browser-sessions/grants"},
		{http.MethodPost, "/api/browser-sessions/stop"},
	} {
		for _, tok := range []string{"", "wrong-token-value-1234567890abcdef", sc3DeviceToken} {
			code, hdr, _ := doAPI(t, ep.method, baseURL+ep.path, tok, map[string]any{})
			if code != http.StatusUnauthorized || hdr.Get("Cache-Control") != "no-store" {
				t.Fatalf("%s %s (tok=%q) = %d cc=%q, want 401 no-store", ep.method, ep.path, tok, code, hdr.Get("Cache-Control"))
			}
		}
	}

	// 2. Register client browser connection (still NO owner control grant!).
	code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/connections/browser/select", sc3OwnerToken, map[string]any{
		"account":   "acct-chrome-A",
		"label":     "Primary Chrome",
		"target_id": "chrome-tab-A",
		"profile":   "client_granted",
	})
	if code != http.StatusOK {
		t.Fatalf("select browser conn = %d %s", code, raw)
	}

	// Desktop & browser remote actions MUST fail closed (403) BEFORE owner control authorization.
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/desktop/sessions", sc3OwnerToken, map[string]any{
		"allow_input": true,
	}); code != http.StatusForbidden {
		t.Fatalf("desktop allow_input before owner control auth = %d %s, want 403", code, raw)
	}
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/browser-sessions/grants", sc3OwnerToken, map[string]any{
		"grant_id":      "g-before-ctrl",
		"connection_id": "browser",
		"account_id":    "acct-chrome-A",
		"target_id":     "chrome-tab-A",
		"operation":     "navigate",
		"origin":        "https://docs.example.com",
		"revision":      1,
	}); code != http.StatusForbidden {
		t.Fatalf("browser client grant before owner control auth = %d %s, want 403", code, raw)
	}
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/browser-sessions", sc3OwnerToken, map[string]any{
		"profile":               "client_granted",
		"connection_id":         "browser",
		"origin":                "https://docs.example.com",
		"operation":             "tab_search",
		"explicit_task_request": true,
		"revision":              1,
	}); code != http.StatusForbidden {
		t.Fatalf("client browser session before owner control auth = %d %s, want 403", code, raw)
	}
	// Browser broker status also reports owner_controls_authorized: false.
	if code, _, raw := doAPI(t, http.MethodGet, baseURL+"/api/browser/status", sc3BrowserToken, nil); code != http.StatusOK || !strings.Contains(string(raw), `"owner_controls_authorized":false`) {
		t.Fatalf("browser status before auth = %d %s", code, raw)
	}

	// 3. Explicit owner control grant via /api/activity/sessions bridges into OwnerControlHub.
	code, _, raw = doAPI(t, http.MethodPost, baseURL+"/api/activity/sessions", sc3OwnerToken, map[string]any{
		"kind":                 "browser",
		"connection":           "browser",
		"account":              "acct-chrome-A",
		"generation":           1,
		"target_id":            "chrome-tab-A",
		"target_label":         "Primary Chrome",
		"remote_input_allowed": true,
		"attach_control":       true,
	})
	if code != http.StatusCreated {
		t.Fatalf("start activity session = %d %s", code, raw)
	}

	// Ambient receiver MUST remain fail-closed even when browser/desktop control is authorized!
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/device/ambient", sc3DeviceToken, map[string]any{
		"device_id": "laptop-1", "buckets": []any{},
	}); code != http.StatusConflict {
		t.Fatalf("device ambient without explicit ambient enable = %d %s, want 409", code, raw)
	}

	// 4. Isolated server desktop & browser work cleanly after owner control grant.
	code, _, raw = doAPI(t, http.MethodPost, baseURL+"/api/desktop/sessions", sc3OwnerToken, map[string]any{
		"allow_input": true,
	})
	if code != http.StatusCreated {
		t.Fatalf("open isolated desktop = %d %s", code, raw)
	}
	var deskSess struct {
		ID      string `json:"id"`
		Profile string `json:"profile"`
		State   string `json:"state"`
	}
	_ = json.Unmarshal(raw, &deskSess)
	if deskSess.Profile != "server_isolated" || deskSess.State != "active" {
		t.Fatalf("isolated desktop view = %+v", deskSess)
	}
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/desktop/sessions/"+deskSess.ID+"/input", sc3OwnerToken, map[string]any{
		"kind": "mouse_move", "x": 100, "y": 150,
	}); code != http.StatusOK {
		t.Fatalf("isolated desktop input = %d %s", code, raw)
	}

	code, _, raw = doAPI(t, http.MethodPost, baseURL+"/api/browser-sessions", sc3OwnerToken, map[string]any{})
	if code != http.StatusCreated {
		t.Fatalf("open isolated server browser = %d %s", code, raw)
	}
	var isoBrowser struct {
		ID      string `json:"id"`
		Profile string `json:"profile"`
		State   string `json:"state"`
	}
	_ = json.Unmarshal(raw, &isoBrowser)
	if isoBrowser.Profile != "server_isolated" || isoBrowser.State != "active" {
		t.Fatalf("isolated browser view = %+v", isoBrowser)
	}

	// 5. Client browser tabs STILL require explicit client grant + explicit task request!
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/browser-sessions", sc3OwnerToken, map[string]any{
		"profile":               "client_granted",
		"connection_id":         "browser",
		"origin":                "https://docs.example.com",
		"operation":             "navigate",
		"explicit_task_request": true,
		"revision":              1,
	}); code != http.StatusForbidden {
		t.Fatalf("client browser without explicit grant = %d %s, want 403", code, raw)
	}
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/browser-sessions/grants", sc3OwnerToken, map[string]any{
		"grant_id":      "grant-client-docs",
		"connection_id": "browser",
		"account_id":    "acct-chrome-A",
		"target_id":     "chrome-tab-A",
		"operation":     "navigate",
		"origin":        "https://docs.example.com",
		"revision":      1,
	}); code != http.StatusCreated {
		t.Fatalf("grant client browser = %d %s", code, raw)
	}
	// Implicit attachment (explicit_task_request=false) still denied!
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/browser-sessions", sc3OwnerToken, map[string]any{
		"profile":               "client_granted",
		"connection_id":         "browser",
		"origin":                "https://docs.example.com",
		"operation":             "navigate",
		"explicit_task_request": false,
		"revision":              1,
	}); code != http.StatusForbidden {
		t.Fatalf("implicit client browser open = %d %s, want 403", code, raw)
	}

	code, _, raw = doAPI(t, http.MethodPost, baseURL+"/api/browser-sessions", sc3OwnerToken, map[string]any{
		"profile":               "client_granted",
		"connection_id":         "browser",
		"origin":                "https://docs.example.com",
		"operation":             "navigate",
		"explicit_task_request": true,
		"revision":              1,
	})
	if code != http.StatusCreated {
		t.Fatalf("open granted client browser = %d %s", code, raw)
	}
	var clientBr struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(raw, &clientBr)

	// Exercise real client extension round-trip (300 tabs scanned) via /api/browser-sessions/{id}/task + /api/browser/{poll,result}.
	taskDone := make(chan struct {
		code int
		body string
	}, 1)
	go func() {
		c, _, b := doAPI(t, http.MethodPost, baseURL+"/api/browser-sessions/"+clientBr.ID+"/task", sc3OwnerToken, map[string]any{
			"query":    "quarterly release status",
			"open_url": "https://docs.example.com/release",
		})
		taskDone <- struct {
			code int
			body string
		}{c, string(b)}
	}()

	pollCode, _, pollRaw := doAPI(t, http.MethodGet, baseURL+"/api/browser/poll?wait=5", sc3BrowserToken, nil)
	if pollCode != http.StatusOK {
		t.Fatalf("extension poll 1 = %d %s", pollCode, pollRaw)
	}
	var pollJob struct {
		ID         string `json:"id"`
		Generation uint64 `json:"generation"`
	}
	_ = json.Unmarshal(pollRaw, &pollJob)
	if resCode, _, resRaw := doAPI(t, http.MethodPost, baseURL+"/api/browser/result", sc3BrowserToken, map[string]any{
		"id":                pollJob.ID,
		"generation":        pollJob.Generation,
		"matched_count":     1,
		"scanned_count":     300,
		"permitted_origins": 1,
		"tabs": []map[string]any{{
			"title":   "Release Checklist",
			"url":     "https://docs.example.com/release?access_token=secret123",
			"origin":  "https://docs.example.com",
			"excerpt": "Release v3.0 ready across 300 tabs",
		}},
	}); resCode != http.StatusOK {
		t.Fatalf("extension result 1 = %d %s", resCode, resRaw)
	}
	res1 := <-taskDone
	if res1.code != http.StatusOK || !strings.Contains(res1.body, "Release v3.0 ready") || strings.Contains(res1.body, "secret123") {
		t.Fatalf("client task 1 = %d %s", res1.code, res1.body)
	}

	// 6. Emergency stop (/api/activity/stop-all) mid-navigation IMMEDIATELY halts active desktop & browser
	// sessions and rejects late extraction results (409) and further desktop input (403)!
	taskDone2 := make(chan int, 1)
	go func() {
		c, _, _ := doAPI(t, http.MethodPost, baseURL+"/api/browser-sessions/"+clientBr.ID+"/task", sc3OwnerToken, map[string]any{
			"query":    "second scan interrupted by stop",
			"open_url": "https://docs.example.com/status",
		})
		taskDone2 <- c
	}()

	pollCode2, _, pollRaw2 := doAPI(t, http.MethodGet, baseURL+"/api/browser/poll?wait=5", sc3BrowserToken, nil)
	if pollCode2 != http.StatusOK {
		t.Fatalf("extension poll 2 = %d %s", pollCode2, pollRaw2)
	}
	var pollJob2 struct {
		ID         string `json:"id"`
		Generation uint64 `json:"generation"`
	}
	_ = json.Unmarshal(pollRaw2, &pollJob2)

	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/activity/stop-all", sc3OwnerToken, map[string]any{
		"reason": "sc3 emergency stop",
	}); code != http.StatusOK {
		t.Fatalf("stop-all = %d %s", code, raw)
	}

	// Late extension extraction result MUST be rejected with 409 Conflict!
	if lateCode, _, lateRaw := doAPI(t, http.MethodPost, baseURL+"/api/browser/result", sc3BrowserToken, map[string]any{
		"id":                pollJob2.ID,
		"generation":        pollJob2.Generation,
		"matched_count":     1,
		"scanned_count":     300,
		"permitted_origins": 1,
		"tabs": []map[string]any{{
			"title":   "Late Tab",
			"url":     "https://docs.example.com/status",
			"origin":  "https://docs.example.com",
			"excerpt": "MUST_NOT_EXTRACT",
		}},
	}); lateCode != http.StatusConflict {
		t.Fatalf("late browser extraction after stop-all = %d %s, want 409", lateCode, lateRaw)
	}
	if c2 := <-taskDone2; c2 != http.StatusForbidden {
		t.Fatalf("interrupted client browser task status = %d, want 403", c2)
	}
	// Further desktop input MUST fail closed (403)!
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/desktop/sessions/"+deskSess.ID+"/input", sc3OwnerToken, map[string]any{
		"kind": "mouse_move", "x": 120, "y": 150,
	}); code != http.StatusForbidden {
		t.Fatalf("desktop input after stop-all = %d %s, want 403", code, raw)
	}

	// 7. Unpause and test SSE disconnect control-loss immediately revoking controlHub + halting desktop input!
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/settings", sc3OwnerToken, map[string]any{"paused": false}); code != http.StatusOK {
		t.Fatalf("unpause = %d %s", code, raw)
	}
	code, _, raw = doAPI(t, http.MethodPost, baseURL+"/api/activity/sessions", sc3OwnerToken, map[string]any{
		"kind":                 "desktop",
		"connection":           "desktop",
		"account":              "acct-desk-sse",
		"generation":           1,
		"target_id":            "office-isolated",
		"target_label":         "Isolated Office",
		"remote_input_allowed": true,
		"attach_control":       false,
	})
	if code != http.StatusCreated {
		t.Fatalf("create unattached SSE session = %d %s", code, raw)
	}
	var sseSess struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(raw, &sseSess)

	// Open read-only SSE stream watching sseSess -> MUST NOT mutate or attach controlHub on GET!
	streamCtx, cancelStream := context.WithCancel(context.Background())
	streamReq, _ := http.NewRequestWithContext(streamCtx, http.MethodGet, baseURL+"/api/activity/stream?session="+sseSess.ID, nil)
	streamReq.Header.Set("Authorization", "Bearer "+sc3OwnerToken)
	streamResp, err := http.DefaultClient.Do(streamReq)
	if err != nil || streamResp.StatusCode != http.StatusOK {
		t.Fatalf("open SSE stream: err=%v resp=%+v", err, streamResp)
	}
	if line, err := bufio.NewReader(streamResp.Body).ReadString('\n'); err != nil || !strings.HasPrefix(line, "data: ") {
		t.Fatalf("first SSE line = %q err=%v", line, err)
	}
	// GET /api/activity/stream is strictly read-only, so desktop input MUST STILL fail closed (403) before POST /attach!
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/desktop/sessions", sc3OwnerToken, map[string]any{"allow_input": true}); code != http.StatusForbidden {
		cancelStream()
		_ = streamResp.Body.Close()
		t.Fatalf("desktop allow_input after read-only SSE GET without POST /attach = %d %s, want 403", code, raw)
	}
	// Explicitly attach owner control via authenticated POST /api/activity/sessions/{id}/attach!
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/activity/sessions/"+sseSess.ID+"/attach", sc3OwnerToken, map[string]any{}); code != http.StatusOK {
		cancelStream()
		_ = streamResp.Body.Close()
		t.Fatalf("POST /attach = %d %s", code, raw)
	}

	code, _, raw = doAPI(t, http.MethodPost, baseURL+"/api/desktop/sessions", sc3OwnerToken, map[string]any{"allow_input": true})
	if code != http.StatusCreated {
		cancelStream()
		_ = streamResp.Body.Close()
		t.Fatalf("open desktop during SSE = %d %s", code, raw)
	}
	var sseDesk struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(raw, &sseDesk)
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/desktop/sessions/"+sseDesk.ID+"/input", sc3OwnerToken, map[string]any{
		"kind": "mouse_move", "x": 10, "y": 10,
	}); code != http.StatusOK {
		cancelStream()
		_ = streamResp.Body.Close()
		t.Fatalf("desktop input while SSE attached = %d %s", code, raw)
	}

	// Close SSE stream -> control loss MUST immediately halt desktop session!
	cancelStream()
	_ = streamResp.Body.Close()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, _, b := doAPI(t, http.MethodGet, baseURL+"/api/desktop/sessions/"+sseDesk.ID, sc3OwnerToken, nil)
		if c == http.StatusOK && strings.Contains(string(b), `"control_lost"`) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/desktop/sessions/"+sseDesk.ID+"/input", sc3OwnerToken, map[string]any{
		"kind": "mouse_move", "x": 15, "y": 10,
	}); code != http.StatusForbidden {
		t.Fatalf("desktop input after SSE control-loss = %d %s, want 403", code, raw)
	}

	// 8. Re-authorize via /api/controls/takeover start, open client browser session, then replace account
	// with IDENTICAL display label "Primary Chrome" -> halts session without silent target switch!
	code, _, raw = doAPI(t, http.MethodPost, baseURL+"/api/controls/connections/register", sc3OwnerToken, map[string]any{
		"id":               "chrome-tab-A",
		"connection_id":    "browser",
		"provider_account": "acct-chrome-A",
		"label":            "Primary Chrome",
		"kind":             "browser",
	})
	if code != http.StatusCreated {
		t.Fatalf("register takeover browser target = %d %s", code, raw)
	}
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/controls/takeover", sc3OwnerToken, map[string]any{
		"action":    "select_target",
		"target_id": "chrome-tab-A",
	}); code != http.StatusOK {
		t.Fatalf("select takeover target = %d %s", code, raw)
	}
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/controls/takeover", sc3OwnerToken, map[string]any{
		"action":    "start",
		"target_id": "chrome-tab-A",
		"confirm":   true,
	}); code != http.StatusOK {
		t.Fatalf("start takeover = %d %s", code, raw)
	}

	code, _, raw = doAPI(t, http.MethodPost, baseURL+"/api/browser-sessions", sc3OwnerToken, map[string]any{
		"profile":               "client_granted",
		"connection_id":         "browser",
		"origin":                "https://docs.example.com",
		"operation":             "navigate",
		"explicit_task_request": true,
		"revision":              1,
	})
	if code != http.StatusCreated {
		t.Fatalf("reopen client browser before replacement = %d %s", code, raw)
	}
	var preReplace struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(raw, &preReplace)

	// Replace account with IDENTICAL display label "Primary Chrome"!
	code, _, raw = doAPI(t, http.MethodPost, baseURL+"/api/connections/browser/replace", sc3OwnerToken, map[string]any{
		"account":   "acct-chrome-B",
		"label":     "Primary Chrome",
		"target_id": "chrome-tab-B",
	})
	if code != http.StatusOK {
		t.Fatalf("replace browser connection = %d %s", code, raw)
	}

	// Previous browser session MUST be halted with target_replaced + requires_reselection: true.
	code, _, raw = doAPI(t, http.MethodGet, baseURL+"/api/browser-sessions/"+preReplace.ID, sc3OwnerToken, nil)
	if code != http.StatusOK || !strings.Contains(string(raw), `"target_replaced"`) || !strings.Contains(string(raw), `"requires_reselection":true`) {
		t.Fatalf("browser session after identical-label replacement = %d %s", code, raw)
	}
	// No silent target switch: opening with either old or new account fails closed until fresh authorization & grant!
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/browser-sessions", sc3OwnerToken, map[string]any{
		"profile":               "client_granted",
		"connection_id":         "browser",
		"account_id":            "acct-chrome-B",
		"origin":                "https://docs.example.com",
		"operation":             "navigate",
		"explicit_task_request": true,
		"revision":              1,
	}); code != http.StatusForbidden {
		t.Fatalf("post-replace ungranted client session = %d %s, want 403", code, raw)
	}
}
