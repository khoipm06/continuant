package us6_test

import (
	"bytes"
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

const testOwnerToken = "us6-acceptance-owner-token-1234567890"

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
	bin := filepath.Join(t.TempDir(), "continuant-test")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Dir = repoRoot(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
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
		"CONTINUANT_TOKEN="+testOwnerToken,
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
		req, _ := http.NewRequest("GET", baseURL+"/api/memory?workspace=health", nil)
		req.Header.Set("Authorization", "Bearer "+testOwnerToken)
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
		time.Sleep(50 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	t.Fatalf("server failed to start at %s; logs:\n%s", addr, logs.String())
	return "", nil
}

func doAPI(t *testing.T, method, url, token string, body any) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, reader)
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
	return resp.StatusCode, data
}

// T013 / SC-6 + SC-5/6 real binary acceptance test across process restart:
// Replay duplicate emails + deadline change -> one updated obligation with citations,
// suppress routine alerts during focus, block draft send outside policy,
// pause digest -> forget sole source -> restart -> reject stale digest -> rebuild with zero active reminders or deliveries.
func TestSC6AndSC56InitiativeEndToEndAcrossProcessRestart(t *testing.T) {
	bin := buildServerBinary(t)
	dataDir := t.TempDir()

	baseURL, stop := startServerProcess(t, bin, dataDir)

	// 1. Enable focus mode with lock-screen privacy redacted (default false).
	if code, raw := doAPI(t, "POST", baseURL+"/api/memory/initiative/attention", testOwnerToken, map[string]any{
		"focus_mode":               true,
		"available":                false,
		"quiet_hours_enabled":      true,
		"quiet_start_hour":         22,
		"quiet_end_hour":           7,
		"timezone":                 "UTC",
		"lock_screen_show_private": false,
	}); code != 200 {
		t.Fatalf("set attention = %d %s", code, raw)
	}

	// 2. Ingest promise email with draft reply, then replay duplicate!
	ev1 := map[string]any{
		"event_id":    "e2e-mail-1",
		"workspace":   "work",
		"source":      "email:e2e-1",
		"source_type": "email",
		"subject":     "Quarterly compliance packet",
		"text":        "I will submit the quarterly compliance packet by 2026-12-25.",
		"due":         "2026-12-25T17:00:00Z",
		"urgency":     "normal",
		"draft_reply": "Will deliver the compliance packet on schedule.",
		"recipient":   "auditor@example.test",
	}
	code, raw := doAPI(t, "POST", baseURL+"/api/memory/initiative/events", testOwnerToken, ev1)
	if code != 201 {
		t.Fatalf("ingest ev1 = %d %s", code, raw)
	}
	var res1 struct {
		EntryID    string `json:"entry_id"`
		Commitment struct {
			ID string `json:"id"`
		} `json:"commitment"`
		Draft struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"draft"`
		Notification struct {
			Route             string `json:"route"`
			Status            string `json:"status"`
			LockScreenPreview string `json:"lock_screen_preview"`
		} `json:"notification"`
	}
	if err := json.Unmarshal(raw, &res1); err != nil {
		t.Fatal(err)
	}
	if res1.Notification.Route != "digest" || res1.Notification.Status != "digest_pending" {
		t.Fatalf("expected routine alert suppressed to digest during focus: %+v", res1.Notification)
	}
	if strings.Contains(res1.Notification.LockScreenPreview, "compliance") {
		t.Fatalf("lock-screen preview leaked private text: %q", res1.Notification.LockScreenPreview)
	}

	// Replay exact duplicate -> HTTP 200, deduplicated!
	code, raw = doAPI(t, "POST", baseURL+"/api/memory/initiative/events", testOwnerToken, ev1)
	if code != 200 || !strings.Contains(string(raw), `"deduplicated":true`) {
		t.Fatalf("expected deduplicated replay: %d %s", code, raw)
	}

	// Draft MUST fail closed (501 Not Implemented) when no real outbound draft sender is configured,
	// and MUST NEVER transition to "sent" outside policy!
	if code, raw := doAPI(t, "POST", baseURL+"/api/memory/initiative/drafts/"+res1.Draft.ID+"/send", testOwnerToken, map[string]any{
		"intent_id":  "unapproved-send",
		"connection": "mail",
		"account":    "acct-1",
		"generation": 1,
	}); code != http.StatusNotImplemented {
		t.Fatalf("draft send without configured dispatcher = %d %s, want 501", code, raw)
	}
	if code, raw := doAPI(t, "GET", baseURL+"/api/memory/initiative/drafts?workspace=work", testOwnerToken, nil); code != http.StatusOK || !strings.Contains(string(raw), `"status":"draft"`) || strings.Contains(string(raw), `"status":"sent"`) {
		t.Fatalf("draft status after fail-closed send = %d %s, want still draft", code, raw)
	}

	// 3. Correct the deadline on the sole source entry (in place so "email:e2e-1" remains the sole source).
	if code, raw := doAPI(t, "POST", baseURL+"/api/memory/"+res1.EntryID+"/update", testOwnerToken, map[string]any{
		"revision": 1,
		"text":     "I will submit the quarterly compliance packet by 2026-12-28.",
		"due":      "2026-12-28T17:00:00Z",
	}); code != 200 {
		t.Fatalf("correct entry deadline = %d %s", code, raw)
	}

	// Verify exactly ONE active obligation with the updated due date.
	code, raw = doAPI(t, "GET", baseURL+"/api/memory/commitments?workspace=work&active_only=true", testOwnerToken, nil)
	if code != 200 {
		t.Fatalf("list commitments = %d %s", code, raw)
	}
	var active []struct {
		ID  string `json:"id"`
		Due string `json:"due"`
	}
	if err := json.Unmarshal(raw, &active); err != nil {
		t.Fatal(err)
	}
	if len(active) != 1 || active[0].ID != res1.Commitment.ID || active[0].Due != "2026-12-28T17:00:00Z" {
		t.Fatalf("expected 1 updated obligation, got %+v", active)
	}

	// 4. Prepare and pause a proactive digest AND snapshot for a paused summary.
	code, raw = doAPI(t, "POST", baseURL+"/api/memory/snapshot", testOwnerToken, map[string]any{
		"workspace": "work",
		"entry_ids": []string{res1.EntryID},
	})
	if code != 200 {
		t.Fatalf("snapshot = %d %s", code, raw)
	}
	var snap struct {
		SourceVersions map[string]uint64 `json:"source_versions"`
	}
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}

	code, raw = doAPI(t, "POST", baseURL+"/api/memory/initiative/digests/prepare", testOwnerToken, map[string]any{
		"workspace": "work",
		"kind":      "morning_digest",
	})
	if code != 201 {
		t.Fatalf("prepare digest = %d %s", code, raw)
	}
	var dig struct {
		ID                string `json:"id"`
		LockScreenPreview string `json:"lock_screen_preview"`
	}
	if err := json.Unmarshal(raw, &dig); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dig.LockScreenPreview, "compliance") {
		t.Fatalf("digest lock-screen preview leaked private text: %q", dig.LockScreenPreview)
	}
	if code, raw := doAPI(t, "POST", baseURL+"/api/memory/initiative/digests/"+dig.ID+"/pause", testOwnerToken, map[string]any{}); code != 200 {
		t.Fatalf("pause digest = %d %s", code, raw)
	}

	// 5. Forget the promise's ONLY source!
	if code, raw := doAPI(t, "POST", baseURL+"/api/memory/sources/forget", testOwnerToken, map[string]any{
		"workspace": "work",
		"source":    "email:e2e-1",
	}); code != 200 {
		t.Fatalf("forget sole source = %d %s", code, raw)
	}

	// 6. Restart the real server process!
	stop()
	baseURL, stop = startServerProcess(t, bin, dataDir)
	defer stop()

	// Resuming paused summary commit -> 409 Conflict!
	if code, raw := doAPI(t, "POST", baseURL+"/api/memory/derived", testOwnerToken, map[string]any{
		"workspace":       "work",
		"kind":            "summary",
		"text":            "Stale compliance summary",
		"source_ids":      []string{res1.EntryID},
		"source_versions": snap.SourceVersions,
	}); code != 409 {
		t.Fatalf("stale summary commit = %d %s, want 409", code, raw)
	}

	// Resuming paused digest delivery -> 409 Conflict!
	if code, raw := doAPI(t, "POST", baseURL+"/api/memory/initiative/digests/"+dig.ID+"/deliver", testOwnerToken, map[string]any{}); code != 409 {
		t.Fatalf("stale digest delivery = %d %s, want 409", code, raw)
	}

	// Rebuild digest -> status skipped, 0 items, delivering returns 412 (empty), 0 active reminders, 0 search hits!
	code, raw = doAPI(t, "POST", baseURL+"/api/memory/initiative/digests/"+dig.ID+"/rebuild", testOwnerToken, map[string]any{})
	if code != 200 || !strings.Contains(string(raw), `"status":"skipped"`) || !strings.Contains(string(raw), `"items":[]`) {
		t.Fatalf("rebuild digest = %d %s", code, raw)
	}
	if code, raw := doAPI(t, "POST", baseURL+"/api/memory/initiative/digests/"+dig.ID+"/deliver", testOwnerToken, map[string]any{}); code != 412 {
		t.Fatalf("deliver empty rebuilt digest = %d %s, want 412", code, raw)
	}
	if code, raw := doAPI(t, "GET", baseURL+"/api/memory/commitments?workspace=work&active_only=true", testOwnerToken, nil); code != 200 || strings.TrimSpace(string(raw)) != "[]" {
		t.Fatalf("surviving active reminders after forget+rebuild: %d %s", code, raw)
	}
	if code, raw := doAPI(t, "GET", baseURL+"/api/memory?workspace=work&q=compliance", testOwnerToken, nil); code != 200 || strings.TrimSpace(string(raw)) != "[]" {
		t.Fatalf("surviving search hits after forget+rebuild: %d %s", code, raw)
	}
}
