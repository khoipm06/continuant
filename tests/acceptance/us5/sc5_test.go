package us5_test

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

const testOwnerToken = "us5-acceptance-owner-token-1234567890"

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

// T011 / SC-5 real binary acceptance test across process restart:
// Correct a deadline, find its prior source, verify assistant grant + group/workspace isolation,
// pause a derived summary write, forget the source, restart + rebuild, and verify removal and stale write rejection.
func TestSC5MemoryEndToEndAcrossProcessRestart(t *testing.T) {
	bin := buildServerBinary(t)
	dataDir := t.TempDir()

	baseURL, stop := startServerProcess(t, bin, dataDir)

	// Unauthenticated request to new endpoints must be rejected with 401.
	if code, _ := doAPI(t, "POST", baseURL+"/api/memory/retrieve", "", map[string]any{"workspace": "personal"}); code != 401 {
		t.Fatalf("unauthenticated retrieve = %d, want 401", code)
	}

	// 1. Create a private deadline entry in "personal".
	code, raw := doAPI(t, "POST", baseURL+"/api/memory", testOwnerToken, map[string]any{
		"workspace":      "personal",
		"kind":           "fact",
		"scope":          "private",
		"text":           "Submit tax return by Friday",
		"source":         "email:tax-orig",
		"source_version": "v1",
		"due":            "2026-12-25T17:00:00Z",
	})
	if code != 201 {
		t.Fatalf("create entry = %d %s", code, raw)
	}
	var created struct {
		ID       string `json:"id"`
		Revision int64  `json:"revision"`
	}
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}

	// 2. Correct the deadline to Monday with a new source.
	code, raw = doAPI(t, "POST", baseURL+"/api/memory/"+created.ID+"/update", testOwnerToken, map[string]any{
		"revision":       created.Revision,
		"text":           "Submit tax return by Monday",
		"source":         "email:tax-corr",
		"source_version": "v2",
		"due":            "2026-12-28T17:00:00Z",
	})
	if code != 200 {
		t.Fatalf("update entry = %d %s", code, raw)
	}

	// 3. Find its prior source via provenance endpoint.
	code, raw = doAPI(t, "GET", baseURL+"/api/memory/"+created.ID+"/provenance", testOwnerToken, nil)
	if code != 200 {
		t.Fatalf("provenance = %d %s", code, raw)
	}
	var prov struct {
		CurrentSource string `json:"current_source"`
		PriorSources  []struct {
			Source string `json:"source"`
		} `json:"prior_sources"`
	}
	if err := json.Unmarshal(raw, &prov); err != nil {
		t.Fatal(err)
	}
	if prov.CurrentSource != "email:tax-corr" || len(prov.PriorSources) != 1 || prov.PriorSources[0].Source != "email:tax-orig" {
		t.Fatalf("unexpected provenance: %+v", prov)
	}

	// 4. Assistant retrieval is denied without explicit per-workspace grant.
	if code, raw := doAPI(t, "POST", baseURL+"/api/memory/retrieve", testOwnerToken, map[string]any{
		"workspace": "personal",
		"query":     "tax",
	}); code != 403 {
		t.Fatalf("retrieve without grant = %d %s, want 403", code, raw)
	}

	// Grant both "personal" and "work" workspaces.
	if code, raw := doAPI(t, "POST", baseURL+"/api/memory/grants", testOwnerToken, map[string]any{
		"workspace":           "personal",
		"allow_private":       true,
		"allow_group_context": true,
	}); code != 201 {
		t.Fatalf("grant personal = %d %s", code, raw)
	}
	if code, raw := doAPI(t, "POST", baseURL+"/api/memory/grants", testOwnerToken, map[string]any{
		"workspace":     "work",
		"allow_private": true,
	}); code != 201 {
		t.Fatalf("grant work = %d %s", code, raw)
	}

	// Group reply and unrelated workspace CANNOT retrieve private facts!
	code, raw = doAPI(t, "POST", baseURL+"/api/memory/retrieve", testOwnerToken, map[string]any{
		"workspace": "personal",
		"audience":  "group",
		"query":     "tax",
	})
	if code != 200 || strings.Contains(string(raw), "tax return") {
		t.Fatalf("group reply leaked private fact: %d %s", code, raw)
	}
	code, raw = doAPI(t, "POST", baseURL+"/api/memory/retrieve", testOwnerToken, map[string]any{
		"workspace": "work",
		"query":     "tax",
	})
	if code != 200 || strings.Contains(string(raw), "tax return") {
		t.Fatalf("unrelated workspace leaked private fact: %d %s", code, raw)
	}

	// 5. Snapshot source versions (simulating suspended summarizer) and also commit one live summary.
	code, raw = doAPI(t, "POST", baseURL+"/api/memory/snapshot", testOwnerToken, map[string]any{
		"workspace": "personal",
		"entry_ids": []string{created.ID},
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
	if code, raw := doAPI(t, "POST", baseURL+"/api/memory/derived", testOwnerToken, map[string]any{
		"workspace":       "personal",
		"kind":            "summary",
		"title":           "Tax summary",
		"text":            "Tax return due Monday 2026-12-28.",
		"source_ids":      []string{created.ID},
		"source_versions": snap.SourceVersions,
	}); code != 201 {
		t.Fatalf("commit live summary = %d %s", code, raw)
	}

	// 6. Forget the entry (revision 2).
	if code, raw := doAPI(t, "POST", baseURL+"/api/memory/"+created.ID+"/delete", testOwnerToken, map[string]any{
		"revision": 2,
	}); code != 200 {
		t.Fatalf("forget entry = %d %s", code, raw)
	}

	// 7. Stop and restart the real server process!
	stop()
	baseURL, stop = startServerProcess(t, bin, dataDir)
	defer stop()

	// Rebuild index after restart.
	if code, raw := doAPI(t, "POST", baseURL+"/api/memory/rebuild", testOwnerToken, nil); code != 200 {
		t.Fatalf("rebuild after restart = %d %s", code, raw)
	}

	// Suspended summarizer resumes after restart + rebuild -> MUST be rejected with 409 Conflict!
	if code, raw := doAPI(t, "POST", baseURL+"/api/memory/derived", testOwnerToken, map[string]any{
		"workspace":       "personal",
		"kind":            "summary",
		"text":            "Stale tax summary",
		"source_ids":      []string{created.ID},
		"source_versions": snap.SourceVersions,
	}); code != 409 {
		t.Fatalf("stale derived write after restart+rebuild = %d %s, want 409", code, raw)
	}

	// Verify removal from search, assistant retrieval, provenance, and derived summaries!
	if code, raw := doAPI(t, "GET", baseURL+"/api/memory?workspace=personal&q=tax", testOwnerToken, nil); code != 200 || strings.TrimSpace(string(raw)) != "[]" {
		t.Fatalf("forgotten item survived search: %d %s", code, raw)
	}
	if code, raw := doAPI(t, "GET", baseURL+"/api/memory/derived?workspace=personal", testOwnerToken, nil); code != 200 || strings.TrimSpace(string(raw)) != "[]" {
		t.Fatalf("forgotten item survived summaries: %d %s", code, raw)
	}
	if code, _ := doAPI(t, "GET", baseURL+"/api/memory/"+created.ID+"/provenance", testOwnerToken, nil); code != 404 {
		t.Fatalf("forgotten item provenance = %d, want 404", code)
	}
	code, raw = doAPI(t, "POST", baseURL+"/api/memory/retrieve", testOwnerToken, map[string]any{
		"workspace":       "personal",
		"query":           "tax",
		"include_derived": true,
	})
	if code != 200 || strings.Contains(string(raw), "tax") {
		t.Fatalf("forgotten item leaked to assistant retrieval: %d %s", code, raw)
	}
}
