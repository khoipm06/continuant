package us9_test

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

const (
	sc9OwnerToken  = "us9-acceptance-owner-token-1234567890"
	sc9DeviceToken = "us9-acceptance-device-token-1234567890"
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
	bin := filepath.Join(t.TempDir(), "continuant-us9")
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
		"CONTINUANT_TOKEN="+sc9OwnerToken,
		"CONTINUANT_DEVICE_TOKEN="+sc9DeviceToken,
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
		req, _ := http.NewRequest(http.MethodGet, baseURL+"/api/ambient/status", nil)
		req.Header.Set("Authorization", "Bearer "+sc9OwnerToken)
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
	t.Fatalf("server failed to start at %s; logs:\n%s", addr, logs.String())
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

// T019 / SC-9 live-server real-binary acceptance test:
// Starts disabled & fail-closed, /api/device/ambient rejects until explicit owner enable,
// per-source opt-in, disable collection -> zero new events accepted, sensitive browser titles /
// locations / health / financial fields rejected without distinct permission, and per-source /
// device revocation purges data and survives server restart.
func TestSC9AmbientContextFailClosedMinimizationSensitiveExclusionAndRestart(t *testing.T) {
	bin := buildServerBinary(t)
	dataDir := t.TempDir()
	baseURL, stop := startServerProcess(t, bin, dataDir)

	// 1. Auth boundaries: /api/ambient/* owner-only (401); /api/device/ambient device-only (401).
	for _, tok := range []string{"", "wrong-token-value-1234567890abcdef", sc9DeviceToken} {
		code, hdr, _ := doAPI(t, http.MethodGet, baseURL+"/api/ambient/status", tok, nil)
		if code != http.StatusUnauthorized || hdr.Get("Cache-Control") != "no-store" {
			t.Fatalf("GET /api/ambient/status (tok=%q) = %d cc=%q, want 401 no-store", tok, code, hdr.Get("Cache-Control"))
		}
	}
	for _, tok := range []string{"", "wrong-token-value-1234567890abcdef", sc9OwnerToken} {
		code, hdr, _ := doAPI(t, http.MethodPost, baseURL+"/api/device/ambient", tok, map[string]any{"device_id": "d1"})
		if code != http.StatusUnauthorized || hdr.Get("Cache-Control") != "no-store" {
			t.Fatalf("POST /api/device/ambient (tok=%q) = %d cc=%q, want 401 no-store", tok, code, hdr.Get("Cache-Control"))
		}
	}

	// 2. Starts strictly disabled & fail-closed!
	code, _, raw := doAPI(t, http.MethodGet, baseURL+"/api/ambient/status", sc9OwnerToken, nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/ambient/status = %d %s", code, raw)
	}
	var st struct {
		Enabled bool `json:"enabled"`
		Sources []struct {
			Source  string `json:"source"`
			Enabled bool   `json:"enabled"`
			Version uint64 `json:"version"`
		} `json:"sources"`
		SensitivePermissions   map[string]bool `json:"sensitive_permissions"`
		AdvertisedIntegrations []any           `json:"advertised_integrations"`
	}
	_ = json.Unmarshal(raw, &st)
	if st.Enabled || len(st.AdvertisedIntegrations) != 0 {
		t.Fatalf("ambient must start disabled with 0 advertised integrations: %+v", st)
	}
	for _, s := range st.Sources {
		if s.Enabled {
			t.Fatalf("source %q started enabled", s.Source)
		}
	}
	for perm, on := range st.SensitivePermissions {
		if on {
			t.Fatalf("sensitive permission %q started enabled", perm)
		}
	}

	// /api/device/ambient rejects with 409 + X-Continuant-Ambient-Revoke: all until owner explicitly enables!
	code, hdr, raw := doAPI(t, http.MethodPost, baseURL+"/api/device/ambient", sc9DeviceToken, map[string]any{
		"device_id": "laptop-sc9",
		"buckets":   []any{},
	})
	if code != http.StatusConflict || hdr.Get("X-Continuant-Ambient-Revoke") != "all" {
		t.Fatalf("POST /api/device/ambient before enable = %d hdr=%q body=%s, want 409 all", code, hdr.Get("X-Continuant-Ambient-Revoke"), raw)
	}
	// Ungranted collection enable fails closed without explicit owner /api/ambient/enable bridge.
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/ambient/collection", sc9OwnerToken, map[string]any{"enabled": true}); code != http.StatusForbidden {
		t.Fatalf("POST /api/ambient/collection before enable = %d %s, want 403", code, raw)
	}

	// 3. Explicit owner enable via /api/ambient/enable + per-source opt-in.
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/ambient/enable", sc9OwnerToken, nil); code != http.StatusOK || !strings.Contains(string(raw), `"enabled":true`) {
		t.Fatalf("POST /api/ambient/enable = %d %s", code, raw)
	}
	for _, src := range []string{"app", "active_window", "project", "document_changes"} {
		if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/ambient/sources", sc9OwnerToken, map[string]any{
			"source": src, "enabled": true,
		}); code != http.StatusOK {
			t.Fatalf("opt-in %s = %d %s", src, code, raw)
		}
	}
	// Non-opted-in source (usage_durations) MUST still be rejected (403)!
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/ambient/ingest", sc9OwnerToken, map[string]any{
		"source": "usage_durations", "app_name": "editor", "duration_sec": 60,
	}); code != http.StatusForbidden {
		t.Fatalf("non-opted-in usage_durations = %d %s, want 403", code, raw)
	}

	// 4. Safe events ingest & minimize locally; device batch uploads cleanly.
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/ambient/ingest", sc9OwnerToken, map[string]any{
		"source":        "document_changes",
		"project_path":  "/var/home/owner/workspace/continuant",
		"document_path": "/var/home/owner/workspace/continuant/notes/plan.md",
		"document_body": "RAW_BODY_MUST_NEVER_APPEAR",
	}); code != http.StatusOK {
		t.Fatalf("ingest safe document_changes = %d %s", code, raw)
	}
	nowRFC := time.Now().UTC().Truncate(15 * time.Minute)
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/device/ambient", sc9DeviceToken, map[string]any{
		"device_id":    "laptop-sc9",
		"generated_at": time.Now().UTC(),
		"buckets": []map[string]any{{
			"window_start":    nowRFC,
			"window_end":      nowRFC.Add(15 * time.Minute),
			"source":          "document_changes",
			"source_version":  1,
			"project":         "continuant",
			"file_extensions": map[string]int{".md": 1},
			"event_count":     1,
		}},
	}); code != http.StatusOK || !strings.Contains(string(raw), `"accepted":1`) {
		t.Fatalf("POST /api/device/ambient valid batch = %d %s", code, raw)
	}

	// 5. Sensitive browser titles, locations, health, financial, and forbidden captures MUST be rejected (403) without distinct permission!
	lat, lon := 37.7749, -122.4194
	rejectedEvents := []struct {
		name string
		body map[string]any
	}{
		{"browser_title", map[string]any{"source": "active_window", "app_name": "Google Chrome", "browser_title": "Confidential Merger Tab", "url": "https://docs.example.com/m"}},
		{"sensitive_location_coords", map[string]any{"source": "active_window", "app_name": "Maps", "window_title": "Route Home", "latitude": lat, "longitude": lon}},
		{"sensitive_location_address", map[string]any{"source": "active_window", "app_name": "Notes", "window_title": "Visit 123 Main Street Hospital"}},
		{"health_data", map[string]any{"source": "active_window", "app_name": "Notes", "window_title": "Heart rate 72 bpm lab result", "health_metric": "bpm=72"}},
		{"financial_data", map[string]any{"source": "active_window", "app_name": "Calc", "window_title": "Chase checking account balance $14,500.00", "financial_label": "checking"}},
		{"forbidden_keylog", map[string]any{"source": "active_window", "kind": "keylog", "app_name": "Editor", "window_title": "keys"}},
		{"forbidden_screenshot", map[string]any{"source": "active_window", "kind": "screenshot", "app_name": "Editor", "window_title": "screen"}},
		{"forbidden_vault", map[string]any{"source": "app", "app_name": "1Password"}},
	}
	for _, tc := range rejectedEvents {
		if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/ambient/ingest", sc9OwnerToken, tc.body); code != http.StatusForbidden {
			t.Fatalf("ingest %s = %d %s, want 403", tc.name, code, raw)
		}
	}
	// Also verify /api/device/ambient rejects sensitive buckets without distinct permission!
	for _, badBucket := range []map[string]any{
		{"source": "active_window", "app": "browser", "window_summary": "Confidential Merger Tab", "event_count": 1},
		{"source": "active_window", "app": "Notes", "window_summary": "Meet at 123 Main Street", "event_count": 1},
		{"source": "active_window", "app": "Apple Health", "window_summary": "Heart rate 72 bpm", "event_count": 1},
		{"source": "active_window", "app": "Chase Banking", "window_summary": "Checking balance $14,500.00", "event_count": 1},
	} {
		if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/device/ambient", sc9DeviceToken, map[string]any{
			"device_id": "laptop-sc9",
			"buckets":   []map[string]any{badBucket},
		}); code != http.StatusForbidden {
			t.Fatalf("device ambient sensitive bucket %v = %d %s, want 403", badBucket["app"], code, raw)
		}
	}

	// Verify snapshot & batches contain ZERO sensitive data or raw bodies/paths!
	_, _, snapRaw := doAPI(t, http.MethodGet, baseURL+"/api/ambient/snapshot", sc9OwnerToken, nil)
	_, _, batchesRaw := doAPI(t, http.MethodGet, baseURL+"/api/ambient/batches", sc9OwnerToken, nil)
	combined := string(snapRaw) + "\n" + string(batchesRaw)
	for _, forbidden := range []string{"RAW_BODY_MUST_NEVER_APPEAR", "/var/home/owner", "Confidential Merger", "123 Main Street", "Heart rate", "14,500", "1Password"} {
		if strings.Contains(combined, forbidden) {
			t.Fatalf("ambient state leaked forbidden string %q:\n%s", forbidden, combined)
		}
	}

	// 6. Disable collection via /api/ambient/disable -> ZERO new events accepted!
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/ambient/disable", sc9OwnerToken, map[string]any{"reason": "sc9 disable"}); code != http.StatusOK {
		t.Fatalf("POST /api/ambient/disable = %d %s", code, raw)
	}
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/ambient/ingest", sc9OwnerToken, map[string]any{
		"source": "app", "app_name": "terminal",
	}); code != http.StatusForbidden {
		t.Fatalf("ingest after disable = %d %s, want 403", code, raw)
	}
	if code, hdr, raw := doAPI(t, http.MethodPost, baseURL+"/api/device/ambient", sc9DeviceToken, map[string]any{
		"device_id": "laptop-sc9", "buckets": []any{},
	}); code != http.StatusConflict || hdr.Get("X-Continuant-Ambient-Revoke") != "all" {
		t.Fatalf("device/ambient after disable = %d hdr=%q %s, want 409 all", code, hdr.Get("X-Continuant-Ambient-Revoke"), raw)
	}

	// 7. Re-enable, revoke document_changes -> purges locally & in receiver batches, bumps version -> survives restart!
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/ambient/enable", sc9OwnerToken, nil); code != http.StatusOK {
		t.Fatalf("re-enable ambient = %d %s", code, raw)
	}
	if code, _, raw := doAPI(t, http.MethodPost, baseURL+"/api/ambient/sources", sc9OwnerToken, map[string]any{
		"source": "document_changes", "enabled": false, "reason": "owner revoked docs",
	}); code != http.StatusOK {
		t.Fatalf("revoke document_changes = %d %s", code, raw)
	}
	_, _, snapAfterRevoke := doAPI(t, http.MethodGet, baseURL+"/api/ambient/snapshot", sc9OwnerToken, nil)
	_, _, batchesAfterRevoke := doAPI(t, http.MethodGet, baseURL+"/api/ambient/batches", sc9OwnerToken, nil)
	if strings.Contains(string(snapAfterRevoke), "document_changes") || strings.Contains(string(batchesAfterRevoke), "document_changes") {
		t.Fatalf("document_changes survived revocation:\nsnap=%s\nbatches=%s", snapAfterRevoke, batchesAfterRevoke)
	}

	// 8. Restart server: starts disabled/fail-closed, purged buckets stay gone, and monotonic source revocation survives!
	stop()
	baseURL2, stop2 := startServerProcess(t, bin, dataDir)
	code, _, raw = doAPI(t, http.MethodGet, baseURL2+"/api/ambient/status", sc9OwnerToken, nil)
	if code != http.StatusOK {
		t.Fatalf("status after restart = %d %s", code, raw)
	}
	_ = json.Unmarshal(raw, &st)
	if st.Enabled {
		t.Fatal("ambient collection must restart disabled")
	}
	var docVer uint64
	for _, s := range st.Sources {
		if s.Source == "document_changes" {
			docVer = s.Version
			if s.Enabled {
				t.Fatal("revoked document_changes must remain disabled after restart")
			}
		}
	}
	if docVer < 2 {
		t.Fatalf("document_changes revoked version did not survive restart: got %d, want >= 2", docVer)
	}
	// Policy store tombstone for ambient:document_changes v1 ALSO survives restart (returns 409 Conflict),
	// whereas proposing against the current revoked version (docVer) reaches normal approval evaluation (200).
	if code, _, raw := doAPI(t, http.MethodPost, baseURL2+"/api/connections/device/select", sc9OwnerToken, map[string]any{
		"account": "acct-device-sc9",
		"label":   "SC9 Laptop",
		"device":  "laptop-sc9",
	}); code != http.StatusOK {
		t.Fatalf("select device connection after restart = %d %s", code, raw)
	}
	if code, _, raw := doAPI(t, http.MethodPost, baseURL2+"/api/actions/propose", sc9OwnerToken, map[string]any{
		"operation":       "ambient_sync",
		"connection":      "device",
		"account":         "acct-device-sc9",
		"device":          "laptop-sc9",
		"generation":      1,
		"target":          "document_changes",
		"payload":         "stale-batch",
		"source_versions": map[string]uint64{"ambient:document_changes": 1},
	}); code != http.StatusConflict {
		t.Fatalf("stale ambient source version proposal after restart = %d %s, want 409", code, raw)
	}
	if code, _, raw := doAPI(t, http.MethodPost, baseURL2+"/api/actions/propose", sc9OwnerToken, map[string]any{
		"operation":       "ambient_sync",
		"connection":      "device",
		"account":         "acct-device-sc9",
		"device":          "laptop-sc9",
		"generation":      1,
		"target":          "document_changes",
		"payload":         "fresh-batch",
		"source_versions": map[string]uint64{"ambient:document_changes": docVer},
	}); code != http.StatusOK {
		t.Fatalf("current ambient source version proposal after restart = %d %s, want 200", code, raw)
	}
	// Revoking the device connection itself persists 401 across restart!
	if code, _, raw := doAPI(t, http.MethodPost, baseURL2+"/api/connections/device/revoke", sc9OwnerToken, nil); code != http.StatusOK {
		t.Fatalf("revoke device = %d %s", code, raw)
	}
	stop2()
	baseURL3, _ := startServerProcess(t, bin, dataDir)
	if code, _, raw := doAPI(t, http.MethodPost, baseURL3+"/api/device/ambient", sc9DeviceToken, map[string]any{"device_id": "laptop-sc9"}); code != http.StatusUnauthorized {
		t.Fatalf("revoked device ambient after restart = %d %s, want 401", code, raw)
	}
}
