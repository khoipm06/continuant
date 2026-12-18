package us8_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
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
	sc8OwnerToken  = "us8-acceptance-owner-token-1234567890"
	sc8DeviceToken = "us8-acceptance-device-token-1234567890"
)

func sc8BuildServerBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "continuant-us8")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Dir = repoRoot(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build continuant binary: %v\n%s", err, out)
	}
	return bin
}

func sc8FreeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func sc8StartServerProcess(t *testing.T, bin, dataDir string) (string, func()) {
	t.Helper()
	if err := os.Chmod(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	addr := sc8FreeLoopbackAddr(t)
	cmd := exec.Command(bin, "serve", "-listen", addr, "-data", dataDir)
	cmd.Env = append(os.Environ(),
		"CONTINUANT_TOKEN="+sc8OwnerToken,
		"CONTINUANT_DEVICE_TOKEN="+sc8DeviceToken,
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
		resp, err := http.Get(baseURL + "/manifest.webmanifest")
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

func sc8DoAPI(t *testing.T, method, url, token string, body any) (int, http.Header, []byte) {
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

// T017 / SC-8 live-server real-binary HTTP acceptance test:
// Pre-auth PWA assets with security headers, 401 auth boundaries on /api/{media,push,controls}/*,
// raw_recording_default: false (403 on unopted raw recording), device handoff closing live tracks
// while keeping text continuity across server restart, and lock-screen-safe local Web Push queue.
func TestSC8LiveServerPWAMultimodalHandoffAndLocalWebPush(t *testing.T) {
	bin := sc8BuildServerBinary(t)
	dataDir := t.TempDir()
	baseURL, stop := sc8StartServerProcess(t, bin, dataDir)

	// 1. Pre-auth PWA assets & main console / served with strict security headers and CSP.
	if code, hdr, raw := sc8DoAPI(t, http.MethodGet, baseURL+"/", "", nil); code != http.StatusOK || len(raw) == 0 {
		t.Fatalf("GET / = %d len=%d, want 200 non-empty", code, len(raw))
	} else {
		csp := hdr.Get("Content-Security-Policy")
		for _, want := range []string{"default-src 'none'", "connect-src 'self'", "frame-ancestors 'none'", "form-action 'none'", "base-uri 'none'"} {
			if !strings.Contains(csp, want) {
				t.Fatalf("GET / CSP missing %q: %q", want, csp)
			}
		}
	}
	for _, asset := range []struct {
		path string
		ct   string
	}{
		{"/manifest.webmanifest", "application/manifest+json"},
		{"/sw.js", "application/javascript"},
		{"/web/icon.svg", "image/svg+xml"},
	} {
		code, hdr, raw := sc8DoAPI(t, http.MethodGet, baseURL+asset.path, "", nil)
		if code != http.StatusOK || len(raw) == 0 {
			t.Fatalf("GET %s = %d len=%d, want 200 non-empty", asset.path, code, len(raw))
		}
		if !strings.Contains(hdr.Get("Content-Type"), asset.ct) {
			t.Fatalf("GET %s Content-Type = %q, want %q", asset.path, hdr.Get("Content-Type"), asset.ct)
		}
		if hdr.Get("X-Content-Type-Options") != "nosniff" || hdr.Get("Referrer-Policy") != "no-referrer" || hdr.Get("X-Frame-Options") != "DENY" {
			t.Fatalf("GET %s missing security headers: %+v", asset.path, hdr)
		}
	}

	// 2. /api/media/*, /api/push/*, /api/controls/* MUST return 401 unauthenticated (or device token) with no-store.
	for _, ep := range []struct{ method, path string }{
		{http.MethodGet, "/api/media/state"},
		{http.MethodPost, "/api/media/sessions"},
		{http.MethodGet, "/api/push/config"},
		{http.MethodPost, "/api/push/subscriptions"},
		{http.MethodGet, "/api/controls/state"},
		{http.MethodPost, "/api/controls/stop"},
	} {
		for _, tok := range []string{"", "wrong-token-value-1234567890abcdef", sc8DeviceToken} {
			code, hdr, _ := sc8DoAPI(t, ep.method, baseURL+ep.path, tok, map[string]any{})
			if code != http.StatusUnauthorized || hdr.Get("Cache-Control") != "no-store" {
				t.Fatalf("%s %s (tok=%q) = %d cc=%q, want 401 no-store", ep.method, ep.path, tok, code, hdr.Get("Cache-Control"))
			}
		}
	}

	// 3. Authenticated multimodal session: raw_recording_default: false, 403 on unopted raw recording.
	code, _, raw := sc8DoAPI(t, http.MethodGet, baseURL+"/api/media/state", sc8OwnerToken, nil)
	if code != http.StatusOK || !strings.Contains(string(raw), `"raw_recording_default":false`) {
		t.Fatalf("GET /api/media/state = %d %s", code, raw)
	}
	if code, _, raw := sc8DoAPI(t, http.MethodPost, baseURL+"/api/media/sessions", sc8OwnerToken, map[string]any{
		"thread_id": "sc8-t1", "workspace": "personal", "record_raw": true,
	}); code != http.StatusForbidden {
		t.Fatalf("create session with record_raw=true = %d %s, want 403", code, raw)
	}

	code, _, raw = sc8DoAPI(t, http.MethodPost, baseURL+"/api/media/sessions", sc8OwnerToken, map[string]any{
		"thread_id": "sc8-t1", "workspace": "personal", "device_id": "laptop-1", "device_label": "Owner Laptop",
	})
	if code != http.StatusCreated {
		t.Fatalf("create media session = %d %s", code, raw)
	}
	var sess struct {
		ID               string `json:"id"`
		DeviceID         string `json:"device_id"`
		PreviousDeviceID string `json:"previous_device_id"`
		TextActive       bool   `json:"text_active"`
		RawMediaOptIn    bool   `json:"raw_media_opt_in"`
		RawBytesRetained int64  `json:"raw_bytes_retained"`
		FallbackUpload   bool   `json:"fallback_upload"`
		Modalities       struct {
			Text        string `json:"text"`
			Speech      string `json:"speech"`
			Camera      string `json:"camera"`
			Screenshare string `json:"screenshare"`
		} `json:"modalities"`
	}
	_ = json.Unmarshal(raw, &sess)
	if sess.RawMediaOptIn || !sess.TextActive {
		t.Fatalf("unexpected initial session: %+v", sess)
	}

	// Speech start -> interrupt, camera denied -> upload fallback, screenshare start, unopted raw_bytes -> 403!
	for _, ev := range []map[string]any{
		{"type": "speech_start"},
		{"type": "speech_interrupt"},
		{"type": "camera_denied"},
		{"type": "screenshare_start"},
	} {
		if code, _, raw := sc8DoAPI(t, http.MethodPost, baseURL+"/api/media/sessions/"+sess.ID+"/event", sc8OwnerToken, ev); code != http.StatusOK {
			t.Fatalf("event %v = %d %s", ev["type"], code, raw)
		}
	}
	if code, _, raw := sc8DoAPI(t, http.MethodPost, baseURL+"/api/media/sessions/"+sess.ID+"/event", sc8OwnerToken, map[string]any{
		"type": "transcript_chunk", "text": "raw attempt", "raw_bytes": 2048,
	}); code != http.StatusForbidden {
		t.Fatalf("unopted raw_bytes event = %d %s, want 403", code, raw)
	}
	if code, _, raw := sc8DoAPI(t, http.MethodPost, baseURL+"/api/media/sessions/"+sess.ID+"/event", sc8OwnerToken, map[string]any{
		"type": "transcript_chunk", "text": "Continue release notes after switching to phone",
	}); code != http.StatusOK {
		t.Fatalf("text transcript event = %d %s", code, raw)
	}

	// Fallback attachment upload works when camera is denied/unsupported.
	if code, _, raw := sc8DoAPI(t, http.MethodPost, baseURL+"/api/media/attachments", sc8OwnerToken, map[string]any{
		"session_id":   sess.ID,
		"thread_id":    "sc8-t1",
		"workspace":    "personal",
		"filename":     "notes.txt",
		"content_type": "text/plain",
		"source":       "fallback_upload",
		"data_base64":  base64.StdEncoding.EncodeToString([]byte("Fallback uploaded notes")),
	}); code != http.StatusCreated {
		t.Fatalf("fallback upload = %d %s", code, raw)
	}

	// 4. Device handoff closes live tracks while keeping text continuity and zero raw media retained.
	code, _, raw = sc8DoAPI(t, http.MethodPost, baseURL+"/api/media/sessions/"+sess.ID+"/handoff", sc8OwnerToken, map[string]any{
		"device_id": "phone-1", "device_label": "Owner Phone",
	})
	if code != http.StatusOK {
		t.Fatalf("handoff = %d %s", code, raw)
	}
	_ = json.Unmarshal(raw, &sess)
	if sess.DeviceID != "phone-1" || sess.PreviousDeviceID != "laptop-1" ||
		sess.Modalities.Camera != "closed" || sess.Modalities.Screenshare != "closed" ||
		sess.Modalities.Speech != "interrupted" || sess.Modalities.Text != "active" ||
		!sess.TextActive || sess.RawMediaOptIn || sess.RawBytesRetained != 0 {
		t.Fatalf("unexpected post-handoff session: %+v", sess)
	}

	// 5. Lock-screen-safe local Web Push queue (no external network sends).
	uaPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authSecret := make([]byte, 16)
	_, _ = rand.Read(authSecret)
	if code, _, raw := sc8DoAPI(t, http.MethodPost, baseURL+"/api/push/subscriptions", sc8OwnerToken, map[string]any{
		"endpoint":     "https://push.example.invalid/sub/sc8-phone",
		"device_label": "Owner Phone",
		"keys": map[string]string{
			"p256dh": base64.RawURLEncoding.EncodeToString(uaPriv.PublicKey().Bytes()),
			"auth":   base64.RawURLEncoding.EncodeToString(authSecret),
		},
	}); code != http.StatusCreated {
		t.Fatalf("register push subscription = %d %s", code, raw)
	}
	// Enabling external push dispatch MUST be rejected (403) under default server config.
	if code, _, raw := sc8DoAPI(t, http.MethodPost, baseURL+"/api/push/config", sc8OwnerToken, map[string]any{
		"dispatch_enabled": true,
	}); code != http.StatusForbidden {
		t.Fatalf("enable external push dispatch = %d %s, want 403", code, raw)
	}
	code, _, raw = sc8DoAPI(t, http.MethodPost, baseURL+"/api/push/test", sc8OwnerToken, map[string]any{
		"urgency": "critical", "view": "inbox", "tag": "sc8-live-push",
	})
	if code != http.StatusOK {
		t.Fatalf("POST /api/push/test = %d %s", code, raw)
	}
	var pushRep struct {
		ExternalPushAllowed bool `json:"external_push_allowed"`
		DispatchEnabled     bool `json:"dispatch_enabled"`
		Results             []struct {
			Status         string `json:"status"`
			LockScreenSafe bool   `json:"lockscreen_safe"`
			EncryptedBytes int    `json:"encrypted_bytes"`
		} `json:"results"`
	}
	_ = json.Unmarshal(raw, &pushRep)
	if pushRep.ExternalPushAllowed || pushRep.DispatchEnabled || len(pushRep.Results) != 1 ||
		pushRep.Results[0].Status != "queued_local_only" || !pushRep.Results[0].LockScreenSafe || pushRep.Results[0].EncryptedBytes <= 0 {
		t.Fatalf("unexpected local push report: %+v (%s)", pushRep, raw)
	}

	// 6. Restart server: verify text continuity, closed live tracks, zero raw media, and push queue persist!
	stop()
	baseURL2, _ := sc8StartServerProcess(t, bin, dataDir)
	code, _, raw = sc8DoAPI(t, http.MethodGet, baseURL2+"/api/media/state?workspace=personal", sc8OwnerToken, nil)
	if code != http.StatusOK {
		t.Fatalf("media state after restart = %d %s", code, raw)
	}
	if !strings.Contains(string(raw), "Continue release notes after switching to phone") ||
		!strings.Contains(string(raw), `"device_id":"phone-1"`) ||
		!strings.Contains(string(raw), `"camera":"closed"`) ||
		!strings.Contains(string(raw), `"screenshare":"closed"`) ||
		!strings.Contains(string(raw), `"raw_bytes_retained":0`) {
		t.Fatalf("unexpected persisted media state after restart: %s", raw)
	}
	code, _, raw = sc8DoAPI(t, http.MethodGet, baseURL2+"/api/push/config", sc8OwnerToken, nil)
	if code != http.StatusOK || !strings.Contains(string(raw), `"queued_local_only"`) || !strings.Contains(string(raw), `"external_push_allowed":false`) {
		t.Fatalf("push config after restart = %d %s", code, raw)
	}
}
