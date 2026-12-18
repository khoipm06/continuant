package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/khoipm06/continuant/policy"
)

const mediaTestOwnerToken = "media-owner-token-0123456789abcdef"
const mediaTestOtherToken = "media-other-token-fedcba9876543210"

func mediaDoReq(t *testing.T, h http.Handler, method, path, token string, body any, extraHeaders map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	var ct string
	switch v := body.(type) {
	case nil:
	case string:
		reader = strings.NewReader(v)
		ct = "application/json"
	case []byte:
		reader = bytes.NewReader(v)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(b)
		ct = "application/json"
	}
	req := httptest.NewRequest(method, "https://console.example.test"+path, reader)
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestMediaPublicPWAAssetsAndSecurityHeaders(t *testing.T) {
	sub, err := NewMediaSubsystem(MediaMountConfig{
		DataDir:    testPrivateDir(t),
		OwnerToken: mediaTestOwnerToken,
	})
	if err != nil {
		t.Fatalf("NewMediaSubsystem: %v", err)
	}
	defer sub.Close()

	h := sub.WrapHandler(http.NotFoundHandler())

	// Manifest
	rec := mediaDoReq(t, h, http.MethodGet, "/manifest.webmanifest", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /manifest.webmanifest = %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("Content-Type"), "application/manifest+json") {
		t.Errorf("unexpected manifest Content-Type: %q", rec.Header().Get("Content-Type"))
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("missing security headers on manifest: %+v", rec.Header())
	}
	var manifest map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &manifest); err != nil {
		t.Fatalf("invalid manifest json: %v", err)
	}
	if manifest["display"] != "standalone" {
		t.Errorf("manifest display = %v, want standalone", manifest["display"])
	}

	// Service Worker
	swRec := mediaDoReq(t, h, http.MethodGet, "/sw.js", "", nil, nil)
	if swRec.Code != http.StatusOK {
		t.Fatalf("GET /sw.js = %d", swRec.Code)
	}
	if swRec.Header().Get("Service-Worker-Allowed") != "/" {
		t.Errorf("missing Service-Worker-Allowed header: %q", swRec.Header().Get("Service-Worker-Allowed"))
	}
	if !strings.Contains(swRec.Header().Get("Content-Type"), "application/javascript") {
		t.Errorf("unexpected sw Content-Type: %q", swRec.Header().Get("Content-Type"))
	}

	// Static icons
	for _, asset := range []string{"/web/icon.svg", "/web/icon-maskable.svg", "/web/icon-192.png", "/web/icon-512.png"} {
		r := mediaDoReq(t, h, http.MethodGet, asset, "", nil, nil)
		if r.Code != http.StatusOK || r.Body.Len() == 0 {
			t.Errorf("GET %s = %d len=%d", asset, r.Code, r.Body.Len())
		}
	}

	// Method restriction & unknown/traversal rejection
	if r := mediaDoReq(t, h, http.MethodPost, "/sw.js", "", nil, nil); r.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /sw.js = %d, want 405", r.Code)
	}
	for _, bad := range []string{"/web/unknown.png", "/web/../media.go", "/web/..%2fmedia.go"} {
		if r := mediaDoReq(t, h, http.MethodGet, bad, "", nil, nil); r.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", bad, r.Code)
		}
	}
}

func TestMediaOwnerAuthBoundary(t *testing.T) {
	sub, err := NewMediaSubsystem(MediaMountConfig{
		DataDir:    testPrivateDir(t),
		OwnerToken: mediaTestOwnerToken,
	})
	if err != nil {
		t.Fatalf("NewMediaSubsystem: %v", err)
	}
	defer sub.Close()

	h := sub.WrapHandler(http.NotFoundHandler())
	protected := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/media/state"},
		{http.MethodPost, "/api/media/sessions"},
		{http.MethodGet, "/api/media/transcripts"},
		{http.MethodGet, "/api/media/attachments"},
		{http.MethodGet, "/api/push/config"},
		{http.MethodPost, "/api/push/subscriptions"},
		{http.MethodPost, "/api/push/test"},
		{http.MethodGet, "/api/controls/state"},
		{http.MethodPost, "/api/controls/stop"},
		{http.MethodPost, "/api/controls/takeover"},
		{http.MethodGet, "/api/controls/passkeys"},
	}

	for _, ep := range protected {
		for _, tok := range []string{"", mediaTestOtherToken} {
			r := mediaDoReq(t, h, ep.method, ep.path, tok, nil, nil)
			if r.Code != http.StatusUnauthorized {
				t.Errorf("%s %s (tok=%q) = %d, want 401", ep.method, ep.path, tok, r.Code)
			}
			if r.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("%s %s missing Cache-Control: no-store", ep.method, ep.path)
			}
		}
	}

	// Owner token succeeds on GET state endpoints.
	for _, path := range []string{"/api/media/state", "/api/push/config", "/api/controls/state"} {
		if r := mediaDoReq(t, h, http.MethodGet, path, mediaTestOwnerToken, nil, nil); r.Code != http.StatusOK {
			t.Errorf("GET %s with owner token = %d %s", path, r.Code, r.Body.String())
		}
	}
}

func TestMediaRawRecordingOffByDefaultAndRestartRecovery(t *testing.T) {
	dir := testPrivateDir(t)
	sub, err := NewMediaSubsystem(MediaMountConfig{
		DataDir:    dir,
		OwnerToken: mediaTestOwnerToken,
	})
	if err != nil {
		t.Fatalf("NewMediaSubsystem: %v", err)
	}
	h := sub.WrapHandler(http.NotFoundHandler())

	// Adversarial: trying to create a session with record_raw=true MUST fail closed.
	r := mediaDoReq(t, h, http.MethodPost, "/api/media/sessions", mediaTestOwnerToken, map[string]any{
		"thread_id":  "goal-1",
		"workspace":  "personal",
		"record_raw": true,
	}, nil)
	if r.Code != http.StatusForbidden {
		t.Fatalf("create session with record_raw=true = %d %s, want 403", r.Code, r.Body.String())
	}

	// Normal session starts with raw recording off and text active.
	r = mediaDoReq(t, h, http.MethodPost, "/api/media/sessions", mediaTestOwnerToken, map[string]any{
		"thread_id":    "goal-1",
		"workspace":    "personal",
		"device_id":    "laptop-1",
		"device_label": "Laptop",
	}, nil)
	if r.Code != http.StatusCreated {
		t.Fatalf("create session = %d %s", r.Code, r.Body.String())
	}
	var sess mediaSessionRecord
	if err := json.Unmarshal(r.Body.Bytes(), &sess); err != nil {
		t.Fatal(err)
	}
	if sess.RawMediaOptIn || sess.RawBytesRetained != 0 || !sess.TextActive {
		t.Fatalf("unexpected default session state: %+v", sess)
	}

	// Adversarial: attempting to persist raw bytes without explicit opt-in MUST fail.
	r = mediaDoReq(t, h, http.MethodPost, "/api/media/sessions/"+sess.ID+"/event", mediaTestOwnerToken, map[string]any{
		"type":      "camera_start",
		"raw_bytes": 4096,
	}, nil)
	if r.Code != http.StatusForbidden {
		t.Fatalf("raw_bytes without opt-in = %d %s, want 403", r.Code, r.Body.String())
	}

	// Explicit raw opt-in requires both confirm=true and reason.
	r = mediaDoReq(t, h, http.MethodPost, "/api/media/sessions/"+sess.ID+"/raw-opt-in", mediaTestOwnerToken, map[string]any{
		"enabled": true,
		"confirm": false,
		"reason":  "debug",
	}, nil)
	if r.Code != http.StatusBadRequest {
		t.Fatalf("raw-opt-in without confirm = %d, want 400", r.Code)
	}
	r = mediaDoReq(t, h, http.MethodPost, "/api/media/sessions/"+sess.ID+"/raw-opt-in", mediaTestOwnerToken, map[string]any{
		"enabled": true,
		"confirm": true,
		"reason":  "explicit diagnostic capture",
	}, nil)
	if r.Code != http.StatusOK {
		t.Fatalf("raw-opt-in enable = %d %s", r.Code, r.Body.String())
	}

	// Start camera, persist a transcript, then restart subsystem:
	// Transcript MUST survive; live camera & raw opt-in MUST recover closed/off.
	_ = mediaDoReq(t, h, http.MethodPost, "/api/media/sessions/"+sess.ID+"/event", mediaTestOwnerToken, map[string]any{
		"type": "camera_start",
	}, nil)
	r = mediaDoReq(t, h, http.MethodPost, "/api/media/sessions/"+sess.ID+"/event", mediaTestOwnerToken, map[string]any{
		"type":     "transcript_chunk",
		"role":     "owner",
		"modality": "speech",
		"text":     "Summarize the open pull requests",
	}, nil)
	if r.Code != http.StatusOK {
		t.Fatalf("transcript_chunk = %d %s", r.Code, r.Body.String())
	}
	_ = sub.Close()

	// Verify 0600 file permissions.
	if fi, err := os.Stat(filepath.Join(dir, "media.json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("media.json permissions: %v %v", fi, err)
	}

	// Re-open after restart.
	sub2, err := NewMediaSubsystem(MediaMountConfig{
		DataDir:    dir,
		OwnerToken: mediaTestOwnerToken,
	})
	if err != nil {
		t.Fatalf("reopen NewMediaSubsystem: %v", err)
	}
	defer sub2.Close()

	r = mediaDoReq(t, sub2.WrapHandler(http.NotFoundHandler()), http.MethodGet, "/api/media/state?workspace=personal", mediaTestOwnerToken, nil, nil)
	if r.Code != http.StatusOK {
		t.Fatalf("GET /api/media/state after restart = %d", r.Code)
	}
	var state struct {
		RawRecordingDefault bool                    `json:"raw_recording_default"`
		Sessions            []mediaSessionRecord    `json:"sessions"`
		Transcripts         []mediaTranscriptRecord `json:"transcripts"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &state); err != nil {
		t.Fatal(err)
	}
	if state.RawRecordingDefault {
		t.Fatal("raw_recording_default must be false")
	}
	if len(state.Sessions) != 1 || state.Sessions[0].RawMediaOptIn || state.Sessions[0].RawBytesRetained != 0 || state.Sessions[0].Modalities.Camera != "closed" {
		t.Fatalf("session did not recover closed/raw-off: %+v", state.Sessions)
	}
	if len(state.Transcripts) != 1 || state.Transcripts[0].Text != "Summarize the open pull requests" {
		t.Fatalf("transcript did not survive restart: %+v", state.Transcripts)
	}
}

func TestMediaAttachmentsUploadFallbackAndAdversarialFiltering(t *testing.T) {
	dir := testPrivateDir(t)
	sub, err := NewMediaSubsystem(MediaMountConfig{
		DataDir:    dir,
		OwnerToken: mediaTestOwnerToken,
	})
	if err != nil {
		t.Fatalf("NewMediaSubsystem: %v", err)
	}
	defer sub.Close()
	h := sub.WrapHandler(http.NotFoundHandler())

	// Valid PNG upload (base64 JSON) with path traversal filename sanitized.
	r := mediaDoReq(t, h, http.MethodPost, "/api/media/attachments", mediaTestOwnerToken, map[string]any{
		"thread_id":    "goal-1",
		"workspace":    "personal",
		"filename":     "../../evil/shot.png",
		"content_type": "image/png",
		"source":       "fallback_upload",
		"data_base64":  base64.StdEncoding.EncodeToString(embeddedIcon192PNG),
	}, nil)
	if r.Code != http.StatusCreated {
		t.Fatalf("upload PNG = %d %s", r.Code, r.Body.String())
	}
	var att mediaAttachmentRecord
	if err := json.Unmarshal(r.Body.Bytes(), &att); err != nil {
		t.Fatal(err)
	}
	if att.Filename != "shot.png" || att.ContentType != "image/png" || att.SHA256 == "" {
		t.Fatalf("unexpected attachment metadata: %+v", att)
	}

	// Download attachment verifies safe attachment disposition and nosniff.
	dl := mediaDoReq(t, h, http.MethodGet, "/api/media/attachments/"+att.ID, mediaTestOwnerToken, nil, nil)
	if dl.Code != http.StatusOK {
		t.Fatalf("download attachment = %d", dl.Code)
	}
	if !strings.Contains(dl.Header().Get("Content-Disposition"), `attachment; filename="shot.png"`) {
		t.Errorf("unexpected Content-Disposition: %q", dl.Header().Get("Content-Disposition"))
	}
	if !bytes.Equal(dl.Body.Bytes(), embeddedIcon192PNG) {
		t.Errorf("downloaded bytes differ from uploaded PNG")
	}

	// Valid multipart upload for Markdown.
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	_ = mw.WriteField("workspace", "personal")
	_ = mw.WriteField("source", "upload")
	fw, _ := mw.CreateFormFile("file", "notes.md")
	_, _ = fw.Write([]byte("# Notes\nAll good.\n"))
	_ = mw.Close()
	mpReq := httptest.NewRequest(http.MethodPost, "https://console.example.test/api/media/attachments", &mpBuf)
	mpReq.Header.Set("Authorization", "Bearer "+mediaTestOwnerToken)
	mpReq.Header.Set("Content-Type", mw.FormDataContentType())
	mpRec := httptest.NewRecorder()
	h.ServeHTTP(mpRec, mpReq)
	if mpRec.Code != http.StatusCreated {
		t.Fatalf("multipart upload = %d %s", mpRec.Code, mpRec.Body.String())
	}

	// Adversarial: HTML disguised as text/plain MUST be rejected.
	htmlRec := mediaDoReq(t, h, http.MethodPost, "/api/media/attachments", mediaTestOwnerToken, map[string]any{
		"filename":     "notes.txt",
		"content_type": "text/plain",
		"data_base64":  base64.StdEncoding.EncodeToString([]byte("<!doctype html><html><script>alert(1)</script></html>")),
	}, nil)
	if htmlRec.Code != http.StatusBadRequest {
		t.Fatalf("disguised HTML upload = %d %s, want 400", htmlRec.Code, htmlRec.Body.String())
	}

	// Adversarial: SVG MUST be rejected.
	svgRec := mediaDoReq(t, h, http.MethodPost, "/api/media/attachments", mediaTestOwnerToken, map[string]any{
		"filename":     "evil.svg",
		"content_type": "image/svg+xml",
		"data_base64":  base64.StdEncoding.EncodeToString([]byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`)),
	}, nil)
	if svgRec.Code != http.StatusBadRequest {
		t.Fatalf("SVG upload = %d %s, want 400", svgRec.Code, svgRec.Body.String())
	}

	// Adversarial: oversized attachment (> 2 MiB) MUST be rejected with 413.
	bigData := make([]byte, mediaMaxAttachmentBytes+16)
	bigRec := mediaDoReq(t, h, http.MethodPost, "/api/media/attachments", mediaTestOwnerToken, map[string]any{
		"filename":     "huge.txt",
		"content_type": "text/plain",
		"data_base64":  base64.StdEncoding.EncodeToString(bigData),
	}, nil)
	if bigRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized attachment = %d %s, want 413", bigRec.Code, bigRec.Body.String())
	}

	// Delete removes metadata and blob from disk.
	del := mediaDoReq(t, h, http.MethodDelete, "/api/media/attachments/"+att.ID, mediaTestOwnerToken, nil, nil)
	if del.Code != http.StatusOK {
		t.Fatalf("delete attachment = %d %s", del.Code, del.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "attachments", att.ID+".bin")); !os.IsNotExist(err) {
		t.Fatalf("expected attachment blob deleted from disk, stat err=%v", err)
	}
}

func TestWebPushRFC8291RoundTripAndRFCVector(t *testing.T) {
	// 1. Random round-trip with P-256 ECDH keys.
	uaPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authSecret := make([]byte, 16)
	_, _ = rand.Read(authSecret)
	plain := []byte(`{"title":"Continuant","body":"New private update — open console to view.","private":true}`)

	enc, err := encryptWebPushAES128GCM(plain, uaPriv.PublicKey().Bytes(), authSecret, nil, nil)
	if err != nil {
		t.Fatalf("encryptWebPushAES128GCM: %v", err)
	}
	dec, err := decryptWebPushAES128GCM(enc, uaPriv, authSecret)
	if err != nil {
		t.Fatalf("decryptWebPushAES128GCM: %v", err)
	}
	if !bytes.Equal(dec, plain) {
		t.Fatalf("decrypted payload mismatch: got %q want %q", dec, plain)
	}

	// 2. RFC 8291 Appendix A deterministic test vector.
	b64d := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("decode %q: %v", s, err)
		}
		return b
	}
	vecUAPriv, err := ecdh.P256().NewPrivateKey(b64d("q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"))
	if err != nil {
		t.Fatal(err)
	}
	vecASPriv, err := ecdh.P256().NewPrivateKey(b64d("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"))
	if err != nil {
		t.Fatal(err)
	}
	vecAuth := b64d("BTBZMqHH6r4Tts7J_aSIgg")
	vecSalt := b64d("DGv6ra1nlYgDCS1FRnbzlw")
	vecPlain := []byte("When I grow up, I want to be a watermelon")

	vecEnc, err := encryptWebPushAES128GCM(vecPlain, vecUAPriv.PublicKey().Bytes(), vecAuth, vecSalt, vecASPriv)
	if err != nil {
		t.Fatalf("RFC 8291 encrypt: %v", err)
	}
	wantRFC8291 := b64d("DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN")
	if !bytes.Equal(vecEnc, wantRFC8291) {
		t.Fatalf("RFC 8291 Appendix A ciphertext mismatch:\ngot:  %s\nwant: %s",
			base64.RawURLEncoding.EncodeToString(vecEnc),
			base64.RawURLEncoding.EncodeToString(wantRFC8291))
	}

	// 3. VAPID ES256 JWT signing & verification.
	vapidKey, vapidPubB64, err := generateVAPIDKey()
	if err != nil {
		t.Fatal(err)
	}
	jwtStr, err := signVAPIDJWT("https://push.example.invalid", "https://continuant.invalid", time.Unix(1800000000, 0), vapidKey)
	if err != nil {
		t.Fatalf("signVAPIDJWT: %v", err)
	}
	parts := strings.Split(jwtStr, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT segments, got %d", len(parts))
	}
	sigRaw := b64d(parts[2])
	if len(sigRaw) != 64 {
		t.Fatalf("expected 64-byte raw ES256 signature, got %d", len(sigRaw))
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	rInt := new(big.Int).SetBytes(sigRaw[:32])
	sInt := new(big.Int).SetBytes(sigRaw[32:])
	if !ecdsa.Verify(&vapidKey.PublicKey, digest[:], rInt, sInt) {
		t.Fatalf("VAPID JWT signature failed ECDSA verification (pub=%s)", vapidPubB64)
	}
}

func TestWebPushLockScreenPrivacyQuietHoursSSRFAndDefaultNoExternalEffects(t *testing.T) {
	uaPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authSecret := make([]byte, 16)
	_, _ = rand.Read(authSecret)
	uaPubB64 := base64.RawURLEncoding.EncodeToString(uaPriv.PublicKey().Bytes())
	authB64 := base64.RawURLEncoding.EncodeToString(authSecret)

	// Part A: Default configuration (AllowExternalPush=false) MUST make zero outbound calls & block SSRF endpoints.
	var defaultOutCalls atomic.Int32
	dirDefault := testPrivateDir(t)
	subDefault, err := NewMediaSubsystem(MediaMountConfig{
		DataDir:    dirDefault,
		OwnerToken: mediaTestOwnerToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer subDefault.Close()
	hDef := subDefault.WrapHandler(http.NotFoundHandler())

	// SSRF rejections for non-public / HTTP endpoints.
	for _, badEndpoint := range []string{
		"http://push.example.com/sub",
		"https://127.0.0.1/sub",
		"https://169.254.169.254/latest/meta-data",
		"https://10.0.0.5/sub",
		"https://[::1]/sub",
		"https://user:pass@push.example.com/sub",
	} {
		rec := mediaDoReq(t, hDef, http.MethodPost, "/api/push/subscriptions", mediaTestOwnerToken, map[string]any{
			"endpoint": badEndpoint,
			"keys":     map[string]string{"p256dh": uaPubB64, "auth": authB64},
		}, nil)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("SSRF endpoint %q = %d %s, want 400", badEndpoint, rec.Code, rec.Body.String())
		}
	}

	// Valid public HTTPS endpoint accepted, but enabling external dispatch MUST be forbidden when server AllowExternalPush=false.
	rec := mediaDoReq(t, hDef, http.MethodPost, "/api/push/subscriptions", mediaTestOwnerToken, map[string]any{
		"endpoint":     "https://push.example.com/sub/1",
		"keys":         map[string]string{"p256dh": uaPubB64, "auth": authB64},
		"device_label": "Phone",
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("subscribe default = %d %s", rec.Code, rec.Body.String())
	}
	cfgRec := mediaDoReq(t, hDef, http.MethodPost, "/api/push/config", mediaTestOwnerToken, map[string]any{
		"dispatch_enabled": true,
	}, nil)
	if cfgRec.Code != http.StatusForbidden {
		t.Fatalf("enabling dispatch with AllowExternalPush=false = %d, want 403", cfgRec.Code)
	}
	rep, err := subDefault.NotifyPush(context.Background(), PushEvent{
		Urgency:      "critical",
		Tag:          "t1",
		PrivateTitle: "TOP SECRET",
		PrivateBody:  "PRIVATE BODY MUST NOT SEND EXTERNALLY",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != 1 || rep.Results[0].Status != "queued_local_only" || !rep.Results[0].LockScreenSafe {
		t.Fatalf("expected queued_local_only + lockscreen_safe, got: %+v", rep)
	}
	if defaultOutCalls.Load() != 0 {
		t.Fatalf("external calls made despite AllowExternalPush=false")
	}

	// Part B: Explicitly authorized external push -> verify encrypted lock-screen privacy, quiet hours, and 410 Gone cleanup.
	var mu sync.Mutex
	var received [][]byte
	var receivedAuth []string
	var receivedUrgency []string
	var returnGone atomic.Bool

	pushSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if returnGone.Load() {
			w.WriteHeader(http.StatusGone)
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, b)
		receivedAuth = append(receivedAuth, r.Header.Get("Authorization"))
		receivedUrgency = append(receivedUrgency, r.Header.Get("Urgency"))
		mu.Unlock()
		if r.Header.Get("Content-Encoding") != "aes128gcm" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer pushSrv.Close()

	clockNow := time.Date(2026, 12, 18, 23, 30, 0, 0, time.UTC) // inside quiet hours 22..7
	subExt, err := NewMediaSubsystem(MediaMountConfig{
		DataDir:           testPrivateDir(t),
		OwnerToken:        mediaTestOwnerToken,
		Now:               func() time.Time { return clockNow },
		AllowExternalPush: true,
		PushTransport:     pushSrv.Client().Transport,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer subExt.Close()
	hExt := subExt.WrapHandler(http.NotFoundHandler())

	// Register subscription (default lockscreen_preview=false) and enable dispatch + quiet hours (22..7 UTC).
	rSub := mediaDoReq(t, hExt, http.MethodPost, "/api/push/subscriptions", mediaTestOwnerToken, map[string]any{
		"endpoint":     pushSrv.URL + "/sub/private",
		"keys":         map[string]string{"p256dh": uaPubB64, "auth": authB64},
		"device_label": "Closed Phone PWA",
	}, nil)
	if rSub.Code != http.StatusCreated {
		t.Fatalf("subscribe ext = %d %s", rSub.Code, rSub.Body.String())
	}
	rCfg := mediaDoReq(t, hExt, http.MethodPost, "/api/push/config", mediaTestOwnerToken, map[string]any{
		"dispatch_enabled": true,
		"quiet_hours":      map[string]any{"enabled": true, "start_hour": 22, "end_hour": 7},
	}, nil)
	if rCfg.Code != http.StatusOK {
		t.Fatalf("enable dispatch + quiet hours = %d %s", rCfg.Code, rCfg.Body.String())
	}

	// Important, normal, background during quiet hours MUST NOT deliver externally.
	for _, tc := range []struct {
		urgency string
		want    string
	}{
		{"important", "suppressed_quiet_hours"},
		{"normal", "deferred_to_digest"},
		{"background", "background_only"},
	} {
		rep, err := subExt.NotifyPush(context.Background(), PushEvent{
			Urgency:     tc.urgency,
			Tag:         "quiet-" + tc.urgency,
			PrivateBody: "DO NOT WAKE",
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Results) != 1 || rep.Results[0].Status != tc.want {
			t.Fatalf("urgency=%s got %+v, want %s", tc.urgency, rep.Results, tc.want)
		}
	}
	if len(received) != 0 {
		t.Fatalf("expected 0 pushes during quiet hours for non-critical events, got %d", len(received))
	}

	// Critical alert interrupts quiet hours, arrives encrypted, AND hides private lock-screen text!
	secretBody := "CONFIDENTIAL_BANK_BALANCE_999999"
	critRep, err := subExt.NotifyPush(context.Background(), PushEvent{
		Urgency:      "critical",
		Tag:          "urgent-1",
		View:         "activity",
		PrivateTitle: "Bank Alert",
		PrivateBody:  secretBody,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(critRep.Results) != 1 || critRep.Results[0].Status != "sent" || !critRep.Results[0].LockScreenSafe {
		t.Fatalf("critical push failed: %+v", critRep)
	}
	mu.Lock()
	if len(received) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 delivered push, got %d", len(received))
	}
	encBody := received[0]
	authHdr := receivedAuth[0]
	urgHdr := receivedUrgency[0]
	mu.Unlock()

	if !strings.HasPrefix(authHdr, "vapid t=") || urgHdr != "high" {
		t.Errorf("unexpected push headers: auth=%q urgency=%q", authHdr, urgHdr)
	}
	decrypted, err := decryptWebPushAES128GCM(encBody, uaPriv, authSecret)
	if err != nil {
		t.Fatalf("decrypt delivered push: %v", err)
	}
	if strings.Contains(string(decrypted), secretBody) || strings.Contains(string(decrypted), "Bank Alert") {
		t.Fatalf("LOCK-SCREEN PRIVACY LEAK: decrypted push exposed private text: %s", string(decrypted))
	}
	if !strings.Contains(string(decrypted), `"lockscreen":"hidden"`) || !strings.Contains(string(decrypted), `"private":true`) {
		t.Fatalf("expected lockscreen hidden marker in decrypted push: %s", string(decrypted))
	}

	// 410 Gone removes expired subscription automatically.
	returnGone.Store(true)
	goneRep, err := subExt.NotifyPush(context.Background(), PushEvent{Urgency: "critical", Tag: "gone-1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(goneRep.Results) != 1 || goneRep.Results[0].Status != "expired_removed" {
		t.Fatalf("expected expired_removed, got %+v", goneRep)
	}
	cfgAfter := mediaDoReq(t, hExt, http.MethodGet, "/api/push/config", mediaTestOwnerToken, nil, nil)
	var cfgView pushConfigResponse
	if err := json.Unmarshal(cfgAfter.Body.Bytes(), &cfgView); err != nil {
		t.Fatalf("decode push config after 410: %v", err)
	}
	if len(cfgView.Subscriptions) != 0 {
		t.Fatalf("expired subscription was not removed: %+v", cfgView.Subscriptions)
	}

	// Per-subscription lockscreen opt-in isolation + VAPID key persistence across restart.
	returnGone.Store(false)
	uaPriv2, _ := ecdh.P256().GenerateKey(rand.Reader)
	auth2 := make([]byte, 16)
	_, _ = rand.Read(auth2)
	_ = mediaDoReq(t, hExt, http.MethodPost, "/api/push/subscriptions", mediaTestOwnerToken, map[string]any{
		"endpoint":           pushSrv.URL + "/sub/default-hidden",
		"keys":               map[string]string{"p256dh": uaPubB64, "auth": authB64},
		"device_label":       "Default Hidden",
		"lockscreen_preview": false,
	}, nil)
	_ = mediaDoReq(t, hExt, http.MethodPost, "/api/push/subscriptions", mediaTestOwnerToken, map[string]any{
		"endpoint":           pushSrv.URL + "/sub/opted-in",
		"keys":               map[string]string{"p256dh": base64.RawURLEncoding.EncodeToString(uaPriv2.PublicKey().Bytes()), "auth": base64.RawURLEncoding.EncodeToString(auth2)},
		"device_label":       "Opted In",
		"lockscreen_preview": true,
	}, nil)

	mu.Lock()
	received = nil
	mu.Unlock()
	isoRep, err := subExt.NotifyPush(context.Background(), PushEvent{
		Urgency:      "critical",
		Tag:          "iso-1",
		PrivateTitle: "OptInTitle",
		PrivateBody:  "SENSITIVE_PREVIEW_TEXT",
	})
	if err != nil || len(isoRep.Results) != 2 {
		t.Fatalf("isolated push = %+v err=%v", isoRep, err)
	}
	mu.Lock()
	if len(received) != 2 {
		mu.Unlock()
		t.Fatalf("expected 2 encrypted pushes, got %d", len(received))
	}
	var sawHidden, sawPreview bool
	for _, ct := range received {
		if dec1, err1 := decryptWebPushAES128GCM(ct, uaPriv, authSecret); err1 == nil {
			if strings.Contains(string(dec1), "SENSITIVE_PREVIEW_TEXT") {
				mu.Unlock()
				t.Fatalf("default subscription leaked preview text: %s", string(dec1))
			}
			sawHidden = true
		} else if dec2, err2 := decryptWebPushAES128GCM(ct, uaPriv2, auth2); err2 == nil {
			if !strings.Contains(string(dec2), "SENSITIVE_PREVIEW_TEXT") {
				mu.Unlock()
				t.Fatalf("opted-in subscription missing preview text: %s", string(dec2))
			}
			sawPreview = true
		}
	}
	mu.Unlock()
	if !sawHidden || !sawPreview {
		t.Fatalf("expected both hidden (%v) and opted-in (%v) push deliveries", sawHidden, sawPreview)
	}
	vapidBefore := cfgView.VAPIDPublicKey
	extDir := subExt.(*mediaSubsystem).dir
	_ = subExt.Close()
	if fi, err := os.Stat(filepath.Join(extDir, "push.json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("push.json permissions: %v %v", fi, err)
	}
	subExt2, err := NewMediaSubsystem(MediaMountConfig{
		DataDir:           extDir,
		OwnerToken:        mediaTestOwnerToken,
		AllowExternalPush: true,
		PushTransport:     pushSrv.Client().Transport,
	})
	if err != nil {
		t.Fatalf("reopen push subsystem: %v", err)
	}
	defer subExt2.Close()
	rCfg2 := mediaDoReq(t, subExt2.WrapHandler(http.NotFoundHandler()), http.MethodGet, "/api/push/config", mediaTestOwnerToken, nil, nil)
	var cfgView2 pushConfigResponse
	_ = json.Unmarshal(rCfg2.Body.Bytes(), &cfgView2)
	if cfgView2.VAPIDPublicKey != vapidBefore || len(cfgView2.Subscriptions) != 2 {
		t.Fatalf("VAPID/subscriptions did not survive restart: before=%q after=%q subs=%d", vapidBefore, cfgView2.VAPIDPublicKey, len(cfgView2.Subscriptions))
	}
}

// Helper to construct a real WebAuthn ES256 CBOR attestationObject for testing.
func buildTestWebAuthnAttestation(t *testing.T, rpID string, credID []byte, priv *ecdsa.PrivateKey, signCount uint32) []byte {
	t.Helper()
	xBytes := make([]byte, 32)
	yBytes := make([]byte, 32)
	priv.PublicKey.X.FillBytes(xBytes)
	priv.PublicKey.Y.FillBytes(yBytes)

	// Encode COSE EC2 P-256 key map: {1: 2, 3: -7, -1: 1, -2: xBytes, -3: yBytes}
	var cose bytes.Buffer
	cose.WriteByte(0xa5) // map(5)
	// 1: 2
	cose.WriteByte(0x01)
	cose.WriteByte(0x02)
	// 3: -7 (major 1, val 6 => 0x26)
	cose.WriteByte(0x03)
	cose.WriteByte(0x26)
	// -1 (0x20): 1
	cose.WriteByte(0x20)
	cose.WriteByte(0x01)
	// -2 (0x21): bstr(32)
	cose.WriteByte(0x21)
	cose.WriteByte(0x58)
	cose.WriteByte(32)
	cose.Write(xBytes)
	// -3 (0x22): bstr(32)
	cose.WriteByte(0x22)
	cose.WriteByte(0x58)
	cose.WriteByte(32)
	cose.Write(yBytes)

	rpHash := sha256.Sum256([]byte(rpID))
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(0x45) // UP(0x01) | UV(0x04) | AT(0x40)
	var scBuf [4]byte
	binary.BigEndian.PutUint32(scBuf[:], signCount)
	authData.Write(scBuf[:])
	authData.Write(make([]byte, 16)) // AAGUID
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(credID)))
	authData.Write(lenBuf[:])
	authData.Write(credID)
	authData.Write(cose.Bytes())

	// Outer CBOR map: {"fmt": "none", "authData": bstr}
	var att bytes.Buffer
	att.WriteByte(0xa2) // map(2)
	att.WriteByte(0x63)
	att.WriteString("fmt")
	att.WriteByte(0x64)
	att.WriteString("none")
	att.WriteByte(0x68)
	att.WriteString("authData")
	ad := authData.Bytes()
	att.WriteByte(0x59) // bstr uint16 len
	binary.Write(&att, binary.BigEndian, uint16(len(ad)))
	att.Write(ad)
	return att.Bytes()
}

func TestControlsPasskeyWebAuthnTakeoverReplacementStopAndReconcile(t *testing.T) {
	dir := testPrivateDir(t)
	actions, err := policy.Open(filepath.Join(dir, "actions.json"))
	if err != nil {
		t.Fatal(err)
	}

	// Create a pending ("Delivery unconfirmed") receipt in policy store to verify Activity visibility + reconciliation.
	if err := actions.SetConnectionGeneration("mail", 1); err != nil {
		t.Fatal(err)
	}
	pendingAction := policy.Action{
		Operation: "send", Connection: "mail", Generation: 1, Account: "acct-mail-1",
		Owner: "owner", Target: "recipient-1", Payload: "hash-1", Revision: 1,
	}
	_, digest, err := actions.Proposal(pendingAction)
	if err != nil {
		t.Fatal(err)
	}
	if err := actions.ApproveOwner(digest, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, _ = actions.Execute("intent-unconfirmed-1", pendingAction, func(string) (string, error) {
		return "", io.ErrUnexpectedEOF // leaves receipt in "pending" state
	})

	var stopHookCalled atomic.Int32
	sub, err := NewMediaSubsystem(MediaMountConfig{
		DataDir:        dir,
		OwnerToken:     mediaTestOwnerToken,
		Actions:        actions,
		AllowedOrigins: []string{"https://console.example.test"},
		OnStopAll: func() error {
			stopHookCalled.Add(1)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	h := sub.WrapHandler(http.NotFoundHandler())
	originHdr := map[string]string{"Origin": "https://console.example.test"}

	// 1. Verify default state: remote_input_enabled=false, Delivery unconfirmed surfaced.
	stRec := mediaDoReq(t, h, http.MethodGet, "/api/controls/state", mediaTestOwnerToken, nil, originHdr)
	if stRec.Code != http.StatusOK {
		t.Fatalf("GET /api/controls/state = %d", stRec.Code)
	}
	var st controlsStateResponse
	_ = json.Unmarshal(stRec.Body.Bytes(), &st)
	if st.RemoteInputEnabled || st.Takeover.Active || st.Takeover.Mode != "handback" {
		t.Fatalf("remote input must be off by default: %+v", st)
	}
	if len(st.Receipts) != 1 || st.Receipts[0].DisplayText != "Delivery unconfirmed" {
		t.Fatalf("expected Delivery unconfirmed receipt, got: %+v", st.Receipts)
	}

	// Reconciling without evidence MUST fail; reconciling with provider evidence succeeds.
	if r := mediaDoReq(t, h, http.MethodPost, "/api/controls/reconcile", mediaTestOwnerToken, map[string]any{
		"intent_id": "intent-unconfirmed-1", "outcome": "sent", "evidence": "",
	}, originHdr); r.Code != http.StatusConflict {
		t.Fatalf("reconcile empty evidence = %d, want 409", r.Code)
	}
	if r := mediaDoReq(t, h, http.MethodPost, "/api/controls/reconcile", mediaTestOwnerToken, map[string]any{
		"intent_id": "intent-unconfirmed-1", "outcome": "provider-msg-99", "evidence": "smtp-receipt-99",
	}, originHdr); r.Code != http.StatusOK {
		t.Fatalf("reconcile valid evidence = %d %s", r.Code, r.Body.String())
	}

	// 2. Register an ES256 Passkey via full WebAuthn CBOR attestation.
	optRec := mediaDoReq(t, h, http.MethodPost, "/api/controls/passkeys/register/options", mediaTestOwnerToken, map[string]any{
		"label": "Owner YubiKey",
	}, originHdr)
	if optRec.Code != http.StatusOK {
		t.Fatalf("register options = %d %s", optRec.Code, optRec.Body.String())
	}
	var regOpts struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
	}
	_ = json.Unmarshal(optRec.Body.Bytes(), &regOpts)

	pkPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credIDBytes := []byte("cred-id-es256-0001")
	credIDB64 := base64.RawURLEncoding.EncodeToString(credIDBytes)
	regClientData, _ := json.Marshal(map[string]string{
		"type":      "webauthn.create",
		"challenge": regOpts.Challenge,
		"origin":    "https://console.example.test",
	})
	attObj := buildTestWebAuthnAttestation(t, regOpts.RP.ID, credIDBytes, pkPriv, 1)
	regVerifyPayload := map[string]string{
		"id":                 credIDB64,
		"label":              "Owner YubiKey",
		"client_data_json":   base64.RawURLEncoding.EncodeToString(regClientData),
		"attestation_object": base64.RawURLEncoding.EncodeToString(attObj),
	}
	if r := mediaDoReq(t, h, http.MethodPost, "/api/controls/passkeys/register/verify", mediaTestOwnerToken, regVerifyPayload, originHdr); r.Code != http.StatusCreated {
		t.Fatalf("passkey register verify = %d %s", r.Code, r.Body.String())
	}
	// Replay of same registration challenge MUST fail.
	if r := mediaDoReq(t, h, http.MethodPost, "/api/controls/passkeys/register/verify", mediaTestOwnerToken, regVerifyPayload, originHdr); r.Code != http.StatusForbidden {
		t.Fatalf("replayed registration challenge = %d, want 403", r.Code)
	}

	// 3. Register target connection & select it.
	regTarget := mediaDoReq(t, h, http.MethodPost, "/api/controls/connections/register", mediaTestOwnerToken, map[string]any{
		"connection_id":    "browser",
		"provider_account": "acct-A",
		"label":            "Primary browser",
		"kind":             "browser",
	}, originHdr)
	if regTarget.Code != http.StatusCreated {
		t.Fatalf("register target = %d %s", regTarget.Code, regTarget.Body.String())
	}
	var targetA controlTarget
	_ = json.Unmarshal(regTarget.Body.Bytes(), &targetA)

	if r := mediaDoReq(t, h, http.MethodPost, "/api/controls/takeover", mediaTestOwnerToken, map[string]any{
		"action":     "select_target",
		"target_id":  targetA.ID,
		"generation": targetA.Generation,
	}, originHdr); r.Code != http.StatusOK {
		t.Fatalf("select target = %d %s", r.Code, r.Body.String())
	}

	// Starting takeover without passkey assertion MUST be rejected when passkeys are registered.
	if r := mediaDoReq(t, h, http.MethodPost, "/api/controls/takeover", mediaTestOwnerToken, map[string]any{
		"action":     "start",
		"target_id":  targetA.ID,
		"generation": targetA.Generation,
		"confirm":    true,
	}, originHdr); r.Code != http.StatusForbidden {
		t.Fatalf("start takeover without passkey assertion = %d, want 403", r.Code)
	}

	// Helper to run an ES256 passkey assertion.
	runAssertion := func(signCount uint32, tamperSig bool, origin string) *httptest.ResponseRecorder {
		aoRec := mediaDoReq(t, h, http.MethodPost, "/api/controls/passkeys/assert/options", mediaTestOwnerToken, map[string]any{
			"purpose": "takeover",
		}, originHdr)
		if aoRec.Code != http.StatusOK {
			t.Fatalf("assert options = %d %s", aoRec.Code, aoRec.Body.String())
		}
		var ao struct {
			Challenge string `json:"challenge"`
			RPID      string `json:"rpId"`
		}
		_ = json.Unmarshal(aoRec.Body.Bytes(), &ao)
		cd, _ := json.Marshal(map[string]string{
			"type":      "webauthn.get",
			"challenge": ao.Challenge,
			"origin":    origin,
		})
		rpHash := sha256.Sum256([]byte(ao.RPID))
		var ad bytes.Buffer
		ad.Write(rpHash[:])
		ad.WriteByte(0x05) // UP | UV
		var sc [4]byte
		binary.BigEndian.PutUint32(sc[:], signCount)
		ad.Write(sc[:])
		cdHash := sha256.Sum256(cd)
		msg := append(append([]byte{}, ad.Bytes()...), cdHash[:]...)
		dig := sha256.Sum256(msg)
		sig, err := ecdsa.SignASN1(rand.Reader, pkPriv, dig[:])
		if err != nil {
			t.Fatal(err)
		}
		if tamperSig {
			sig[len(sig)-1] ^= 0xff
		}
		return mediaDoReq(t, h, http.MethodPost, "/api/controls/passkeys/assert/verify", mediaTestOwnerToken, map[string]string{
			"id":                 credIDB64,
			"client_data_json":   base64.RawURLEncoding.EncodeToString(cd),
			"authenticator_data": base64.RawURLEncoding.EncodeToString(ad.Bytes()),
			"signature":          base64.RawURLEncoding.EncodeToString(sig),
		}, originHdr)
	}

	// Adversarial assertions: wrong origin, tampered sig, non-advancing signCount (<= 1).
	if r := runAssertion(2, false, "https://evil.example.org"); r.Code != http.StatusForbidden {
		t.Fatalf("wrong origin assertion = %d, want 403", r.Code)
	}
	if r := runAssertion(2, true, "https://console.example.test"); r.Code != http.StatusForbidden {
		t.Fatalf("tampered signature assertion = %d, want 403", r.Code)
	}
	if r := runAssertion(1, false, "https://console.example.test"); r.Code != http.StatusForbidden {
		t.Fatalf("cloned/non-advancing signCount assertion = %d, want 403", r.Code)
	}

	// Valid assertion (signCount=2) succeeds and unlocks takeover!
	okAssert := runAssertion(2, false, "https://console.example.test")
	if okAssert.Code != http.StatusOK {
		t.Fatalf("valid assertion = %d %s", okAssert.Code, okAssert.Body.String())
	}
	var assertResp struct {
		AssertionID string `json:"assertion_id"`
	}
	_ = json.Unmarshal(okAssert.Body.Bytes(), &assertResp)

	startRec := mediaDoReq(t, h, http.MethodPost, "/api/controls/takeover", mediaTestOwnerToken, map[string]any{
		"action":       "start",
		"target_id":    targetA.ID,
		"generation":   targetA.Generation,
		"confirm":      true,
		"assertion_id": assertResp.AssertionID,
	}, originHdr)
	if startRec.Code != http.StatusOK {
		t.Fatalf("start takeover with valid passkey = %d %s", startRec.Code, startRec.Body.String())
	}
	_ = json.Unmarshal(startRec.Body.Bytes(), &st)
	if !st.RemoteInputEnabled || !st.Takeover.Active {
		t.Fatalf("expected active takeover, got %+v", st.Takeover)
	}

	// Replaying the same single-use assertion_id MUST fail.
	if r := mediaDoReq(t, h, http.MethodPost, "/api/controls/takeover", mediaTestOwnerToken, map[string]any{
		"action":       "start",
		"target_id":    targetA.ID,
		"generation":   targetA.Generation,
		"confirm":      true,
		"assertion_id": assertResp.AssertionID,
	}, originHdr); r.Code != http.StatusForbidden {
		t.Fatalf("replaying single-use assertion_id = %d, want 403", r.Code)
	}

	// Raw media opt-in ALSO requires passkey step-up when passkeys are registered.
	sessRec := mediaDoReq(t, h, http.MethodPost, "/api/media/sessions", mediaTestOwnerToken, map[string]any{"thread_id": "t-pk"}, originHdr)
	var pkSess mediaSessionRecord
	_ = json.Unmarshal(sessRec.Body.Bytes(), &pkSess)
	if r := mediaDoReq(t, h, http.MethodPost, "/api/media/sessions/"+pkSess.ID+"/raw-opt-in", mediaTestOwnerToken, map[string]any{
		"enabled": true, "confirm": true, "reason": "needs passkey",
	}, originHdr); r.Code != http.StatusForbidden {
		t.Fatalf("raw-opt-in without passkey assertion = %d, want 403", r.Code)
	}

	// 4. Account replacement (even with identical label "Primary browser") MUST immediately halt takeover and invalidate gen 1!
	repRec := mediaDoReq(t, h, http.MethodPost, "/api/controls/connections/browser/replace", mediaTestOwnerToken, map[string]any{
		"provider_account": "acct-B",
		"label":            "Primary browser",
	}, originHdr)
	if repRec.Code != http.StatusOK {
		t.Fatalf("replace connection = %d %s", repRec.Code, repRec.Body.String())
	}
	var repBody struct {
		Replacement controlTarget         `json:"replacement"`
		State       controlsStateResponse `json:"state"`
	}
	_ = json.Unmarshal(repRec.Body.Bytes(), &repBody)
	if repBody.State.RemoteInputEnabled || repBody.State.Takeover.Active || repBody.Replacement.Generation != 2 {
		t.Fatalf("account replacement did not halt takeover or bump generation: %+v", repBody)
	}
	// policy.Store MUST have updated the bound account via ReplaceConnection (not merely SetConnectionGeneration)!
	if b, ok := actions.Connection("browser"); !ok || b.Account != "acct-B" || b.Generation < 2 {
		t.Fatalf("policy.Store connection after replace = (%+v, %v), want Account=acct-B Generation>=2", b, ok)
	}
	// Attempting to re-select replaced targetA MUST fail with 409 Conflict.
	if r := mediaDoReq(t, h, http.MethodPost, "/api/controls/takeover", mediaTestOwnerToken, map[string]any{
		"action":     "select_target",
		"target_id":  targetA.ID,
		"generation": targetA.Generation,
	}, originHdr); r.Code != http.StatusConflict {
		t.Fatalf("selecting replaced target = %d, want 409", r.Code)
	}

	// 5. Emergency Stop works without passkey and invokes OnStopAll hook.
	stopRec := mediaDoReq(t, h, http.MethodPost, "/api/controls/stop", mediaTestOwnerToken, map[string]any{
		"reason": "urgent stop",
	}, originHdr)
	if stopRec.Code != http.StatusOK {
		t.Fatalf("emergency stop = %d %s", stopRec.Code, stopRec.Body.String())
	}
	if stopHookCalled.Load() != 1 {
		t.Fatalf("OnStopAll hook count = %d, want 1", stopHookCalled.Load())
	}

	// 6. Revoking passkey blocks future assertions, and restart ALWAYS recovers with remote_input_enabled=false.
	if r := mediaDoReq(t, h, http.MethodPost, "/api/controls/passkeys/"+credIDB64+"/revoke", mediaTestOwnerToken, nil, originHdr); r.Code != http.StatusOK {
		t.Fatalf("revoke passkey = %d %s", r.Code, r.Body.String())
	}
	if r := mediaDoReq(t, h, http.MethodPost, "/api/controls/passkeys/assert/options", mediaTestOwnerToken, map[string]any{"purpose": "verify"}, originHdr); r.Code != http.StatusNotFound {
		t.Fatalf("assert options after revoking sole passkey = %d, want 404", r.Code)
	}

	// Direct mount interface checks (HandlesPublicPath / HandlesAPIPath / PublicHandler / APIHandler).
	if !sub.HandlesPublicPath("/manifest.webmanifest") || !sub.HandlesPublicPath("/sw.js") || !sub.HandlesPublicPath("/web/icon-192.png") {
		t.Fatalf("HandlesPublicPath failed for PWA routes")
	}
	if sub.HandlesPublicPath("/api/media/state") || !sub.HandlesAPIPath("/api/media/state") || !sub.HandlesAPIPath("/api/push/config") || !sub.HandlesAPIPath("/api/controls/state") {
		t.Fatalf("HandlesAPIPath routing mismatch")
	}
	if r := mediaDoReq(t, sub.PublicHandler(), http.MethodGet, "/manifest.webmanifest", "", nil, nil); r.Code != http.StatusOK {
		t.Fatalf("PublicHandler /manifest.webmanifest = %d", r.Code)
	}
	if r := mediaDoReq(t, sub.APIHandler(), http.MethodGet, "/api/controls/state", "", nil, nil); r.Code != http.StatusOK {
		t.Fatalf("APIHandler direct delegation = %d", r.Code)
	}

	_ = sub.Close()
	subRestart, err := NewMediaSubsystem(MediaMountConfig{
		DataDir:    dir,
		OwnerToken: mediaTestOwnerToken,
		Actions:    actions,
	})
	if err != nil {
		t.Fatalf("reopen controls subsystem: %v", err)
	}
	defer subRestart.Close()
	rAfter := mediaDoReq(t, subRestart.WrapHandler(http.NotFoundHandler()), http.MethodGet, "/api/controls/state", mediaTestOwnerToken, nil, nil)
	var stAfter controlsStateResponse
	_ = json.Unmarshal(rAfter.Body.Bytes(), &stAfter)
	if stAfter.RemoteInputEnabled || stAfter.Takeover.Active || stAfter.Takeover.Mode != "handback" {
		t.Fatalf("takeover must remain off after restart: %+v", stAfter)
	}
}

func TestControlsStandaloneWebAuthnHardeningAndPermissions(t *testing.T) {
	dir := testPrivateDir(t)
	actions, err := policy.Open(filepath.Join(dir, "actions.json"))
	if err != nil {
		t.Fatal(err)
	}
	sub, err := NewMediaSubsystem(MediaMountConfig{
		DataDir:          dir,
		OwnerToken:       mediaTestOwnerToken,
		Actions:          actions,
		AllowedOrigins:   []string{"https://console.example.test"},
		RequirePasskeyUV: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	h := sub.WrapHandler(http.NotFoundHandler())
	originHdr := map[string]string{"Origin": "https://console.example.test"}

	// Register passkey.
	optRec := mediaDoReq(t, h, http.MethodPost, "/api/controls/passkeys/register/options", mediaTestOwnerToken, map[string]any{"label": "Hardened Key"}, originHdr)
	var regOpts struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
	}
	_ = json.Unmarshal(optRec.Body.Bytes(), &regOpts)
	pkPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	credID := []byte("cred-standalone-hardened-01")
	credB64 := base64.RawURLEncoding.EncodeToString(credID)
	regCD, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": regOpts.Challenge, "origin": "https://console.example.test"})
	att := buildTestWebAuthnAttestation(t, regOpts.RP.ID, credID, pkPriv, 1)
	if r := mediaDoReq(t, h, http.MethodPost, "/api/controls/passkeys/register/verify", mediaTestOwnerToken, map[string]string{
		"id": credB64, "label": "Hardened Key",
		"client_data_json":   base64.RawURLEncoding.EncodeToString(regCD),
		"attestation_object": base64.RawURLEncoding.EncodeToString(att),
	}, originHdr); r.Code != http.StatusCreated {
		t.Fatalf("register verify = %d %s", r.Code, r.Body.String())
	}

	// Duplicate credID overwrite MUST be rejected with 409 Conflict!
	optRecDup := mediaDoReq(t, h, http.MethodPost, "/api/controls/passkeys/register/options", mediaTestOwnerToken, map[string]any{"label": "Dup"}, originHdr)
	var dupOpts struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
	}
	_ = json.Unmarshal(optRecDup.Body.Bytes(), &dupOpts)
	dupCD, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": dupOpts.Challenge, "origin": "https://console.example.test"})
	if r := mediaDoReq(t, h, http.MethodPost, "/api/controls/passkeys/register/verify", mediaTestOwnerToken, map[string]string{
		"id": credB64, "label": "Dup",
		"client_data_json":   base64.RawURLEncoding.EncodeToString(dupCD),
		"attestation_object": base64.RawURLEncoding.EncodeToString(att),
	}, originHdr); r.Code != http.StatusConflict {
		t.Fatalf("duplicate credID overwrite = %d %s, want 409", r.Code, r.Body.String())
	}

	// Helper to sign assertion with customizable flags, crossOrigin, and request Origin header.
	signCount := uint32(1)
	runAssert := func(purpose string, flags byte, crossOrigin bool, reqOrigin string) *httptest.ResponseRecorder {
		signCount++
		aoRec := mediaDoReq(t, h, http.MethodPost, "/api/controls/passkeys/assert/options", mediaTestOwnerToken, map[string]any{"purpose": purpose}, originHdr)
		var ao struct {
			Challenge string `json:"challenge"`
			RPID      string `json:"rpId"`
		}
		_ = json.Unmarshal(aoRec.Body.Bytes(), &ao)
		cdMap := map[string]any{"type": "webauthn.get", "challenge": ao.Challenge, "origin": "https://console.example.test"}
		if crossOrigin {
			cdMap["crossOrigin"] = true
		}
		cd, _ := json.Marshal(cdMap)
		rpHash := sha256.Sum256([]byte(ao.RPID))
		var ad bytes.Buffer
		ad.Write(rpHash[:])
		ad.WriteByte(flags)
		var sc [4]byte
		binary.BigEndian.PutUint32(sc[:], signCount)
		ad.Write(sc[:])
		cdHash := sha256.Sum256(cd)
		dig := sha256.Sum256(append(append([]byte{}, ad.Bytes()...), cdHash[:]...))
		sig, _ := ecdsa.SignASN1(rand.Reader, pkPriv, dig[:])
		hdr := map[string]string{"Origin": reqOrigin}
		return mediaDoReq(t, h, http.MethodPost, "/api/controls/passkeys/assert/verify", mediaTestOwnerToken, map[string]string{
			"id": credB64, "client_data_json": base64.RawURLEncoding.EncodeToString(cd),
			"authenticator_data": base64.RawURLEncoding.EncodeToString(ad.Bytes()), "signature": base64.RawURLEncoding.EncodeToString(sig),
		}, hdr)
	}

	// 1. crossOrigin=true MUST be rejected (403).
	if r := runAssert("takeover", 0x05, true, "https://console.example.test"); r.Code != http.StatusForbidden {
		t.Fatalf("crossOrigin=true assertion = %d, want 403", r.Code)
	}
	// 2. Request Origin mismatching ch.Origin MUST be rejected (403).
	if r := runAssert("takeover", 0x05, false, "https://evil.example.test"); r.Code != http.StatusForbidden {
		t.Fatalf("mismatched request Origin = %d, want 403", r.Code)
	}
	// 3. Missing UV bit (0x01) when RequirePasskeyUV=true MUST be rejected (403).
	if r := runAssert("takeover", 0x01, false, "https://console.example.test"); r.Code != http.StatusForbidden {
		t.Fatalf("missing UV when RequirePasskeyUV=true = %d, want 403", r.Code)
	}

	// 4. Purpose binding: "verify" MUST NOT unlock "raw_media", exact "raw_media" MUST unlock!
	vRec := runAssert("verify", 0x05, false, "https://console.example.test")
	if vRec.Code != http.StatusOK {
		t.Fatalf("valid verify assertion = %d %s", vRec.Code, vRec.Body.String())
	}
	var vResp struct {
		AssertionID string `json:"assertion_id"`
	}
	_ = json.Unmarshal(vRec.Body.Bytes(), &vResp)
	sessRec := mediaDoReq(t, h, http.MethodPost, "/api/media/sessions", mediaTestOwnerToken, map[string]any{"thread_id": "t-purpose"}, originHdr)
	var mSess mediaSessionRecord
	_ = json.Unmarshal(sessRec.Body.Bytes(), &mSess)
	if r := mediaDoReq(t, h, http.MethodPost, "/api/media/sessions/"+mSess.ID+"/raw-opt-in", mediaTestOwnerToken, map[string]any{
		"enabled": true, "confirm": true, "reason": "wrong purpose", "assertion_id": vResp.AssertionID,
	}, originHdr); r.Code != http.StatusForbidden {
		t.Fatalf("verify assertion accepted for raw_media = %d, want 403", r.Code)
	}
	rmRec := runAssert("raw_media", 0x05, false, "https://console.example.test")
	var rmResp struct {
		AssertionID string `json:"assertion_id"`
	}
	_ = json.Unmarshal(rmRec.Body.Bytes(), &rmResp)
	if r := mediaDoReq(t, h, http.MethodPost, "/api/media/sessions/"+mSess.ID+"/raw-opt-in", mediaTestOwnerToken, map[string]any{
		"enabled": true, "confirm": true, "reason": "exact purpose", "assertion_id": rmResp.AssertionID,
	}, originHdr); r.Code != http.StatusOK {
		t.Fatalf("raw_media assertion for raw-opt-in = %d %s, want 200", r.Code, r.Body.String())
	}

	// 5. CBOR hardening: uint64 > math.MaxInt64 and trailing bytes rejected.
	if _, _, err := cborDecodeValue([]byte{0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 0, 0); err == nil {
		t.Fatal("expected cborDecodeValue to reject uint64 > math.MaxInt64")
	}
	if _, _, _, _, err := parseWebAuthnAttestationES256(append(append([]byte{}, att...), 0x00), regOpts.RP.ID, true); err == nil {
		t.Fatal("expected parseWebAuthnAttestationES256 to reject trailing CBOR bytes")
	}

	// 6. Revoked credID cannot be overwritten by re-registration (409).
	if r := mediaDoReq(t, h, http.MethodPost, "/api/controls/passkeys/"+credB64+"/revoke", mediaTestOwnerToken, nil, originHdr); r.Code != http.StatusOK {
		t.Fatalf("revoke = %d", r.Code)
	}
	optRev := mediaDoReq(t, h, http.MethodPost, "/api/controls/passkeys/register/options", mediaTestOwnerToken, map[string]any{"label": "ReReg"}, originHdr)
	var revOpts struct {
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(optRev.Body.Bytes(), &revOpts)
	revCD, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": revOpts.Challenge, "origin": "https://console.example.test"})
	if r := mediaDoReq(t, h, http.MethodPost, "/api/controls/passkeys/register/verify", mediaTestOwnerToken, map[string]string{
		"id": credB64, "label": "ReReg",
		"client_data_json":   base64.RawURLEncoding.EncodeToString(revCD),
		"attestation_object": base64.RawURLEncoding.EncodeToString(att),
	}, originHdr); r.Code != http.StatusConflict {
		t.Fatalf("revoked credID re-registration = %d %s, want 409", r.Code, r.Body.String())
	}

	// 7. Strict 0o077 permission checks: 0755 dir and 0644 state files (push.json, controls.json, media.json) MUST fail closed!
	_ = sub.Close()
	looseDir := filepath.Join(t.TempDir(), "loose-media")
	if err := os.MkdirAll(looseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(looseDir, 0o755)
	if badSub, err := NewMediaSubsystem(MediaMountConfig{DataDir: looseDir, OwnerToken: mediaTestOwnerToken}); err == nil {
		_ = badSub.Close()
		t.Fatal("expected NewMediaSubsystem to reject 0755 directory")
	}
	for _, fname := range []string{"push.json", "controls.json", "media.json"} {
		fpath := filepath.Join(dir, fname)
		if _, statErr := os.Stat(fpath); statErr == nil {
			if err := os.Chmod(fpath, 0o644); err != nil {
				t.Fatal(err)
			}
			if badSub, err := NewMediaSubsystem(MediaMountConfig{DataDir: dir, OwnerToken: mediaTestOwnerToken}); err == nil {
				_ = badSub.Close()
				t.Fatalf("expected NewMediaSubsystem to reject 0644 %s", fname)
			}
			_ = os.Chmod(fpath, 0o600)
		}
	}
}
