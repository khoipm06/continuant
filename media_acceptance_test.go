package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestSC8EndToEndMultimodalMountFlow verifies the full SC-8 acceptance scenario
// through the MediaSubsystem mount interface:
// switch devices mid-task, interrupt speech, deny camera, stop sharing,
// text continues, tracks close, zero raw recording remains, unsupported capture
// offers upload, and private Web Push delivers while closed without leaking private text.
func TestSC8EndToEndMultimodalMountFlow(t *testing.T) {
	dir := testPrivateDir(t)

	// Simulated closed-tab Web Push receiver.
	uaPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authSecret := make([]byte, 16)
	_, _ = rand.Read(authSecret)

	var pushMu sync.Mutex
	var deliveredCiphertext []byte
	pushSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		pushMu.Lock()
		deliveredCiphertext = b
		pushMu.Unlock()
		w.WriteHeader(http.StatusCreated)
	}))
	defer pushSrv.Close()

	indexHTML, err := os.ReadFile("index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	// Mount MediaSubsystem over a base app handler serving index.html.
	base := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(indexHTML)
			return
		}
		http.NotFound(w, r)
	})

	sub, err := NewMediaSubsystem(MediaMountConfig{
		DataDir:           dir,
		OwnerToken:        mediaTestOwnerToken,
		AllowExternalPush: true,
		PushTransport:     pushSrv.Client().Transport,
	})
	if err != nil {
		t.Fatalf("NewMediaSubsystem: %v", err)
	}
	h := sub.WrapHandler(base)

	// 1. Installable PWA shell served cleanly without auth.
	if r := mediaDoReq(t, h, http.MethodGet, "/", "", nil, nil); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "/manifest.webmanifest") {
		t.Fatalf("GET / failed PWA check: %d", r.Code)
	}
	if r := mediaDoReq(t, h, http.MethodGet, "/manifest.webmanifest", "", nil, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /manifest.webmanifest = %d", r.Code)
	}
	if r := mediaDoReq(t, h, http.MethodGet, "/sw.js", "", nil, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /sw.js = %d", r.Code)
	}

	// 2. Start multimodal session on Laptop (raw recording off by default).
	r := mediaDoReq(t, h, http.MethodPost, "/api/media/sessions", mediaTestOwnerToken, map[string]any{
		"thread_id":    "thread-sc8",
		"workspace":    "personal",
		"device_id":    "laptop-a",
		"device_label": "Laptop",
	}, nil)
	if r.Code != http.StatusCreated {
		t.Fatalf("create session = %d %s", r.Code, r.Body.String())
	}
	var sess mediaSessionRecord
	_ = json.Unmarshal(r.Body.Bytes(), &sess)

	// 3. Interrupt speech -> text continues.
	_ = mediaDoReq(t, h, http.MethodPost, "/api/media/sessions/"+sess.ID+"/event", mediaTestOwnerToken, map[string]any{"type": "speech_start"}, nil)
	r = mediaDoReq(t, h, http.MethodPost, "/api/media/sessions/"+sess.ID+"/event", mediaTestOwnerToken, map[string]any{"type": "speech_interrupt"}, nil)
	if r.Code != http.StatusOK {
		t.Fatalf("speech_interrupt = %d", r.Code)
	}
	_ = json.Unmarshal(r.Body.Bytes(), &sess)
	if sess.Modalities.Speech != "interrupted" || !sess.TextActive {
		t.Fatalf("after speech_interrupt: %+v", sess)
	}

	// 4. Deny camera -> text continues, upload fallback flagged, zero raw bytes.
	r = mediaDoReq(t, h, http.MethodPost, "/api/media/sessions/"+sess.ID+"/event", mediaTestOwnerToken, map[string]any{"type": "camera_denied"}, nil)
	if r.Code != http.StatusOK {
		t.Fatalf("camera_denied = %d", r.Code)
	}
	_ = json.Unmarshal(r.Body.Bytes(), &sess)
	if sess.Modalities.Camera != "denied" || !sess.FallbackUpload || !sess.TextActive || sess.RawBytesRetained != 0 {
		t.Fatalf("after camera_denied: %+v", sess)
	}

	// 5. Start screenshare then stop sharing -> tracks close, zero raw bytes.
	_ = mediaDoReq(t, h, http.MethodPost, "/api/media/sessions/"+sess.ID+"/event", mediaTestOwnerToken, map[string]any{"type": "screenshare_start"}, nil)
	r = mediaDoReq(t, h, http.MethodPost, "/api/media/sessions/"+sess.ID+"/event", mediaTestOwnerToken, map[string]any{"type": "screenshare_stopped"}, nil)
	if r.Code != http.StatusOK {
		t.Fatalf("screenshare_stopped = %d", r.Code)
	}
	_ = json.Unmarshal(r.Body.Bytes(), &sess)
	if sess.Modalities.Screenshare != "closed" || sess.RawBytesRetained != 0 || !sess.TextActive {
		t.Fatalf("after screenshare_stopped: %+v", sess)
	}

	// 6. Switch device mid-task -> tracks close, text & transcript continue, zero raw recording.
	r = mediaDoReq(t, h, http.MethodPost, "/api/media/sessions/"+sess.ID+"/handoff", mediaTestOwnerToken, map[string]any{
		"device_id":    "phone-b",
		"device_label": "Phone PWA",
	}, nil)
	if r.Code != http.StatusOK {
		t.Fatalf("device handoff = %d %s", r.Code, r.Body.String())
	}
	_ = json.Unmarshal(r.Body.Bytes(), &sess)
	if sess.DeviceID != "phone-b" || sess.PreviousDeviceID != "laptop-a" || !sess.TextActive || sess.Modalities.Camera != "closed" || sess.Modalities.Screenshare != "closed" || sess.RawBytesRetained != 0 {
		t.Fatalf("unexpected state after handoff: %+v", sess)
	}

	// Persist text outcome after device switch.
	r = mediaDoReq(t, h, http.MethodPost, "/api/media/sessions/"+sess.ID+"/event", mediaTestOwnerToken, map[string]any{
		"type":     "outcome",
		"role":     "assistant",
		"modality": "text",
		"text":     "Continued task cleanly on Phone PWA.",
	}, nil)
	if r.Code != http.StatusOK {
		t.Fatalf("persist outcome = %d", r.Code)
	}

	// 7. Unsupported capture fallback upload succeeds and is persisted.
	r = mediaDoReq(t, h, http.MethodPost, "/api/media/attachments", mediaTestOwnerToken, map[string]any{
		"session_id":   sess.ID,
		"thread_id":    "thread-sc8",
		"workspace":    "personal",
		"filename":     "fallback-doc.txt",
		"content_type": "text/plain",
		"source":       "fallback_upload",
		"data_base64":  base64.StdEncoding.EncodeToString([]byte("Uploaded when camera/screen capture was unavailable.")),
	}, nil)
	if r.Code != http.StatusCreated {
		t.Fatalf("fallback upload = %d %s", r.Code, r.Body.String())
	}

	// 8. Private Web Push delivery while console is closed (lock-screen safe by default).
	r = mediaDoReq(t, h, http.MethodPost, "/api/push/subscriptions", mediaTestOwnerToken, map[string]any{
		"endpoint":     pushSrv.URL + "/sub/phone",
		"keys":         map[string]string{"p256dh": base64.RawURLEncoding.EncodeToString(uaPriv.PublicKey().Bytes()), "auth": base64.RawURLEncoding.EncodeToString(authSecret)},
		"device_label": "Phone PWA",
	}, nil)
	if r.Code != http.StatusCreated {
		t.Fatalf("push subscribe = %d %s", r.Code, r.Body.String())
	}
	if r := mediaDoReq(t, h, http.MethodPost, "/api/push/config", mediaTestOwnerToken, map[string]any{"dispatch_enabled": true}, nil); r.Code != http.StatusOK {
		t.Fatalf("enable push dispatch = %d", r.Code)
	}
	rep, err := sub.NotifyPush(context.Background(), PushEvent{
		Urgency:      "important",
		Tag:          "thread-sc8",
		View:         "inbox",
		PrivateTitle: "Confidential Roadmap",
		PrivateBody:  "PRIVATE_SECRET_SHOULD_NOT_SHOW_ON_LOCKSCREEN",
	})
	if err != nil || len(rep.Results) != 1 || rep.Results[0].Status != "sent" {
		t.Fatalf("NotifyPush = %+v err=%v", rep, err)
	}
	pushMu.Lock()
	ct := deliveredCiphertext
	pushMu.Unlock()
	plainPush, err := decryptWebPushAES128GCM(ct, uaPriv, authSecret)
	if err != nil {
		t.Fatalf("decrypt push: %v", err)
	}
	if strings.Contains(string(plainPush), "PRIVATE_SECRET_SHOULD_NOT_SHOW_ON_LOCKSCREEN") {
		t.Fatalf("private text leaked into lock-screen push payload: %s", string(plainPush))
	}

	_ = sub.Close()
}

func TestMediaConcurrentAccessRace(t *testing.T) {
	sub, err := NewMediaSubsystem(MediaMountConfig{
		DataDir:    testPrivateDir(t),
		OwnerToken: mediaTestOwnerToken,
		Now:        time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	h := sub.WrapHandler(http.NotFoundHandler())

	r := mediaDoReq(t, h, http.MethodPost, "/api/media/sessions", mediaTestOwnerToken, map[string]any{
		"thread_id": "race-thread", "workspace": "personal",
	}, nil)
	if r.Code != http.StatusCreated {
		t.Fatalf("create session = %d", r.Code)
	}
	var sess mediaSessionRecord
	_ = json.Unmarshal(r.Body.Bytes(), &sess)

	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			switch n % 4 {
			case 0:
				_ = mediaDoReq(t, h, http.MethodPost, "/api/media/sessions/"+sess.ID+"/event", mediaTestOwnerToken, map[string]any{
					"type": "transcript_chunk", "text": "concurrent transcript",
				}, nil)
			case 1:
				_ = mediaDoReq(t, h, http.MethodGet, "/api/media/state", mediaTestOwnerToken, nil, nil)
			case 2:
				_ = mediaDoReq(t, h, http.MethodGet, "/api/controls/state", mediaTestOwnerToken, nil, nil)
			case 3:
				_ = mediaDoReq(t, h, http.MethodGet, "/api/push/config", mediaTestOwnerToken, nil, nil)
			}
		}(i)
	}
	wg.Wait()
}
