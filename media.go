package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/khoipm06/continuant/policy"
)

const (
	mediaStoreFileLimit        = 8 << 20
	mediaMaxBodyBytes          = 3 << 20 // allows 2 MiB base64/multipart attachment + JSON overhead
	mediaMaxAttachmentBytes    = 2 << 20
	mediaMaxAttachmentsTotal   = 16 << 20
	mediaMaxAttachmentsCount   = 64
	mediaMaxSessionsCount      = 64
	mediaMaxTranscriptsCount   = 500
	mediaMaxTranscriptTextByte = 8 * 1024
)

var mediaAllowedAttachmentTypes = map[string]bool{
	"image/png":        true,
	"image/jpeg":       true,
	"image/webp":       true,
	"application/pdf":  true,
	"text/plain":       true,
	"text/markdown":    true,
	"text/csv":         true,
	"application/json": true,
}

// MediaMountConfig configures the mountable PWA, multimodal, Web Push, and secure controls subsystem.
type MediaMountConfig struct {
	DataDir             string
	OwnerToken          string
	Now                 func() time.Time
	Actions             *policy.Store        // Optional shared policy store; opens DataDir/actions.json if nil.
	Passkeys            *ownerPasskeyManager // Optional shared owner passkey manager (passkeys.json).
	RequirePasskeyUV    bool                 // Require WebAuthn User Verification (UV) flag on passkey ceremonies.
	TrustProxyHeaders   bool                 // Default false: never trust client X-Forwarded-Proto unless explicitly enabled.
	PushTransport       http.RoundTripper    // Optional; defaults to SSRF-hardened HTTPS-only transport.
	AllowExternalPush   bool                 // Default false: no outbound external network effects by default.
	PushSubject         string               // Optional VAPID subject URI (https:// or mailto:).
	AllowedOrigins      []string             // Optional explicit WebAuthn allowed origins.
	OnStopAll           func() error         // Optional server hook invoked on emergency stop (e.g. pause all goals).
	OnRevokeSession     func(connectionID string) error
	OnTakeoverStart     func(target controlTarget)
	OnTakeoverHandback  func(reason string)
	OnReplaceConnection func(connectionID, account, label string, generation uint64)
}

// MediaSubsystem exposes public PWA routes and authenticated owner API routes ready to mount into Server.
type MediaSubsystem interface {
	// PublicHandler serves public PWA static assets (/manifest.webmanifest, /sw.js, /web/*)
	// without requiring bearer authentication.
	PublicHandler() http.Handler
	// APIHandler serves owner-authenticated routes (/api/media/*, /api/push/*, /api/controls/*).
	// Callers mounting directly into Server.serveHTTP MUST verify owner auth before delegating,
	// or use WrapHandler(next) which enforces owner bearer auth automatically.
	APIHandler() http.Handler
	// HandlesPublicPath reports whether path belongs to PublicHandler.
	HandlesPublicPath(path string) bool
	// HandlesAPIPath reports whether path belongs to APIHandler.
	HandlesAPIPath(path string) bool
	// WrapHandler wraps an existing http.Handler (such as Server.Handler()) with public PWA routes
	// and owner-authenticated media, Web Push, and secure control endpoints.
	WrapHandler(next http.Handler) http.Handler
	// NotifyPush evaluates quiet hours/urgency, strips private lock-screen text by default,
	// encrypts with RFC 8291 aes128gcm, and dispatches externally only when explicitly enabled.
	NotifyPush(ctx context.Context, event PushEvent) (PushDispatchReport, error)
	Close() error
}

type mediaModalityState struct {
	Text        string `json:"text"`        // active
	Speech      string `json:"speech"`      // idle | speaking | listening | interrupted
	Camera      string `json:"camera"`      // closed | active | denied | unsupported
	Screenshare string `json:"screenshare"` // closed | active | stopped | unsupported
}

type mediaSessionRecord struct {
	ID               string             `json:"id"`
	ThreadID         string             `json:"thread_id"`
	Workspace        string             `json:"workspace"`
	DeviceID         string             `json:"device_id"`
	DeviceLabel      string             `json:"device_label"`
	PreviousDeviceID string             `json:"previous_device_id,omitempty"`
	Revision         int64              `json:"revision"`
	TextActive       bool               `json:"text_active"`
	Modalities       mediaModalityState `json:"modalities"`
	RawMediaOptIn    bool               `json:"raw_media_opt_in"`
	RawOptInReason   string             `json:"raw_opt_in_reason,omitempty"`
	RawBytesRetained int64              `json:"raw_bytes_retained"`
	FallbackUpload   bool               `json:"fallback_upload"`
	LastEvent        string             `json:"last_event,omitempty"`
	CreatedAt        time.Time          `json:"created_at"`
	UpdatedAt        time.Time          `json:"updated_at"`
}

type mediaTranscriptRecord struct {
	ID        string    `json:"id"`
	SessionID string    `json:"session_id,omitempty"`
	ThreadID  string    `json:"thread_id"`
	Workspace string    `json:"workspace"`
	Role      string    `json:"role"`     // owner | assistant | outcome
	Modality  string    `json:"modality"` // text | speech | attachment | outcome
	Text      string    `json:"text"`
	CreatedAt time.Time `json:"created_at"`
}

type mediaAttachmentRecord struct {
	ID          string    `json:"id"`
	SessionID   string    `json:"session_id,omitempty"`
	ThreadID    string    `json:"thread_id"`
	Workspace   string    `json:"workspace"`
	Filename    string    `json:"filename"`
	ContentType string    `json:"content_type"`
	SizeBytes   int64     `json:"size_bytes"`
	SHA256      string    `json:"sha256"`
	Source      string    `json:"source"` // upload | snapshot | fallback_upload
	CreatedAt   time.Time `json:"created_at"`
}

type mediaDiskState struct {
	Sessions    []mediaSessionRecord    `json:"sessions"`
	Transcripts []mediaTranscriptRecord `json:"transcripts"`
	Attachments []mediaAttachmentRecord `json:"attachments"`
}

type mediaSubsystem struct {
	ownerToken string
	dir        string
	attachDir  string
	statePath  string
	now        func() time.Time

	web      *mediaWebHandler
	push     *pushManager
	controls *controlsManager

	mu          sync.Mutex
	sessions    map[string]mediaSessionRecord
	transcripts []mediaTranscriptRecord
	attachments map[string]mediaAttachmentRecord
}

// NewMediaSubsystem constructs a durable, mountable PWA + multimodal + Web Push + secure controls subsystem.
func NewMediaSubsystem(cfg MediaMountConfig) (MediaSubsystem, error) {
	if strings.TrimSpace(cfg.DataDir) == "" {
		return nil, errors.New("media data directory is required")
	}
	absDir, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("resolve media directory: %w", err)
	}
	if err := mediaPrepareDataDir(absDir); err != nil {
		return nil, err
	}
	attachDir := filepath.Join(absDir, "attachments")
	if err := mediaPrepareDataDir(attachDir); err != nil && !errors.Is(err, os.ErrPermission) {
		return nil, err
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	actions := cfg.Actions
	if actions == nil {
		actions, err = policy.Open(filepath.Join(absDir, "actions.json"))
		if err != nil {
			return nil, fmt.Errorf("open policy store: %w", err)
		}
	}

	sub := &mediaSubsystem{
		ownerToken:  cfg.OwnerToken,
		dir:         absDir,
		attachDir:   attachDir,
		statePath:   filepath.Join(absDir, "media.json"),
		now:         nowFn,
		web:         newMediaWebHandler(),
		sessions:    make(map[string]mediaSessionRecord),
		attachments: make(map[string]mediaAttachmentRecord),
	}

	controls, err := newControlsManager(absDir, cfg, actions, sub.stopAllActiveMediaSessions)
	if err != nil {
		return nil, err
	}
	sub.controls = controls

	pushMgr, err := newPushManager(absDir, cfg, controls.recordActivity)
	if err != nil {
		return nil, err
	}
	sub.push = pushMgr

	if err := sub.loadState(); err != nil {
		return nil, err
	}
	return sub, nil
}

func (m *mediaSubsystem) loadState() error {
	fi, err := os.Lstat(m.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat media state: %w", err)
	}
	if err := mediaCheckOwnedRegularFile(fi, "media state"); err != nil {
		return err
	}
	f, err := os.OpenFile(m.statePath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open media state: %w", err)
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	if err := mediaCheckOwnedRegularFile(opened, "media state"); err != nil {
		return err
	}
	var disk mediaDiskState
	dec := json.NewDecoder(io.LimitReader(f, mediaStoreFileLimit+1))
	if err := dec.Decode(&disk); err != nil {
		return fmt.Errorf("decode media state: %w", err)
	}
	if opened.Size() > mediaStoreFileLimit || dec.Decode(new(any)) != io.EOF {
		return errors.New("invalid media state size or trailing data")
	}
	for _, s := range disk.Sessions {
		if s.ID == "" {
			continue
		}
		// Safety invariant across restart: live capture tracks and raw opt-in start closed/off.
		s.Modalities.Camera = "closed"
		s.Modalities.Screenshare = "closed"
		s.Modalities.Speech = "idle"
		s.Modalities.Text = "active"
		s.TextActive = true
		s.RawMediaOptIn = false
		s.RawBytesRetained = 0
		m.sessions[s.ID] = s
	}
	m.transcripts = disk.Transcripts
	for _, a := range disk.Attachments {
		if a.ID != "" {
			m.attachments[a.ID] = a
		}
	}
	return nil
}

func (m *mediaSubsystem) persistLocked() error {
	sessions := make([]mediaSessionRecord, 0, len(m.sessions))
	for _, s := range m.sessions {
		sessions = append(sessions, s)
	}
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].CreatedAt.Before(sessions[j].CreatedAt) })

	if len(m.transcripts) > mediaMaxTranscriptsCount {
		m.transcripts = m.transcripts[len(m.transcripts)-mediaMaxTranscriptsCount:]
	}

	attachments := make([]mediaAttachmentRecord, 0, len(m.attachments))
	for _, a := range m.attachments {
		attachments = append(attachments, a)
	}
	sort.Slice(attachments, func(i, j int) bool { return attachments[i].CreatedAt.Before(attachments[j].CreatedAt) })

	b, err := json.Marshal(mediaDiskState{
		Sessions:    sessions,
		Transcripts: m.transcripts,
		Attachments: attachments,
	})
	if err != nil {
		return err
	}
	if len(b)+1 > mediaStoreFileLimit {
		return errors.New("media state storage limit reached")
	}
	return mediaAtomicWriteFile(m.statePath, append(b, '\n'))
}

func (m *mediaSubsystem) HandlesPublicPath(path string) bool {
	return m.web.handlesPath(path)
}

func (m *mediaSubsystem) HandlesAPIPath(path string) bool {
	return path == "/api/media" || strings.HasPrefix(path, "/api/media/") ||
		path == "/api/push" || strings.HasPrefix(path, "/api/push/") ||
		path == "/api/controls" || strings.HasPrefix(path, "/api/controls/")
}

func (m *mediaSubsystem) PublicHandler() http.Handler {
	return m.web
}

func (m *mediaSubsystem) APIHandler() http.Handler {
	return http.HandlerFunc(m.serveAPI)
}

func (m *mediaSubsystem) WrapHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if m.HandlesPublicPath(p) {
			m.web.ServeHTTP(w, r)
			return
		}
		if m.HandlesAPIPath(p) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Cache-Control", "no-store")
			if !isOwnerVerifiedContext(r) && !mediaAuthorizeBearer(r, m.ownerToken) {
				mediaWriteUnauthorized(w)
				return
			}
			m.serveAPI(w, r)
			return
		}
		if next != nil {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		http.NotFound(w, r)
	})
}

func (m *mediaSubsystem) NotifyPush(ctx context.Context, event PushEvent) (PushDispatchReport, error) {
	return m.push.Notify(ctx, event)
}

func (m *mediaSubsystem) Close() error {
	m.stopAllActiveMediaSessions()
	return nil
}

func (m *mediaSubsystem) externalEmergencyStop(reason string) int {
	stopped := m.stopAllActiveMediaSessions()
	if m.controls != nil {
		m.controls.recordExternalEmergencyStop(reason, stopped)
	}
	return stopped
}

func (m *mediaSubsystem) syncConnectionRevoked(connID string, generation uint64) {
	if m.controls != nil {
		m.controls.syncConnectionRevoked(connID, generation)
	}
}

func (m *mediaSubsystem) syncConnectionReplaced(connID, account, label string, generation uint64) {
	if m.controls != nil {
		m.controls.syncConnectionReplaced(connID, account, label, generation)
	}
}

func (m *mediaSubsystem) purgeAssertionsForPasskey(id string) {
	if m.controls != nil {
		m.controls.purgeAssertionsForPasskey(id)
	}
}

func (m *mediaSubsystem) stopAllActiveMediaSessions() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now().UTC()
	count := 0
	for id, s := range m.sessions {
		changed := s.Modalities.Camera == "active" ||
			s.Modalities.Screenshare == "active" ||
			s.Modalities.Speech == "speaking" ||
			s.Modalities.Speech == "listening" ||
			s.RawMediaOptIn
		if changed {
			count++
		}
		s.Modalities.Camera = "closed"
		s.Modalities.Screenshare = "closed"
		s.Modalities.Speech = "interrupted"
		s.Modalities.Text = "active"
		s.TextActive = true
		s.RawMediaOptIn = false
		s.RawOptInReason = ""
		s.RawBytesRetained = 0
		s.LastEvent = "stopped"
		s.Revision++
		s.UpdatedAt = now
		m.sessions[id] = s
	}
	if len(m.sessions) > 0 {
		_ = m.persistLocked()
	}
	return count
}

func (m *mediaSubsystem) serveAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Cache-Control", "no-store")

	p := r.URL.Path
	switch {
	case p == "/api/push" || strings.HasPrefix(p, "/api/push/"):
		m.push.ServeHTTP(w, r)
	case p == "/api/controls" || strings.HasPrefix(p, "/api/controls/"):
		m.controls.ServeHTTP(w, r)
	case p == "/api/media/state":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			mediaWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		m.handleMediaState(w, r)
	case p == "/api/media/sessions":
		switch r.Method {
		case http.MethodGet:
			m.handleMediaState(w, r)
		case http.MethodPost:
			m.handleCreateSession(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			mediaWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case strings.HasPrefix(p, "/api/media/sessions/"):
		m.handleSessionAction(w, r)
	case p == "/api/media/transcripts":
		switch r.Method {
		case http.MethodGet:
			m.handleListTranscripts(w, r)
		case http.MethodPost:
			m.handleCreateTranscript(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			mediaWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case p == "/api/media/attachments":
		switch r.Method {
		case http.MethodGet:
			m.handleListAttachments(w, r)
		case http.MethodPost:
			m.handleUploadAttachment(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			mediaWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case strings.HasPrefix(p, "/api/media/attachments/"):
		m.handleAttachmentItem(w, r)
	default:
		mediaWriteJSONError(w, http.StatusNotFound, "not found")
	}
}

func (m *mediaSubsystem) handleMediaState(w http.ResponseWriter, r *http.Request) {
	ws := strings.TrimSpace(r.URL.Query().Get("workspace"))
	m.mu.Lock()
	defer m.mu.Unlock()

	sessions := make([]mediaSessionRecord, 0, len(m.sessions))
	for _, s := range m.sessions {
		if ws != "" && s.Workspace != ws {
			continue
		}
		sessions = append(sessions, s)
	}
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].UpdatedAt.After(sessions[j].UpdatedAt) })

	transcripts := make([]mediaTranscriptRecord, 0, len(m.transcripts))
	for _, t := range m.transcripts {
		if ws != "" && t.Workspace != ws {
			continue
		}
		transcripts = append(transcripts, t)
	}

	attachments := make([]mediaAttachmentRecord, 0, len(m.attachments))
	for _, a := range m.attachments {
		if ws != "" && a.Workspace != ws {
			continue
		}
		attachments = append(attachments, a)
	}
	sort.Slice(attachments, func(i, j int) bool { return attachments[i].CreatedAt.After(attachments[j].CreatedAt) })

	allowedTypes := make([]string, 0, len(mediaAllowedAttachmentTypes))
	for ct := range mediaAllowedAttachmentTypes {
		allowedTypes = append(allowedTypes, ct)
	}
	sort.Strings(allowedTypes)

	mediaWriteJSON(w, http.StatusOK, map[string]any{
		"raw_recording_default":    false,
		"upload_max_bytes":         mediaMaxAttachmentBytes,
		"allowed_attachment_types": allowedTypes,
		"sessions":                 sessions,
		"transcripts":              transcripts,
		"attachments":              attachments,
	})
}

type createMediaSessionRequest struct {
	ThreadID    string `json:"thread_id"`
	Workspace   string `json:"workspace"`
	DeviceID    string `json:"device_id"`
	DeviceLabel string `json:"device_label"`
	RecordRaw   bool   `json:"record_raw"`
}

func (m *mediaSubsystem) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	var req createMediaSessionRequest
	if err := mediaDecodeJSONBody(w, r, controlsMaxBodyBytes, &req); err != nil {
		mediaWriteDecodeError(w, err)
		return
	}
	// Default-off enforcement: raw media recording CANNOT be enabled at session creation.
	if req.RecordRaw {
		mediaWriteJSONError(w, http.StatusForbidden, "raw media recording is disabled by default and requires explicit per-session owner opt-in")
		return
	}
	ws := sanitizeLabel(req.Workspace, "personal", 64)
	threadID := sanitizeLabel(req.ThreadID, "inbox", 80)
	deviceID := sanitizeLabel(req.DeviceID, "", 80)
	if deviceID == "" {
		var err error
		deviceID, err = mediaRandomID(8)
		if err != nil {
			mediaWriteJSONError(w, http.StatusInternalServerError, "could not create device id")
			return
		}
	}
	deviceLabel := sanitizeLabel(req.DeviceLabel, "Web console", 80)

	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.sessions) >= mediaMaxSessionsCount {
		mediaWriteJSONError(w, http.StatusTooManyRequests, "media session limit reached")
		return
	}
	id, err := mediaRandomID(12)
	if err != nil {
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not create session id")
		return
	}
	now := m.now().UTC()
	sess := mediaSessionRecord{
		ID:          id,
		ThreadID:    threadID,
		Workspace:   ws,
		DeviceID:    deviceID,
		DeviceLabel: deviceLabel,
		Revision:    1,
		TextActive:  true,
		Modalities: mediaModalityState{
			Text:        "active",
			Speech:      "idle",
			Camera:      "closed",
			Screenshare: "closed",
		},
		RawMediaOptIn:    false,
		RawBytesRetained: 0,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	m.sessions[id] = sess
	if err := m.persistLocked(); err != nil {
		delete(m.sessions, id)
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not persist media session")
		return
	}
	m.controls.recordActivity("media_session_created", fmt.Sprintf("Started multimodal session on %s (raw recording off)", deviceLabel))
	mediaWriteJSON(w, http.StatusCreated, sess)
}

func (m *mediaSubsystem) handleSessionAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		mediaWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/media/sessions/"), "/"), "/")
	if len(parts) != 2 || parts[0] == "" {
		mediaWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	id, action := parts[0], parts[1]
	switch action {
	case "event":
		m.handleSessionEvent(w, r, id)
	case "handoff":
		m.handleSessionHandoff(w, r, id)
	case "raw-opt-in":
		m.handleSessionRawOptIn(w, r, id)
	case "stop":
		m.handleSessionStop(w, id)
	default:
		mediaWriteJSONError(w, http.StatusNotFound, "not found")
	}
}

type mediaSessionEventRequest struct {
	Type     string `json:"type"`
	Text     string `json:"text"`
	Role     string `json:"role"`
	Modality string `json:"modality"`
	RawBytes int64  `json:"raw_bytes"`
}

func (m *mediaSubsystem) handleSessionEvent(w http.ResponseWriter, r *http.Request, id string) {
	var req mediaSessionEventRequest
	if err := mediaDecodeJSONBody(w, r, controlsMaxBodyBytes, &req); err != nil {
		mediaWriteDecodeError(w, err)
		return
	}
	evType := strings.ToLower(strings.TrimSpace(req.Type))
	if evType == "" {
		mediaWriteJSONError(w, http.StatusBadRequest, "event type is required")
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[id]
	if !ok {
		mediaWriteJSONError(w, http.StatusNotFound, "media session not found")
		return
	}
	if req.RawBytes > 0 && !sess.RawMediaOptIn {
		mediaWriteJSONError(w, http.StatusForbidden, "raw media persistence rejected without explicit opt-in")
		return
	}

	now := m.now().UTC()
	prev := sess
	switch evType {
	case "speech_start":
		sess.Modalities.Speech = "speaking"
	case "speech_listen":
		sess.Modalities.Speech = "listening"
	case "speech_interrupt", "speech_stop":
		sess.Modalities.Speech = "interrupted"
	case "camera_start":
		sess.Modalities.Camera = "active"
	case "camera_denied":
		sess.Modalities.Camera = "denied"
		sess.FallbackUpload = true
	case "camera_unsupported":
		sess.Modalities.Camera = "unsupported"
		sess.FallbackUpload = true
	case "camera_stopped", "camera_track_closed":
		sess.Modalities.Camera = "closed"
	case "screenshare_start":
		sess.Modalities.Screenshare = "active"
	case "screenshare_unsupported":
		sess.Modalities.Screenshare = "unsupported"
		sess.FallbackUpload = true
	case "screenshare_stopped", "screenshare_track_closed":
		sess.Modalities.Screenshare = "closed"
	case "track_closed":
		sess.Modalities.Camera = "closed"
		sess.Modalities.Screenshare = "closed"
	case "capture_unsupported_fallback_upload":
		sess.FallbackUpload = true
	case "transcript_chunk", "outcome":
		cleanText := strings.TrimSpace(req.Text)
		if cleanText == "" {
			mediaWriteJSONError(w, http.StatusBadRequest, "text is required for transcript or outcome events")
			return
		}
		if len(cleanText) > mediaMaxTranscriptTextByte {
			mediaWriteJSONError(w, http.StatusBadRequest, "transcript text exceeds maximum size")
			return
		}
		role := normalizeTranscriptRole(req.Role, evType)
		mod := normalizeTranscriptModality(req.Modality, evType)
		tid, err := mediaRandomID(10)
		if err != nil {
			mediaWriteJSONError(w, http.StatusInternalServerError, "could not create transcript id")
			return
		}
		m.transcripts = append(m.transcripts, mediaTranscriptRecord{
			ID:        tid,
			SessionID: sess.ID,
			ThreadID:  sess.ThreadID,
			Workspace: sess.Workspace,
			Role:      role,
			Modality:  mod,
			Text:      cleanText,
			CreatedAt: now,
		})
	default:
		mediaWriteJSONError(w, http.StatusBadRequest, "unsupported media event type")
		return
	}

	if req.RawBytes > 0 && sess.RawMediaOptIn {
		sess.RawBytesRetained += req.RawBytes
	}
	// Text conversation MUST remain available regardless of speech/camera/screenshare failure or stop.
	sess.TextActive = true
	sess.Modalities.Text = "active"
	sess.LastEvent = evType
	sess.Revision++
	sess.UpdatedAt = now
	m.sessions[id] = sess

	if err := m.persistLocked(); err != nil {
		m.sessions[id] = prev
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not save media event")
		return
	}
	m.controls.recordActivity("media_"+evType, fmt.Sprintf("Session %s (%s): %s (raw_bytes=%d)", sess.ID, sess.DeviceLabel, evType, sess.RawBytesRetained))
	mediaWriteJSON(w, http.StatusOK, sess)
}

type mediaHandoffRequest struct {
	DeviceID    string `json:"device_id"`
	DeviceLabel string `json:"device_label"`
}

func (m *mediaSubsystem) handleSessionHandoff(w http.ResponseWriter, r *http.Request, id string) {
	var req mediaHandoffRequest
	if err := mediaDecodeJSONBody(w, r, controlsMaxBodyBytes, &req); err != nil {
		mediaWriteDecodeError(w, err)
		return
	}
	nextDeviceID := sanitizeLabel(req.DeviceID, "", 80)
	if nextDeviceID == "" {
		mediaWriteJSONError(w, http.StatusBadRequest, "device_id is required")
		return
	}
	nextLabel := sanitizeLabel(req.DeviceLabel, "Switched device", 80)

	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[id]
	if !ok {
		mediaWriteJSONError(w, http.StatusNotFound, "media session not found")
		return
	}
	prev := sess
	now := m.now().UTC()
	sess.PreviousDeviceID = sess.DeviceID
	sess.DeviceID = nextDeviceID
	sess.DeviceLabel = nextLabel
	// Switching devices closes live media tracks and resets raw opt-in while preserving text continuity.
	sess.Modalities.Camera = "closed"
	sess.Modalities.Screenshare = "closed"
	sess.Modalities.Speech = "interrupted"
	sess.Modalities.Text = "active"
	sess.TextActive = true
	sess.RawMediaOptIn = false
	sess.RawOptInReason = ""
	sess.RawBytesRetained = 0
	sess.LastEvent = "device_handoff"
	sess.Revision++
	sess.UpdatedAt = now
	m.sessions[id] = sess

	if err := m.persistLocked(); err != nil {
		m.sessions[id] = prev
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not persist handoff")
		return
	}
	m.controls.recordActivity("media_handoff", fmt.Sprintf("Switched session %s from %s to %s (live tracks closed, text continues)", sess.ID, prev.DeviceLabel, nextLabel))
	mediaWriteJSON(w, http.StatusOK, sess)
}

type mediaRawOptInRequest struct {
	Enabled     bool   `json:"enabled"`
	Confirm     bool   `json:"confirm"`
	Reason      string `json:"reason"`
	AssertionID string `json:"assertion_id"`
}

func (m *mediaSubsystem) handleSessionRawOptIn(w http.ResponseWriter, r *http.Request, id string) {
	var req mediaRawOptInRequest
	if err := mediaDecodeJSONBody(w, r, controlsMaxBodyBytes, &req); err != nil {
		mediaWriteDecodeError(w, err)
		return
	}
	if req.Enabled {
		if !req.Confirm || strings.TrimSpace(req.Reason) == "" {
			mediaWriteJSONError(w, http.StatusBadRequest, "confirm=true and a non-empty reason are required to opt into raw media")
			return
		}
		if err := m.controls.requireStepUpIfPasskeysRegistered(req.AssertionID, "raw_media"); err != nil {
			mediaWriteJSONError(w, http.StatusForbidden, err.Error())
			return
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[id]
	if !ok {
		mediaWriteJSONError(w, http.StatusNotFound, "media session not found")
		return
	}
	prev := sess
	sess.RawMediaOptIn = req.Enabled
	if req.Enabled {
		sess.RawOptInReason = sanitizeLabel(req.Reason, "Owner opt-in", 120)
		sess.LastEvent = "raw_opt_in_enabled"
	} else {
		sess.RawOptInReason = ""
		sess.RawBytesRetained = 0
		sess.LastEvent = "raw_opt_in_revoked"
	}
	sess.Revision++
	sess.UpdatedAt = m.now().UTC()
	m.sessions[id] = sess

	if err := m.persistLocked(); err != nil {
		m.sessions[id] = prev
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not save raw opt-in state")
		return
	}
	m.controls.recordActivity(sess.LastEvent, fmt.Sprintf("Session %s raw media opt-in set to %v", sess.ID, req.Enabled))
	mediaWriteJSON(w, http.StatusOK, sess)
}

func (m *mediaSubsystem) handleSessionStop(w http.ResponseWriter, id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[id]
	if !ok {
		mediaWriteJSONError(w, http.StatusNotFound, "media session not found")
		return
	}
	prev := sess
	sess.Modalities.Camera = "closed"
	sess.Modalities.Screenshare = "closed"
	sess.Modalities.Speech = "interrupted"
	sess.Modalities.Text = "active"
	sess.TextActive = true
	sess.RawMediaOptIn = false
	sess.RawOptInReason = ""
	sess.RawBytesRetained = 0
	sess.LastEvent = "stopped"
	sess.Revision++
	sess.UpdatedAt = m.now().UTC()
	m.sessions[id] = sess
	if err := m.persistLocked(); err != nil {
		m.sessions[id] = prev
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not stop session")
		return
	}
	m.controls.recordActivity("media_stopped", fmt.Sprintf("Stopped live media on session %s (zero raw media retained)", sess.ID))
	mediaWriteJSON(w, http.StatusOK, sess)
}

func (m *mediaSubsystem) handleListTranscripts(w http.ResponseWriter, r *http.Request) {
	ws := strings.TrimSpace(r.URL.Query().Get("workspace"))
	threadID := strings.TrimSpace(r.URL.Query().Get("thread_id"))
	m.mu.Lock()
	defer m.mu.Unlock()
	items := make([]mediaTranscriptRecord, 0)
	for _, t := range m.transcripts {
		if ws != "" && t.Workspace != ws {
			continue
		}
		if threadID != "" && t.ThreadID != threadID {
			continue
		}
		items = append(items, t)
	}
	mediaWriteJSON(w, http.StatusOK, items)
}

type createTranscriptRequest struct {
	SessionID string `json:"session_id"`
	ThreadID  string `json:"thread_id"`
	Workspace string `json:"workspace"`
	Role      string `json:"role"`
	Modality  string `json:"modality"`
	Text      string `json:"text"`
}

func (m *mediaSubsystem) handleCreateTranscript(w http.ResponseWriter, r *http.Request) {
	var req createTranscriptRequest
	if err := mediaDecodeJSONBody(w, r, controlsMaxBodyBytes, &req); err != nil {
		mediaWriteDecodeError(w, err)
		return
	}
	if strings.ContainsRune(req.Text, '\x00') {
		mediaWriteJSONError(w, http.StatusBadRequest, "transcript contains NUL byte")
		return
	}
	text := strings.TrimSpace(req.Text)
	if text == "" {
		mediaWriteJSONError(w, http.StatusBadRequest, "text is required")
		return
	}
	if len(text) > mediaMaxTranscriptTextByte {
		mediaWriteJSONError(w, http.StatusBadRequest, "transcript text exceeds maximum size")
		return
	}
	id, err := mediaRandomID(10)
	if err != nil {
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not create transcript id")
		return
	}
	rec := mediaTranscriptRecord{
		ID:        id,
		SessionID: strings.TrimSpace(req.SessionID),
		ThreadID:  sanitizeLabel(req.ThreadID, "inbox", 80),
		Workspace: sanitizeLabel(req.Workspace, "personal", 64),
		Role:      normalizeTranscriptRole(req.Role, "transcript_chunk"),
		Modality:  normalizeTranscriptModality(req.Modality, "transcript_chunk"),
		Text:      text,
		CreatedAt: m.now().UTC(),
	}
	m.mu.Lock()
	m.transcripts = append(m.transcripts, rec)
	if err := m.persistLocked(); err != nil {
		m.transcripts = m.transcripts[:len(m.transcripts)-1]
		m.mu.Unlock()
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not save transcript")
		return
	}
	m.mu.Unlock()
	mediaWriteJSON(w, http.StatusCreated, rec)
}

func (m *mediaSubsystem) handleListAttachments(w http.ResponseWriter, r *http.Request) {
	ws := strings.TrimSpace(r.URL.Query().Get("workspace"))
	threadID := strings.TrimSpace(r.URL.Query().Get("thread_id"))
	m.mu.Lock()
	defer m.mu.Unlock()
	items := make([]mediaAttachmentRecord, 0)
	for _, a := range m.attachments {
		if ws != "" && a.Workspace != ws {
			continue
		}
		if threadID != "" && a.ThreadID != threadID {
			continue
		}
		items = append(items, a)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt.After(items[j].CreatedAt) })
	mediaWriteJSON(w, http.StatusOK, items)
}

type uploadAttachmentJSONRequest struct {
	SessionID   string `json:"session_id"`
	ThreadID    string `json:"thread_id"`
	Workspace   string `json:"workspace"`
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	Source      string `json:"source"`
	DataBase64  string `json:"data_base64"`
}

func (m *mediaSubsystem) handleUploadAttachment(w http.ResponseWriter, r *http.Request) {
	var filename, contentType, workspace, threadID, sessionID, source string
	var data []byte

	ctHeader := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ctHeader, "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, mediaMaxBodyBytes)
		if err := r.ParseMultipartForm(mediaMaxAttachmentBytes); err != nil {
			mediaWriteDecodeError(w, err)
			return
		}
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()
		f, hdr, err := r.FormFile("file")
		if err != nil {
			mediaWriteJSONError(w, http.StatusBadRequest, "file field is required")
			return
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, mediaMaxAttachmentBytes+1))
		if err != nil {
			mediaWriteJSONError(w, http.StatusBadRequest, "could not read uploaded file")
			return
		}
		if len(raw) > mediaMaxAttachmentBytes {
			mediaWriteJSONError(w, http.StatusRequestEntityTooLarge, "attachment exceeds 2 MiB limit")
			return
		}
		data = raw
		filename = hdr.Filename
		contentType = hdr.Header.Get("Content-Type")
		workspace = r.FormValue("workspace")
		threadID = r.FormValue("thread_id")
		sessionID = r.FormValue("session_id")
		source = r.FormValue("source")
	} else {
		var req uploadAttachmentJSONRequest
		if err := mediaDecodeJSONBody(w, r, mediaMaxBodyBytes, &req); err != nil {
			mediaWriteDecodeError(w, err)
			return
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.DataBase64))
		if err != nil {
			decoded, err = decodeBase64URLFlexible(req.DataBase64)
			if err != nil {
				mediaWriteJSONError(w, http.StatusBadRequest, "invalid data_base64")
				return
			}
		}
		if len(decoded) > mediaMaxAttachmentBytes {
			mediaWriteJSONError(w, http.StatusRequestEntityTooLarge, "attachment exceeds 2 MiB limit")
			return
		}
		data = decoded
		filename = req.Filename
		contentType = req.ContentType
		workspace = req.Workspace
		threadID = req.ThreadID
		sessionID = req.SessionID
		source = req.Source
	}

	if len(data) == 0 {
		mediaWriteJSONError(w, http.StatusBadRequest, "attachment is empty")
		return
	}
	cleanCT := normalizeAttachmentContentType(contentType, data)
	if !mediaAllowedAttachmentTypes[cleanCT] {
		mediaWriteJSONError(w, http.StatusBadRequest, "unsupported attachment media type: "+cleanCT)
		return
	}
	cleanName := sanitizeFilename(filename)
	src := strings.ToLower(strings.TrimSpace(source))
	switch src {
	case "upload", "snapshot", "fallback_upload":
	default:
		src = "upload"
	}

	id, err := mediaRandomID(12)
	if err != nil {
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not create attachment id")
		return
	}
	sum := sha256.Sum256(data)
	rec := mediaAttachmentRecord{
		ID:          id,
		SessionID:   strings.TrimSpace(sessionID),
		ThreadID:    sanitizeLabel(threadID, "inbox", 80),
		Workspace:   sanitizeLabel(workspace, "personal", 64),
		Filename:    cleanName,
		ContentType: cleanCT,
		SizeBytes:   int64(len(data)),
		SHA256:      hex.EncodeToString(sum[:]),
		Source:      src,
		CreatedAt:   m.now().UTC(),
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.attachments) >= mediaMaxAttachmentsCount {
		mediaWriteJSONError(w, http.StatusTooManyRequests, "attachment count limit reached")
		return
	}
	var totalBytes int64
	for _, a := range m.attachments {
		totalBytes += a.SizeBytes
	}
	if totalBytes+rec.SizeBytes > mediaMaxAttachmentsTotal {
		mediaWriteJSONError(w, http.StatusInsufficientStorage, "attachment storage quota exceeded")
		return
	}
	if err := mediaPrepareDataDir(m.attachDir); err != nil {
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not prepare attachment directory")
		return
	}
	blobPath := filepath.Join(m.attachDir, id+".bin")
	if err := mediaAtomicWriteFile(blobPath, data); err != nil {
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not store attachment")
		return
	}
	m.attachments[id] = rec
	if err := m.persistLocked(); err != nil {
		delete(m.attachments, id)
		_ = os.Remove(blobPath)
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not save attachment metadata")
		return
	}
	m.controls.recordActivity("media_attachment", fmt.Sprintf("Saved %s attachment %q (%s, %d bytes)", src, cleanName, cleanCT, len(data)))
	mediaWriteJSON(w, http.StatusCreated, rec)
}

func (m *mediaSubsystem) handleAttachmentItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/media/attachments/"), "/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || parts[0] == "" {
		mediaWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	id := parts[0]
	if !isSafeHexID(id) {
		mediaWriteJSONError(w, http.StatusNotFound, "attachment not found")
		return
	}
	if len(parts) == 2 && parts[1] == "delete" && r.Method == http.MethodPost {
		m.deleteAttachment(w, id)
		return
	}
	if len(parts) != 1 {
		mediaWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	switch r.Method {
	case http.MethodDelete:
		m.deleteAttachment(w, id)
	case http.MethodGet:
		m.getAttachment(w, id)
	default:
		w.Header().Set("Allow", "GET, DELETE")
		mediaWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (m *mediaSubsystem) getAttachment(w http.ResponseWriter, id string) {
	m.mu.Lock()
	rec, ok := m.attachments[id]
	m.mu.Unlock()
	if !ok {
		mediaWriteJSONError(w, http.StatusNotFound, "attachment not found")
		return
	}
	blobPath := filepath.Join(m.attachDir, id+".bin")
	fi, err := os.Lstat(blobPath)
	if err != nil {
		mediaWriteJSONError(w, http.StatusNotFound, "attachment file missing")
		return
	}
	if err := mediaCheckOwnedRegularFile(fi, "attachment"); err != nil {
		mediaWriteJSONError(w, http.StatusInternalServerError, "invalid attachment file")
		return
	}
	f, err := os.OpenFile(blobPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		mediaWriteJSONError(w, http.StatusNotFound, "attachment unreadable")
		return
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || mediaCheckOwnedRegularFile(opened, "attachment") != nil {
		mediaWriteJSONError(w, http.StatusInternalServerError, "invalid attachment file")
		return
	}
	w.Header().Set("Content-Type", rec.ContentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, rec.Filename))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, io.LimitReader(f, mediaMaxAttachmentBytes))
}

func (m *mediaSubsystem) deleteAttachment(w http.ResponseWriter, id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	prev, ok := m.attachments[id]
	if !ok {
		mediaWriteJSONError(w, http.StatusNotFound, "attachment not found")
		return
	}
	delete(m.attachments, id)
	if err := m.persistLocked(); err != nil {
		m.attachments[id] = prev
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not delete attachment")
		return
	}
	_ = os.Remove(filepath.Join(m.attachDir, id+".bin"))
	m.controls.recordActivity("media_attachment_deleted", fmt.Sprintf("Deleted attachment %q", prev.Filename))
	mediaWriteJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
}

// --- Shared self-contained media helpers ---

func mediaAuthorizeBearer(r *http.Request, want string) bool {
	if want == "" {
		return false
	}
	auth := r.Header.Get("Authorization")
	scheme, token, ok := strings.Cut(auth, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return false
	}
	return len(token) == len(want) && subtle.ConstantTimeCompare([]byte(token), []byte(want)) == 1
}

func mediaWriteUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	mediaWriteJSONError(w, http.StatusUnauthorized, "unauthorized")
}

func mediaWriteJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		mediaWriteJSONError(w, http.StatusInternalServerError, "failed to encode response")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func mediaWriteJSONError(w http.ResponseWriter, status int, msg string) {
	data, _ := json.Marshal(map[string]string{"error": msg})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func mediaDecodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("request body must contain a single json object")
	}
	return nil
}

func mediaWriteDecodeError(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		mediaWriteJSONError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	mediaWriteJSONError(w, http.StatusBadRequest, "invalid json body")
}

func mediaRandomID(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func mediaPrepareDataDir(absDir string) error {
	fi, err := os.Lstat(absDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat media directory: %w", err)
		}
		if err := os.MkdirAll(absDir, 0o700); err != nil {
			return fmt.Errorf("create media directory: %w", err)
		}
	} else if err := mediaCheckOwnedDir(fi, "media directory"); err != nil {
		return err
	}
	fi, err = os.Lstat(absDir)
	if err != nil {
		return fmt.Errorf("stat media directory: %w", err)
	}
	return mediaCheckOwnedDir(fi, "media directory")
}

func mediaCheckOwnedDir(fi os.FileInfo, label string) error {
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s must not be a symlink", label)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s must be a directory", label)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s must not be group- or world-accessible (mode %04o)", label, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%s must be owned by current user", label)
	}
	return nil
}

func mediaCheckOwnedRegularFile(fi os.FileInfo, label string) error {
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s must not be a symlink", label)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s must be a regular file", label)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s must not be group- or world-accessible (mode %04o)", label, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%s must be owned by current user", label)
	}
	return nil
}

func mediaAtomicWriteFile(target string, data []byte) error {
	dir := filepath.Dir(target)
	if fi, err := os.Lstat(dir); err != nil {
		return err
	} else if err := mediaCheckOwnedDir(fi, "media directory"); err != nil {
		return err
	}
	if fi, err := os.Lstat(target); err == nil {
		if err := mediaCheckOwnedRegularFile(fi, "media target file"); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.CreateTemp(dir, ".media-*.tmp")
	if err != nil {
		return err
	}
	tmpName := f.Name()
	defer os.Remove(tmpName)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, target)
}

func sanitizeLabel(raw, fallback string, maxLen int) string {
	clean := strings.TrimSpace(strings.ReplaceAll(raw, "\x00", ""))
	if clean == "" {
		return fallback
	}
	return truncateUTF8(clean, maxLen)
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}

func sanitizeFilename(raw string) string {
	base := filepath.Base(strings.TrimSpace(raw))
	var b strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
			if b.Len() >= 80 {
				break
			}
		}
	}
	out := strings.TrimLeft(b.String(), ".")
	if out == "" {
		return "attachment.bin"
	}
	return out
}

func normalizeAttachmentContentType(declared string, data []byte) string {
	base := strings.ToLower(strings.TrimSpace(strings.Split(declared, ";")[0]))
	sniffed := strings.ToLower(strings.TrimSpace(strings.Split(http.DetectContentType(data), ";")[0]))
	// Never trust text/html or SVG even if declared otherwise.
	if sniffed == "text/html" || strings.Contains(sniffed, "svg") || base == "text/html" || strings.Contains(base, "svg") {
		return "text/html"
	}
	if base == "text/markdown" || base == "text/csv" || base == "application/json" {
		if sniffed == "text/plain" {
			return base
		}
	}
	if mediaAllowedAttachmentTypes[sniffed] {
		return sniffed
	}
	if mediaAllowedAttachmentTypes[base] {
		return base
	}
	return sniffed
}

func normalizeTranscriptRole(raw, evType string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "owner", "user":
		return "owner"
	case "assistant":
		return "assistant"
	case "outcome":
		return "outcome"
	default:
		if evType == "outcome" {
			return "outcome"
		}
		return "owner"
	}
}

func normalizeTranscriptModality(raw, evType string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "text", "speech", "attachment", "outcome":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		if evType == "outcome" {
			return "outcome"
		}
		return "text"
	}
}

func isSafeHexID(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}
