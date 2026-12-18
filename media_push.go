package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	pushStoreFileLimit    = 2 << 20
	pushMaxBodyBytes      = 16 * 1024
	pushMaxSubscriptions  = 32
	pushMaxAuditRecords   = 100
	pushDefaultTTLSeconds = 300
	pushMaxPayloadBytes   = 3072
	pushDefaultSubject    = "https://continuant.invalid"
	pushRecordSize        = 4096
)

// PushEvent describes a notification candidate for owner subscriptions.
// PrivateTitle and PrivateBody are stripped before encryption unless a
// subscription explicitly opts in to lock-screen previews.
type PushEvent struct {
	Urgency      string `json:"urgency"` // critical | important | normal | background
	Tag          string `json:"tag"`     // deduplication key
	View         string `json:"view"`    // inbox | tasks | memory | workspace | activity | connections
	ThreadID     string `json:"thread_id,omitempty"`
	PrivateTitle string `json:"private_title,omitempty"`
	PrivateBody  string `json:"private_body,omitempty"`
}

// PushDeliveryResult captures the outcome of a push attempt for one subscription.
type PushDeliveryResult struct {
	SubscriptionID string    `json:"subscription_id"`
	DeviceLabel    string    `json:"device_label,omitempty"`
	Status         string    `json:"status"` // queued_local_only | sent | suppressed_quiet_hours | deferred_to_digest | background_only | expired_removed | failed
	HTTPStatus     int       `json:"http_status,omitempty"`
	EncryptedBytes int       `json:"encrypted_bytes,omitempty"`
	LockScreenSafe bool      `json:"lockscreen_safe"`
	Error          string    `json:"error,omitempty"`
	At             time.Time `json:"at"`
}

// PushDispatchReport summarizes a NotifyPush or test push invocation.
type PushDispatchReport struct {
	Urgency             string               `json:"urgency"`
	Tag                 string               `json:"tag"`
	ExternalPushAllowed bool                 `json:"external_push_allowed"`
	DispatchEnabled     bool                 `json:"dispatch_enabled"`
	Results             []PushDeliveryResult `json:"results"`
}

type pushQuietHours struct {
	Enabled   bool `json:"enabled"`
	StartHour int  `json:"start_hour"` // 0..23 UTC
	EndHour   int  `json:"end_hour"`   // 0..23 UTC
}

type pushSubscriptionRecord struct {
	ID                string    `json:"id"`
	Endpoint          string    `json:"endpoint"`
	P256DH            string    `json:"p256dh"`
	Auth              string    `json:"auth"`
	DeviceLabel       string    `json:"device_label"`
	LockScreenPreview bool      `json:"lockscreen_preview"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

type pushSubscriptionView struct {
	ID                string    `json:"id"`
	EndpointOrigin    string    `json:"endpoint_origin"`
	DeviceLabel       string    `json:"device_label"`
	LockScreenPreview bool      `json:"lockscreen_preview"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

type pushDiskState struct {
	VAPIDPublic   string                   `json:"vapid_public"`
	VAPIDPrivate  string                   `json:"vapid_private"`
	DispatchOn    bool                     `json:"dispatch_enabled"`
	QuietHours    pushQuietHours           `json:"quiet_hours"`
	Subscriptions []pushSubscriptionRecord `json:"subscriptions"`
	Recent        []PushDeliveryResult     `json:"recent,omitempty"`
}

type pushManager struct {
	mu                sync.Mutex
	path              string
	now               func() time.Time
	allowExternalPush bool
	subject           string
	transport         http.RoundTripper
	customTransport   bool
	onActivity        func(kind, summary string)

	vapidKey      *ecdsa.PrivateKey
	vapidPublic   string
	dispatchOn    bool
	quietHours    pushQuietHours
	subscriptions map[string]pushSubscriptionRecord
	recent        []PushDeliveryResult
}

func newPushManager(dir string, cfg MediaMountConfig, onActivity func(kind, summary string)) (*pushManager, error) {
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	subject := strings.TrimSpace(cfg.PushSubject)
	if subject == "" {
		subject = pushDefaultSubject
	}
	if !strings.HasPrefix(subject, "https://") && !strings.HasPrefix(subject, "mailto:") {
		return nil, errors.New("push subject must be an https:// or mailto: URI")
	}

	m := &pushManager{
		path:              filepath.Join(dir, "push.json"),
		now:               nowFn,
		allowExternalPush: cfg.AllowExternalPush,
		subject:           subject,
		transport:         cfg.PushTransport,
		customTransport:   cfg.PushTransport != nil,
		onActivity:        onActivity,
		subscriptions:     make(map[string]pushSubscriptionRecord),
	}

	if err := m.loadOrInit(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *pushManager) loadOrInit() error {
	fi, err := os.Lstat(m.path)
	if err == nil {
		if err := mediaCheckOwnedRegularFile(fi, "push store"); err != nil {
			return err
		}
		f, err := os.OpenFile(m.path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return fmt.Errorf("open push store: %w", err)
		}
		defer f.Close()
		opened, err := f.Stat()
		if err != nil {
			return err
		}
		if err := mediaCheckOwnedRegularFile(opened, "push store"); err != nil {
			return err
		}
		var disk pushDiskState
		dec := json.NewDecoder(io.LimitReader(f, pushStoreFileLimit+1))
		if err := dec.Decode(&disk); err != nil {
			return fmt.Errorf("decode push store: %w", err)
		}
		if opened.Size() > pushStoreFileLimit || dec.Decode(new(any)) != io.EOF {
			return errors.New("invalid push store size or trailing data")
		}
		key, pubB64, err := decodeVAPIDKey(disk.VAPIDPrivate, disk.VAPIDPublic)
		if err != nil {
			return fmt.Errorf("decode vapid key: %w", err)
		}
		m.vapidKey = key
		m.vapidPublic = pubB64
		m.dispatchOn = disk.DispatchOn && m.allowExternalPush
		m.quietHours = disk.QuietHours
		for _, sub := range disk.Subscriptions {
			if sub.ID != "" && sub.Endpoint != "" {
				m.subscriptions[sub.ID] = sub
			}
		}
		m.recent = disk.Recent
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat push store: %w", err)
	}

	key, pubB64, err := generateVAPIDKey()
	if err != nil {
		return fmt.Errorf("generate vapid key: %w", err)
	}
	m.vapidKey = key
	m.vapidPublic = pubB64
	m.dispatchOn = false // Never enable external network effects by default.
	if err := m.persistLocked(); err != nil && !errors.Is(err, os.ErrPermission) {
		return err
	}
	return nil
}

func generateVAPIDKey() (*ecdsa.PrivateKey, string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	ecdhPriv, err := priv.ECDH()
	if err != nil {
		return nil, "", err
	}
	pubBytes := ecdhPriv.PublicKey().Bytes() // 65-byte uncompressed 0x04 || X || Y
	return priv, base64.RawURLEncoding.EncodeToString(pubBytes), nil
}

func encodeVAPIDPrivate(priv *ecdsa.PrivateKey) (string, error) {
	ecdhPriv, err := priv.ECDH()
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(ecdhPriv.Bytes()), nil
}

func decodeVAPIDKey(privB64, pubB64 string) (*ecdsa.PrivateKey, string, error) {
	rawPriv, err := base64.RawURLEncoding.DecodeString(privB64)
	if err != nil || len(rawPriv) != 32 {
		return nil, "", errors.New("invalid vapid private key")
	}
	ecdhPriv, err := ecdh.P256().NewPrivateKey(rawPriv)
	if err != nil {
		return nil, "", err
	}
	pubBytes := ecdhPriv.PublicKey().Bytes()
	wantPub := base64.RawURLEncoding.EncodeToString(pubBytes)
	if pubB64 != "" && pubB64 != wantPub {
		return nil, "", errors.New("vapid public key mismatch")
	}
	x := new(big.Int).SetBytes(pubBytes[1:33])
	y := new(big.Int).SetBytes(pubBytes[33:65])
	d := new(big.Int).SetBytes(rawPriv)
	priv := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y},
		D:         d,
	}
	return priv, wantPub, nil
}

func (m *pushManager) persistLocked() error {
	privB64, err := encodeVAPIDPrivate(m.vapidKey)
	if err != nil {
		return err
	}
	subs := make([]pushSubscriptionRecord, 0, len(m.subscriptions))
	for _, s := range m.subscriptions {
		subs = append(subs, s)
	}
	sort.Slice(subs, func(i, j int) bool { return subs[i].CreatedAt.Before(subs[j].CreatedAt) })
	if len(m.recent) > pushMaxAuditRecords {
		m.recent = m.recent[len(m.recent)-pushMaxAuditRecords:]
	}
	disk := pushDiskState{
		VAPIDPublic:   m.vapidPublic,
		VAPIDPrivate:  privB64,
		DispatchOn:    m.dispatchOn,
		QuietHours:    m.quietHours,
		Subscriptions: subs,
		Recent:        m.recent,
	}
	b, err := json.Marshal(disk)
	if err != nil {
		return err
	}
	if len(b)+1 > pushStoreFileLimit {
		return errors.New("push store full")
	}
	return mediaAtomicWriteFile(m.path, append(b, '\n'))
}

func (m *pushManager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/api/push/config":
		switch r.Method {
		case http.MethodGet:
			m.handleGetConfig(w)
		case http.MethodPost:
			m.handleUpdateConfig(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			mediaWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case p == "/api/push/subscriptions":
		switch r.Method {
		case http.MethodGet:
			m.handleGetConfig(w)
		case http.MethodPost:
			m.handleUpsertSubscription(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			mediaWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case strings.HasPrefix(p, "/api/push/subscriptions/"):
		rest := strings.TrimPrefix(p, "/api/push/subscriptions/")
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) == 1 && parts[0] != "" && r.Method == http.MethodDelete {
			m.handleRevokeSubscription(w, parts[0])
			return
		}
		if len(parts) == 2 && parts[0] != "" && parts[1] == "revoke" && r.Method == http.MethodPost {
			m.handleRevokeSubscription(w, parts[0])
			return
		}
		mediaWriteJSONError(w, http.StatusNotFound, "not found")
	case p == "/api/push/test":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			mediaWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		m.handleTestPush(w, r)
	default:
		mediaWriteJSONError(w, http.StatusNotFound, "not found")
	}
}

type pushConfigResponse struct {
	VAPIDPublicKey           string                 `json:"vapid_public_key"`
	ExternalPushAllowed      bool                   `json:"external_push_allowed"`
	DispatchEnabled          bool                   `json:"dispatch_enabled"`
	LockScreenPreviewDefault bool                   `json:"lockscreen_preview_default"`
	QuietHours               pushQuietHours         `json:"quiet_hours"`
	Subscriptions            []pushSubscriptionView `json:"subscriptions"`
	Recent                   []PushDeliveryResult   `json:"recent"`
}

func (m *pushManager) configViewLocked() pushConfigResponse {
	views := make([]pushSubscriptionView, 0, len(m.subscriptions))
	for _, s := range m.subscriptions {
		origin := s.Endpoint
		if u, err := url.Parse(s.Endpoint); err == nil && u.Host != "" {
			origin = u.Scheme + "://" + u.Host
		}
		views = append(views, pushSubscriptionView{
			ID:                s.ID,
			EndpointOrigin:    origin,
			DeviceLabel:       s.DeviceLabel,
			LockScreenPreview: s.LockScreenPreview,
			CreatedAt:         s.CreatedAt,
			UpdatedAt:         s.UpdatedAt,
		})
	}
	sort.Slice(views, func(i, j int) bool { return views[i].CreatedAt.Before(views[j].CreatedAt) })
	recent := make([]PushDeliveryResult, len(m.recent))
	copy(recent, m.recent)
	return pushConfigResponse{
		VAPIDPublicKey:           m.vapidPublic,
		ExternalPushAllowed:      m.allowExternalPush,
		DispatchEnabled:          m.dispatchOn && m.allowExternalPush,
		LockScreenPreviewDefault: false,
		QuietHours:               m.quietHours,
		Subscriptions:            views,
		Recent:                   recent,
	}
}

func (m *pushManager) handleGetConfig(w http.ResponseWriter) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mediaWriteJSON(w, http.StatusOK, m.configViewLocked())
}

type updatePushConfigRequest struct {
	DispatchEnabled *bool           `json:"dispatch_enabled"`
	QuietHours      *pushQuietHours `json:"quiet_hours"`
}

func (m *pushManager) handleUpdateConfig(w http.ResponseWriter, r *http.Request) {
	var req updatePushConfigRequest
	if err := mediaDecodeJSONBody(w, r, pushMaxBodyBytes, &req); err != nil {
		mediaWriteDecodeError(w, err)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if req.DispatchEnabled != nil {
		if *req.DispatchEnabled && !m.allowExternalPush {
			mediaWriteJSONError(w, http.StatusForbidden, "external push delivery is disabled by server configuration")
			return
		}
		m.dispatchOn = *req.DispatchEnabled
	}
	if req.QuietHours != nil {
		qh := *req.QuietHours
		if qh.StartHour < 0 || qh.StartHour > 23 || qh.EndHour < 0 || qh.EndHour > 23 {
			mediaWriteJSONError(w, http.StatusBadRequest, "quiet hours must use UTC hours 0-23")
			return
		}
		m.quietHours = qh
	}
	if err := m.persistLocked(); err != nil {
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not save push configuration")
		return
	}
	if m.onActivity != nil {
		m.onActivity("push_config", fmt.Sprintf("Updated Web Push configuration (dispatch=%v, quiet_hours=%v)", m.dispatchOn, m.quietHours.Enabled))
	}
	mediaWriteJSON(w, http.StatusOK, m.configViewLocked())
}

type upsertSubscriptionRequest struct {
	Endpoint string `json:"endpoint"`
	Keys     struct {
		P256DH string `json:"p256dh"`
		Auth   string `json:"auth"`
	} `json:"keys"`
	DeviceLabel       string `json:"device_label"`
	LockScreenPreview bool   `json:"lockscreen_preview"`
}

func (m *pushManager) validatePushEndpoint(raw string) (*url.URL, error) {
	if m.customTransport {
		// Still enforce HTTPS and reject control characters / credentials even with test transports.
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || len(trimmed) > webMaxURLBytes || webHasControlChar(trimmed) {
			return nil, errors.New("invalid push endpoint")
		}
		u, err := url.Parse(trimmed)
		if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.User != nil {
			return nil, errors.New("push endpoint must be a valid https URL without credentials")
		}
		return u, nil
	}
	return validatePublicHTTPSURL(raw)
}

func decodeBase64URLFlexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty base64url value")
	}
	s = strings.TrimRight(s, "=")
	return base64.RawURLEncoding.DecodeString(s)
}

func validateSubscriptionKeys(p256dhB64, authB64 string) ([]byte, []byte, error) {
	pubBytes, err := decodeBase64URLFlexible(p256dhB64)
	if err != nil || len(pubBytes) != 65 || pubBytes[0] != 0x04 {
		return nil, nil, errors.New("p256dh must be a valid uncompressed P-256 public key")
	}
	if _, err := ecdh.P256().NewPublicKey(pubBytes); err != nil {
		return nil, nil, errors.New("p256dh is not a valid point on P-256")
	}
	authBytes, err := decodeBase64URLFlexible(authB64)
	if err != nil || len(authBytes) != 16 {
		return nil, nil, errors.New("auth secret must be 16 bytes")
	}
	return pubBytes, authBytes, nil
}

func (m *pushManager) handleUpsertSubscription(w http.ResponseWriter, r *http.Request) {
	var req upsertSubscriptionRequest
	if err := mediaDecodeJSONBody(w, r, pushMaxBodyBytes, &req); err != nil {
		mediaWriteDecodeError(w, err)
		return
	}
	parsedURL, err := m.validatePushEndpoint(req.Endpoint)
	if err != nil {
		mediaWriteJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	pubBytes, authBytes, err := validateSubscriptionKeys(req.Keys.P256DH, req.Keys.Auth)
	if err != nil {
		mediaWriteJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	label := sanitizeLabel(req.DeviceLabel, "Console device", 80)

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now().UTC()
	var existingID string
	for id, sub := range m.subscriptions {
		if sub.Endpoint == parsedURL.String() {
			existingID = id
			break
		}
	}
	if existingID == "" && len(m.subscriptions) >= pushMaxSubscriptions {
		mediaWriteJSONError(w, http.StatusTooManyRequests, "subscription limit reached")
		return
	}
	id := existingID
	createdAt := now
	if id == "" {
		id, err = mediaRandomID(12)
		if err != nil {
			mediaWriteJSONError(w, http.StatusInternalServerError, "could not create subscription id")
			return
		}
	} else {
		createdAt = m.subscriptions[id].CreatedAt
	}

	rec := pushSubscriptionRecord{
		ID:                id,
		Endpoint:          parsedURL.String(),
		P256DH:            base64.RawURLEncoding.EncodeToString(pubBytes),
		Auth:              base64.RawURLEncoding.EncodeToString(authBytes),
		DeviceLabel:       label,
		LockScreenPreview: req.LockScreenPreview,
		CreatedAt:         createdAt,
		UpdatedAt:         now,
	}
	prev, hadPrev := m.subscriptions[id]
	m.subscriptions[id] = rec
	if err := m.persistLocked(); err != nil {
		if hadPrev {
			m.subscriptions[id] = prev
		} else {
			delete(m.subscriptions, id)
		}
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not persist subscription")
		return
	}
	if m.onActivity != nil {
		m.onActivity("push_subscribe", fmt.Sprintf("Subscribed %s for private Web Push (lockscreen_preview=%v)", label, rec.LockScreenPreview))
	}
	mediaWriteJSON(w, http.StatusCreated, pushSubscriptionView{
		ID:                rec.ID,
		EndpointOrigin:    parsedURL.Scheme + "://" + parsedURL.Host,
		DeviceLabel:       rec.DeviceLabel,
		LockScreenPreview: rec.LockScreenPreview,
		CreatedAt:         rec.CreatedAt,
		UpdatedAt:         rec.UpdatedAt,
	})
}

func (m *pushManager) handleRevokeSubscription(w http.ResponseWriter, id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	prev, ok := m.subscriptions[id]
	if !ok {
		mediaWriteJSONError(w, http.StatusNotFound, "subscription not found")
		return
	}
	delete(m.subscriptions, id)
	if err := m.persistLocked(); err != nil {
		m.subscriptions[id] = prev
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not remove subscription")
		return
	}
	if m.onActivity != nil {
		m.onActivity("push_revoke", fmt.Sprintf("Revoked Web Push subscription %s (%s)", id, prev.DeviceLabel))
	}
	mediaWriteJSON(w, http.StatusOK, map[string]any{"revoked": true, "id": id})
}

func (m *pushManager) handleTestPush(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Urgency string `json:"urgency"`
		View    string `json:"view"`
		Tag     string `json:"tag"`
	}
	if r.ContentLength > 0 {
		if err := mediaDecodeJSONBody(w, r, pushMaxBodyBytes, &req); err != nil {
			mediaWriteDecodeError(w, err)
			return
		}
	}
	urgency := normalizePushUrgency(req.Urgency)
	if urgency == "" {
		urgency = "important"
	}
	view := sanitizeConsoleView(req.View)
	tag := strings.TrimSpace(req.Tag)
	if tag == "" {
		tag = "continuant-test"
	}
	report, err := m.Notify(r.Context(), PushEvent{
		Urgency:      urgency,
		Tag:          tag,
		View:         view,
		PrivateTitle: "Continuant test alert",
		PrivateBody:  "Private test payload (hidden on lock screens by default).",
	})
	if err != nil {
		mediaWriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	mediaWriteJSON(w, http.StatusOK, report)
}

func normalizePushUrgency(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "important", "normal", "background":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return ""
	}
}

func sanitizeConsoleView(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "inbox", "tasks", "memory", "workspace", "activity", "connections":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "inbox"
	}
}

func (m *pushManager) inQuietHoursLocked(now time.Time) bool {
	if !m.quietHours.Enabled {
		return false
	}
	h := now.UTC().Hour()
	start, end := m.quietHours.StartHour, m.quietHours.EndHour
	if start == end {
		return true
	}
	if start < end {
		return h >= start && h < end
	}
	return h >= start || h < end
}

// buildSafePushPayload strips private content unless subscription explicitly opted into previews.
func buildSafePushPayload(event PushEvent, allowLockScreenPreview bool) ([]byte, bool, error) {
	urgency := normalizePushUrgency(event.Urgency)
	if urgency == "" {
		urgency = "important"
	}
	tag := strings.TrimSpace(event.Tag)
	if tag == "" {
		tag = "continuant-update"
	}
	if len(tag) > 64 {
		tag = tag[:64]
	}
	view := sanitizeConsoleView(event.View)

	payload := map[string]any{
		"type":       "update",
		"urgency":    urgency,
		"tag":        tag,
		"view":       view,
		"private":    true,
		"lockscreen": "hidden",
		"title":      "Continuant",
		"body":       "New private update — open console to view.",
	}
	if urgency == "critical" {
		payload["body"] = "Urgent private alert — open console to view."
	}
	lockScreenSafe := true
	if allowLockScreenPreview && strings.TrimSpace(event.PrivateBody) != "" {
		payload["private"] = false
		payload["lockscreen"] = "preview"
		if strings.TrimSpace(event.PrivateTitle) != "" {
			payload["title"] = truncateUTF8(strings.TrimSpace(event.PrivateTitle), 80)
		}
		payload["body"] = truncateUTF8(strings.TrimSpace(event.PrivateBody), 140)
		lockScreenSafe = false
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, true, err
	}
	if len(b) > pushMaxPayloadBytes {
		return nil, true, errors.New("push payload too large")
	}
	return b, lockScreenSafe, nil
}

// Notify evaluates urgency/quiet hours, builds lock-screen-safe RFC 8291 encrypted payloads,
// and delivers externally ONLY when AllowExternalPush and owner dispatch_enabled are both true.
func (m *pushManager) Notify(ctx context.Context, event PushEvent) (PushDispatchReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	urgency := normalizePushUrgency(event.Urgency)
	if urgency == "" {
		urgency = "important"
	}
	tag := strings.TrimSpace(event.Tag)
	if tag == "" {
		tag = "continuant-update"
	}

	m.mu.Lock()
	now := m.now().UTC()
	inQuiet := m.inQuietHoursLocked(now)
	canDispatch := m.allowExternalPush && m.dispatchOn
	vapidKey := m.vapidKey
	vapidPub := m.vapidPublic
	subs := make([]pushSubscriptionRecord, 0, len(m.subscriptions))
	for _, sub := range m.subscriptions {
		subs = append(subs, sub)
	}
	m.mu.Unlock()

	sort.Slice(subs, func(i, j int) bool { return subs[i].ID < subs[j].ID })
	report := PushDispatchReport{
		Urgency:             urgency,
		Tag:                 tag,
		ExternalPushAllowed: m.allowExternalPush,
		DispatchEnabled:     canDispatch,
		Results:             make([]PushDeliveryResult, 0, len(subs)),
	}

	var expiredIDs []string
	for _, sub := range subs {
		res := PushDeliveryResult{
			SubscriptionID: sub.ID,
			DeviceLabel:    sub.DeviceLabel,
			LockScreenSafe: !sub.LockScreenPreview,
			At:             now,
		}
		switch urgency {
		case "background":
			res.Status = "background_only"
			report.Results = append(report.Results, res)
			continue
		case "normal":
			res.Status = "deferred_to_digest"
			report.Results = append(report.Results, res)
			continue
		case "important":
			if inQuiet {
				res.Status = "suppressed_quiet_hours"
				report.Results = append(report.Results, res)
				continue
			}
		}

		plaintext, safe, err := buildSafePushPayload(event, sub.LockScreenPreview)
		if err != nil {
			res.Status = "failed"
			res.Error = err.Error()
			report.Results = append(report.Results, res)
			continue
		}
		res.LockScreenSafe = safe

		uaPub, authSecret, err := validateSubscriptionKeys(sub.P256DH, sub.Auth)
		if err != nil {
			res.Status = "failed"
			res.Error = err.Error()
			report.Results = append(report.Results, res)
			continue
		}
		ciphertext, err := encryptWebPushAES128GCM(plaintext, uaPub, authSecret, nil, nil)
		if err != nil {
			res.Status = "failed"
			res.Error = "encryption failed"
			report.Results = append(report.Results, res)
			continue
		}
		res.EncryptedBytes = len(ciphertext)

		if !canDispatch {
			// Default safe mode: encrypted and verified locally, zero external network side effects.
			res.Status = "queued_local_only"
			report.Results = append(report.Results, res)
			continue
		}

		status, sendErr := m.sendEncryptedPush(ctx, sub.Endpoint, ciphertext, urgency, tag, vapidKey, vapidPub, now)
		res.HTTPStatus = status
		if sendErr != nil {
			res.Status = "failed"
			res.Error = sendErr.Error()
		} else if status == http.StatusNotFound || status == http.StatusGone {
			res.Status = "expired_removed"
			expiredIDs = append(expiredIDs, sub.ID)
		} else if status >= 200 && status < 300 {
			res.Status = "sent"
		} else {
			res.Status = "failed"
			res.Error = fmt.Sprintf("push service returned HTTP %d", status)
		}
		report.Results = append(report.Results, res)
	}

	m.mu.Lock()
	for _, id := range expiredIDs {
		delete(m.subscriptions, id)
	}
	m.recent = append(m.recent, report.Results...)
	_ = m.persistLocked()
	m.mu.Unlock()

	if m.onActivity != nil && len(report.Results) > 0 {
		m.onActivity("push_notify", fmt.Sprintf("Processed %d push notification(s) [urgency=%s, external=%v]", len(report.Results), urgency, canDispatch))
	}
	return report, nil
}

func (m *pushManager) sendEncryptedPush(ctx context.Context, endpoint string, body []byte, urgency, tag string, vapidKey *ecdsa.PrivateKey, vapidPub string, now time.Time) (int, error) {
	parsedURL, err := m.validatePushEndpoint(endpoint)
	if err != nil {
		return 0, err
	}
	aud := parsedURL.Scheme + "://" + parsedURL.Host
	jwtToken, err := signVAPIDJWT(aud, m.subject, now.Add(12*time.Hour), vapidKey)
	if err != nil {
		return 0, err
	}

	transport := m.transport
	var ownedTransport *http.Transport
	if transport == nil {
		fetcher := &webFetcher{}
		ownedTransport = &http.Transport{
			Proxy:                 nil, // Never bypass SSRF dial checks via proxy.
			DialContext:           fetcher.safeDialContext,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2:     true,
			DisableKeepAlives:     true,
			ResponseHeaderTimeout: 10 * time.Second,
		}
		defer ownedTransport.CloseIdleConnections()
		transport = ownedTransport
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects are not permitted for Web Push endpoints")
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, parsedURL.String(), bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Encoding", "aes128gcm")
	req.Header.Set("TTL", fmt.Sprintf("%d", pushDefaultTTLSeconds))
	req.Header.Set("Authorization", "vapid t="+jwtToken+", k="+vapidPub)
	switch urgency {
	case "critical":
		req.Header.Set("Urgency", "high")
	case "important":
		req.Header.Set("Urgency", "normal")
	default:
		req.Header.Set("Urgency", "low")
	}
	if topic := sanitizeTopic(tag); topic != "" {
		req.Header.Set("Topic", topic)
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, nil
}

func sanitizeTopic(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
			if b.Len() == 32 {
				break
			}
		}
	}
	return b.String()
}

// signVAPIDJWT builds an RFC 8292 ES256 VAPID JSON Web Token using Go stdlib.
func signVAPIDJWT(aud, sub string, exp time.Time, priv *ecdsa.PrivateKey) (string, error) {
	headerBytes, _ := json.Marshal(map[string]string{"typ": "JWT", "alg": "ES256"})
	claimsBytes, _ := json.Marshal(map[string]any{
		"aud": aud,
		"exp": exp.Unix(),
		"sub": sub,
	})
	signingInput := base64.RawURLEncoding.EncodeToString(headerBytes) + "." + base64.RawURLEncoding.EncodeToString(claimsBytes)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return "", err
	}
	var sig [64]byte
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig[:]), nil
}

// encryptWebPushAES128GCM implements RFC 8291 + RFC 8188 (aes128gcm) content encryption.
// Optional salt (16B) and asPriv may be supplied for deterministic RFC test-vector verification.
func encryptWebPushAES128GCM(plaintext, uaPublicBytes, authSecret, salt []byte, asPriv *ecdh.PrivateKey) ([]byte, error) {
	if len(uaPublicBytes) != 65 || uaPublicBytes[0] != 0x04 {
		return nil, errors.New("invalid ua public key")
	}
	if len(authSecret) != 16 {
		return nil, errors.New("invalid auth secret")
	}
	uaPub, err := ecdh.P256().NewPublicKey(uaPublicBytes)
	if err != nil {
		return nil, err
	}
	if asPriv == nil {
		asPriv, err = ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
	}
	asPubBytes := asPriv.PublicKey().Bytes()
	ecdhSecret, err := asPriv.ECDH(uaPub)
	if err != nil {
		return nil, err
	}

	if salt == nil {
		salt = make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return nil, err
		}
	} else if len(salt) != 16 {
		return nil, errors.New("salt must be 16 bytes")
	}

	// RFC 8291 Section 3.3:
	// key_info = "WebPush: info" || 0x00 || ua_public || as_public
	var keyInfo bytes.Buffer
	keyInfo.WriteString("WebPush: info")
	keyInfo.WriteByte(0x00)
	keyInfo.Write(uaPublicBytes)
	keyInfo.Write(asPubBytes)

	prkKey, err := hkdf.Extract(sha256.New, ecdhSecret, authSecret)
	if err != nil {
		return nil, err
	}
	ikm, err := hkdf.Expand(sha256.New, prkKey, keyInfo.String(), 32)
	if err != nil {
		return nil, err
	}

	// RFC 8188 content encryption key (16 bytes) and nonce (12 bytes):
	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		return nil, err
	}
	cek, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		return nil, err
	}
	nonce, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	// Final record delimiter 0x02 per RFC 8188 Section 2.
	record := make([]byte, len(plaintext)+1)
	copy(record, plaintext)
	record[len(plaintext)] = 0x02
	ciphertext := gcm.Seal(nil, nonce, record, nil)

	// RFC 8188 coding header: salt(16) || rs(4) || idlen(1=65) || keyid(65) || ciphertext
	out := make([]byte, 0, 16+4+1+len(asPubBytes)+len(ciphertext))
	out = append(out, salt...)
	var rsBuf [4]byte
	binary.BigEndian.PutUint32(rsBuf[:], pushRecordSize)
	out = append(out, rsBuf[:]...)
	out = append(out, byte(len(asPubBytes)))
	out = append(out, asPubBytes...)
	out = append(out, ciphertext...)
	return out, nil
}

// decryptWebPushAES128GCM decrypts an RFC 8291 + RFC 8188 payload for receiver verification/testing.
func decryptWebPushAES128GCM(encoded []byte, uaPriv *ecdh.PrivateKey, authSecret []byte) ([]byte, error) {
	if len(encoded) < 16+4+1+65+17 {
		return nil, errors.New("ciphertext too short")
	}
	salt := encoded[:16]
	idLen := int(encoded[20])
	if idLen != 65 || len(encoded) < 21+idLen+17 {
		return nil, errors.New("invalid aes128gcm header")
	}
	asPubBytes := encoded[21 : 21+idLen]
	ciphertext := encoded[21+idLen:]

	asPub, err := ecdh.P256().NewPublicKey(asPubBytes)
	if err != nil {
		return nil, err
	}
	ecdhSecret, err := uaPriv.ECDH(asPub)
	if err != nil {
		return nil, err
	}
	uaPublicBytes := uaPriv.PublicKey().Bytes()

	var keyInfo bytes.Buffer
	keyInfo.WriteString("WebPush: info")
	keyInfo.WriteByte(0x00)
	keyInfo.Write(uaPublicBytes)
	keyInfo.Write(asPubBytes)

	prkKey, err := hkdf.Extract(sha256.New, ecdhSecret, authSecret)
	if err != nil {
		return nil, err
	}
	ikm, err := hkdf.Expand(sha256.New, prkKey, keyInfo.String(), 32)
	if err != nil {
		return nil, err
	}
	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		return nil, err
	}
	cek, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		return nil, err
	}
	nonce, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plainRecord, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}
	// Strip trailing 0x00 padding then 0x02 final delimiter.
	end := len(plainRecord)
	for end > 0 && plainRecord[end-1] == 0x00 {
		end--
	}
	if end == 0 || plainRecord[end-1] != 0x02 {
		return nil, errors.New("missing aes128gcm final record delimiter")
	}
	return plainRecord[:end-1], nil
}
