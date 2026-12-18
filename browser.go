package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/khoipm06/continuant/policy"
)

const (
	browserTokenEnvVar       = "CONTINUANT_BROWSER_TOKEN"
	browserOwnerTokenEnvVar  = "CONTINUANT_TOKEN"
	browserDeviceTokenEnvVar = "CONTINUANT_DEVICE_TOKEN"

	browserMinTokenBytes         = 24
	browserDefaultRequestTimeout = 45 * time.Second
	browserMaxRequestLifetime    = 60 * time.Second
	browserDefaultLeaseDuration  = 15 * time.Second
	browserMaxPollWait           = 20 * time.Second
	browserMaxPendingRequests    = 16

	browserMaxQueryBytes      = 1024
	browserMaxResultBodyBytes = 64 * 1024
	browserMaxIDBytes         = 128
	browserMaxErrorBytes      = 512
	browserMaxAcceptedTabs    = 12
	browserMaxReturnedTabs    = 3
	browserMaxFormattedTabs   = 5
	browserMaxTitleBytes      = 200
	browserMaxURLBytes        = 512
	browserMaxExcerptBytes    = 2400
	browserMaxEvidenceBytes   = 8192

	browserExtensionIDLen = 32
)

var (
	errBrowserUnavailable = errors.New("browser extension unavailable: timed out waiting for browser response")
	errBrowserOverloaded  = errors.New("browser broker overloaded: too many pending requests")

	browserBearerSecretRe = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{6,}`)
	browserKeyTokenRe     = regexp.MustCompile(`(?i)\b(sk-[A-Za-z0-9_-]{8,}|(?:api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|token|authorization|secret|password|passwd)\s*[:=]\s*[^\s,;]+)`)

	browserSensitiveQueryKeys = map[string]struct{}{
		"token":         {},
		"access_token":  {},
		"id_token":      {},
		"refresh_token": {},
		"api_key":       {},
		"apikey":        {},
		"key":           {},
		"secret":        {},
		"auth":          {},
		"authorization": {},
		"password":      {},
		"passwd":        {},
		"pwd":           {},
		"session":       {},
		"sessionid":     {},
		"sid":           {},
		"cookie":        {},
		"jwt":           {},
		"bearer":        {},
		"code":          {},
		"sig":           {},
		"signature":     {},
		"credential":    {},
		"credentials":   {},
	}
)

type browserPollResponse struct {
	ID              string `json:"id"`
	Query           string `json:"query"`
	OpenURL         string `json:"open_url,omitempty"`
	MaxTabs         int    `json:"max_tabs"`
	MaxExcerptBytes int    `json:"max_excerpt_bytes"`
	MaxTotalBytes   int    `json:"max_total_bytes"`
	DeadlineMS      int64  `json:"deadline_ms"`
	Generation      uint64 `json:"generation,omitempty"`
	SessionID       string `json:"session_id,omitempty"`
	TargetOrigin    string `json:"target_origin,omitempty"`
}

type browserTabResult struct {
	Title   string `json:"title"`
	URL     string `json:"url"`
	Origin  string `json:"origin"`
	Excerpt string `json:"excerpt"`
}

type browserResultPayload struct {
	ID               string             `json:"id"`
	Tabs             []browserTabResult `json:"tabs"`
	MatchedCount     int                `json:"matched_count"`
	ScannedCount     int                `json:"scanned_count"`
	PermittedOrigins int                `json:"permitted_origins"`
	Error            string             `json:"error"`
	Generation       uint64             `json:"generation,omitempty"`
	HandbackReason   string             `json:"handback_reason,omitempty"`
	HandbackURL      string             `json:"handback_url,omitempty"`
}

type browserResultOutcome struct {
	text           string
	handbackReason HandbackReason
	handbackURL    string
	err            error
}

type browserPendingRequest struct {
	id           string
	query        string
	openURL      string
	targetOrigin string
	sessionID    string
	generation   uint64
	expiresAt    time.Time
	leased       bool
	leasedUntil  time.Time
	resultCh     chan browserResultOutcome
}

type browserBrokerConfig struct {
	RequestTimeout time.Duration
	LeaseDuration  time.Duration
	MaxPollWait    time.Duration
	MaxPending     int
	Now            func() time.Time
	LoadTokens     func() (browserToken, ownerToken, deviceToken string)
	ControlGate    OwnerControlGate
}

type browserBroker struct {
	requestTimeout time.Duration
	leaseDuration  time.Duration
	maxPollWait    time.Duration
	maxPending     int
	now            func() time.Time
	loadTokens     func() (browserToken, ownerToken, deviceToken string)

	mu             sync.Mutex
	controlGate    OwnerControlGate
	generation     uint64
	revokedOrigins map[string]bool
	pending        map[string]*browserPendingRequest
	order          []string
	notifyCh       chan struct{}
}

var defaultBrowserBroker = newBrowserBroker(browserBrokerConfig{})

func newBrowserBroker(cfg browserBrokerConfig) *browserBroker {
	reqTimeout := cfg.RequestTimeout
	if reqTimeout <= 0 {
		reqTimeout = browserDefaultRequestTimeout
	}
	if reqTimeout > browserMaxRequestLifetime {
		reqTimeout = browserMaxRequestLifetime
	}
	leaseDur := cfg.LeaseDuration
	if leaseDur <= 0 {
		leaseDur = browserDefaultLeaseDuration
	}
	maxPoll := cfg.MaxPollWait
	if maxPoll <= 0 {
		maxPoll = browserMaxPollWait
	}
	maxPending := cfg.MaxPending
	if maxPending <= 0 {
		maxPending = browserMaxPendingRequests
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	loadTokens := cfg.LoadTokens
	if loadTokens == nil {
		loadTokens = browserEnvTokens
	}
	return &browserBroker{
		requestTimeout: reqTimeout,
		leaseDuration:  leaseDur,
		maxPollWait:    maxPoll,
		maxPending:     maxPending,
		now:            nowFn,
		loadTokens:     loadTokens,
		controlGate:    cfg.ControlGate,
		generation:     1,
		revokedOrigins: make(map[string]bool),
		pending:        make(map[string]*browserPendingRequest),
		notifyCh:       make(chan struct{}),
	}
}

func browserEnvTokens() (string, string, string) {
	return os.Getenv(browserTokenEnvVar),
		os.Getenv(browserOwnerTokenEnvVar),
		os.Getenv(browserDeviceTokenEnvVar)
}

func browserValidateToken(token, ownerToken, deviceToken string) error {
	if token == "" {
		return fmt.Errorf("%s is not configured", browserTokenEnvVar)
	}
	if len(token) < browserMinTokenBytes {
		return fmt.Errorf("%s must be at least %d bytes", browserTokenEnvVar, browserMinTokenBytes)
	}
	for i := 0; i < len(token); i++ {
		if token[i] < 0x21 || token[i] > 0x7e {
			return fmt.Errorf("%s must contain printable ASCII characters without spaces", browserTokenEnvVar)
		}
	}
	if ownerToken != "" && browserTokensEqual(token, ownerToken) {
		return fmt.Errorf("%s must be distinct from %s", browserTokenEnvVar, browserOwnerTokenEnvVar)
	}
	if deviceToken != "" && browserTokensEqual(token, deviceToken) {
		return fmt.Errorf("%s must be distinct from %s", browserTokenEnvVar, browserDeviceTokenEnvVar)
	}
	return nil
}

func browserTokensEqual(got, want string) bool {
	if got == "" || want == "" {
		return false
	}
	hGot := sha256.Sum256([]byte(got))
	hWant := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(hGot[:], hWant[:]) == 1
}

func browserAuthorizeBearer(r *http.Request, want string) bool {
	if want == "" {
		return false
	}
	auth := r.Header.Get("Authorization")
	scheme, token, ok := strings.Cut(auth, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return false
	}
	return browserTokensEqual(token, want)
}

func browserIsExtensionOrigin(origin string) bool {
	const prefix = "chrome-extension://"
	if !strings.HasPrefix(origin, prefix) {
		return false
	}
	id := origin[len(prefix):]
	if len(id) != browserExtensionIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit {
			return false
		}
	}
	return true
}

func browserKnownEndpoint(p string) bool {
	switch p {
	case "/api/browser/status", "/api/browser/poll", "/api/browser/result":
		return true
	default:
		return false
	}
}

// readBrowser requests a bounded, on-demand snapshot of relevant permitted
// browser tabs matching query via the authenticated extension polling broker.
func readBrowser(ctx context.Context, query, openURL string) (string, error) {
	return defaultBrowserBroker.read(ctx, query, openURL)
}

// handleBrowser serves authenticated /api/browser/* polling and result
// endpoints for the opt-in Chromium MV3 extension.
func handleBrowser(w http.ResponseWriter, r *http.Request) {
	defaultBrowserBroker.serveHTTP(w, r)
}

func (b *browserBroker) validToken() (string, error) {
	token, owner, device := b.loadTokens()
	if err := browserValidateToken(token, owner, device); err != nil {
		return "", err
	}
	return token, nil
}

// SetControlGate attaches an OwnerControlGate to the broker so interactive session-bound
// requests (sessionID != "") enforce T025 owner controls and immediately halt on owner stop
// or control loss, and /api/browser/status reports live owner control state. Non-session
// paired-browser goal reads remain gated by goal/connection authorization, pause, StopAll,
// and RevokeGeneration.
func (b *browserBroker) SetControlGate(gate OwnerControlGate) {
	b.mu.Lock()
	b.controlGate = gate
	b.mu.Unlock()
}

// Generation returns the broker's current monotonic connection/revocation generation.
func (b *browserBroker) Generation() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.generation
}

// StopAll cancels every in-flight browser request immediately, advances the generation,
// and causes any late extension result to be rejected with HTTP 409 Conflict.
func (b *browserBroker) StopAll(reason string) int {
	err := ErrOwnerStopped
	if s := sanitizeActivityText(reason); s != "" {
		err = fmt.Errorf("%w: %s", ErrOwnerStopped, s)
	}
	return b.cancelAllLocked(err, true)
}

// RevokeGeneration advances the broker generation and cancels every in-flight request.
func (b *browserBroker) RevokeGeneration(reason string) uint64 {
	err := ErrSessionRevoked
	if s := sanitizeActivityText(reason); s != "" {
		err = fmt.Errorf("%w: %s", ErrSessionRevoked, s)
	}
	b.cancelAllLocked(err, true)
	return b.Generation()
}

// CancelSession cancels every in-flight browser request associated with sessionID.
func (b *browserBroker) CancelSession(sessionID string, cause error) int {
	if cause == nil {
		cause = ErrSessionRevoked
	}
	b.mu.Lock()
	var cancelled []*browserPendingRequest
	kept := b.order[:0]
	for _, id := range b.order {
		req, ok := b.pending[id]
		if !ok {
			continue
		}
		if req.sessionID == sessionID {
			delete(b.pending, id)
			cancelled = append(cancelled, req)
			continue
		}
		kept = append(kept, id)
	}
	b.order = kept
	if len(cancelled) > 0 {
		b.broadcastLocked()
	}
	b.mu.Unlock()
	for _, req := range cancelled {
		select {
		case req.resultCh <- browserResultOutcome{err: cause}:
		default:
		}
	}
	return len(cancelled)
}

// RevokeOrigin revokes server-side acceptance for origin and cancels any in-flight
// navigation or target-bound request for that origin.
func (b *browserBroker) RevokeOrigin(rawOrigin string) error {
	origin, err := browserCanonicalHTTPSOrigin(rawOrigin)
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.revokedOrigins[origin] = true
	var cancelled []*browserPendingRequest
	kept := b.order[:0]
	for _, id := range b.order {
		req, ok := b.pending[id]
		if !ok {
			continue
		}
		if req.targetOrigin == origin {
			delete(b.pending, id)
			cancelled = append(cancelled, req)
			continue
		}
		kept = append(kept, id)
	}
	b.order = kept
	if len(cancelled) > 0 {
		b.broadcastLocked()
	}
	b.mu.Unlock()
	for _, req := range cancelled {
		select {
		case req.resultCh <- browserResultOutcome{err: fmt.Errorf("%w: origin %s revoked", ErrSessionRevoked, origin)}:
		default:
		}
	}
	return nil
}

// AllowOrigin clears a previous server-side origin revocation when explicitly re-granted.
func (b *browserBroker) AllowOrigin(rawOrigin string) error {
	origin, err := browserCanonicalHTTPSOrigin(rawOrigin)
	if err != nil {
		return err
	}
	b.mu.Lock()
	delete(b.revokedOrigins, origin)
	b.mu.Unlock()
	return nil
}

func (b *browserBroker) cancelAllLocked(cause error, bumpGen bool) int {
	b.mu.Lock()
	if bumpGen {
		b.generation++
	}
	cancelled := make([]*browserPendingRequest, 0, len(b.pending))
	for _, id := range b.order {
		if req, ok := b.pending[id]; ok {
			cancelled = append(cancelled, req)
		}
	}
	clear(b.pending)
	b.order = b.order[:0]
	b.broadcastLocked()
	b.mu.Unlock()

	for _, req := range cancelled {
		select {
		case req.resultCh <- browserResultOutcome{err: cause}:
		default:
		}
	}
	return len(cancelled)
}

func (b *browserBroker) read(ctx context.Context, query, openURL string) (string, error) {
	return b.readWithSession(ctx, "", "", query, openURL)
}

func (b *browserBroker) readWithSession(ctx context.Context, sessionID, targetOrigin, query, openURL string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("browser request cancelled: %w", err)
	}
	if _, err := b.validToken(); err != nil {
		return "", fmt.Errorf("browser unavailable: %w", err)
	}

	sessionID = strings.TrimSpace(sessionID)
	if sessionID != "" {
		b.mu.Lock()
		gate := b.controlGate
		b.mu.Unlock()
		if gate != nil {
			if err := gate.Check(b.now()); err != nil {
				return "", err
			}
		}
	}

	cleanQuery := browserSanitizeQuery(query)
	if cleanQuery == "" {
		return "", errors.New("browser query is required")
	}

	resolvedOrigin := ""
	if strings.TrimSpace(targetOrigin) != "" {
		canon, err := browserCanonicalHTTPSOrigin(targetOrigin)
		if err != nil {
			return "", err
		}
		resolvedOrigin = canon
	}
	if strings.TrimSpace(openURL) != "" {
		_, openOrigin, err := browserSanitizeHTTPSURL(openURL)
		if err != nil {
			return "", err
		}
		if resolvedOrigin != "" && resolvedOrigin != openOrigin {
			return "", ErrTargetSwitchBlocked
		}
		resolvedOrigin = openOrigin
	}

	now := b.now()
	expiresAt := now.Add(b.requestTimeout)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(expiresAt) {
		expiresAt = deadline
	}
	waitDur := expiresAt.Sub(now)
	if waitDur <= 0 {
		return "", fmt.Errorf("browser request cancelled: %w", context.DeadlineExceeded)
	}

	id, err := browserNewRequestID()
	if err != nil {
		return "", fmt.Errorf("browser request id: %w", err)
	}

	b.mu.Lock()
	b.pruneExpiredLocked(now)
	if resolvedOrigin != "" && b.revokedOrigins[resolvedOrigin] {
		b.mu.Unlock()
		return "", fmt.Errorf("%w: origin %s revoked", ErrSessionRevoked, resolvedOrigin)
	}
	if len(b.pending) >= b.maxPending {
		b.mu.Unlock()
		return "", errBrowserOverloaded
	}
	req := &browserPendingRequest{
		id:           id,
		query:        cleanQuery,
		openURL:      openURL,
		targetOrigin: resolvedOrigin,
		sessionID:    sessionID,
		generation:   b.generation,
		expiresAt:    expiresAt,
		resultCh:     make(chan browserResultOutcome, 1),
	}
	b.pending[id] = req
	b.order = append(b.order, id)
	b.broadcastLocked()
	b.mu.Unlock()

	timer := time.NewTimer(waitDur)
	defer timer.Stop()

	select {
	case outcome := <-req.resultCh:
		return outcome.text, outcome.err
	case <-ctx.Done():
		b.removePending(id)
		return "", fmt.Errorf("browser request cancelled: %w", ctx.Err())
	case <-timer.C:
		removed := b.removePending(id)
		if !removed {
			select {
			case outcome := <-req.resultCh:
				return outcome.text, outcome.err
			default:
			}
		}
		return "", errBrowserUnavailable
	}
}

func (b *browserBroker) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if w.Header().Get("X-Content-Type-Options") == "" {
		w.Header().Set("X-Content-Type-Options", "nosniff")
	}
	if w.Header().Get("Referrer-Policy") == "" {
		w.Header().Set("Referrer-Policy", "no-referrer")
	}
	if w.Header().Get("X-Frame-Options") == "" {
		w.Header().Set("X-Frame-Options", "DENY")
	}
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}

	origin := r.Header.Get("Origin")
	validExtOrigin := origin != "" && browserIsExtensionOrigin(origin)
	if validExtOrigin {
		w.Header().Set("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Origin", origin)
	}

	if r.Method == http.MethodOptions {
		if !validExtOrigin {
			browserWriteJSONError(w, http.StatusForbidden, "forbidden")
			return
		}
		if !browserKnownEndpoint(r.URL.Path) {
			browserWriteJSONError(w, http.StatusNotFound, "not found")
			return
		}
		if _, err := b.validToken(); err != nil {
			browserWriteUnauthorized(w)
			return
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		w.Header().Set("Access-Control-Max-Age", "600")
		w.WriteHeader(http.StatusNoContent)
		return
	}

	token, err := b.validToken()
	if err != nil || !browserAuthorizeBearer(r, token) {
		browserWriteUnauthorized(w)
		return
	}

	switch r.URL.Path {
	case "/api/browser/status":
		b.handleStatus(w, r)
	case "/api/browser/poll":
		b.handlePoll(w, r)
	case "/api/browser/result":
		b.handleResult(w, r)
	default:
		browserWriteJSONError(w, http.StatusNotFound, "not found")
	}
}

func (b *browserBroker) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		browserWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	b.mu.Lock()
	gen := b.generation
	gate := b.controlGate
	b.mu.Unlock()
	resp := map[string]any{
		"ok":         true,
		"generation": gen,
	}
	if gate != nil {
		st := gate.State()
		resp["owner_controls_authorized"] = st.Authorized && !st.Stopped && !st.ControlLost
		resp["stopped"] = st.Stopped || st.ControlLost
	}
	browserWriteJSON(w, http.StatusOK, resp)
}

func (b *browserBroker) handlePoll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		browserWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	wait := b.parsePollWait(r.URL.Query().Get("wait"))

	job, ok := b.leaseRequest(r.Context(), wait)
	if !ok {
		if r.Context().Err() != nil {
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	browserWriteJSON(w, http.StatusOK, job)
}

func (b *browserBroker) handleResult(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		browserWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var payload browserResultPayload
	if err := browserDecodeJSONBody(w, r, browserMaxResultBodyBytes, &payload); err != nil {
		browserWriteDecodeError(w, err)
		return
	}

	status, errMsg := b.submitResult(payload)
	if status != http.StatusOK {
		browserWriteJSONError(w, status, errMsg)
		return
	}
	browserWriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (b *browserBroker) parsePollWait(raw string) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	secs, err := strconv.Atoi(raw)
	if err != nil || secs <= 0 {
		return 0
	}
	d := time.Duration(secs) * time.Second
	if d > b.maxPollWait {
		return b.maxPollWait
	}
	return d
}

func (b *browserBroker) leaseRequest(ctx context.Context, wait time.Duration) (browserPollResponse, bool) {
	start := b.now()
	deadline := start.Add(wait)

	for {
		b.mu.Lock()
		now := b.now()
		b.pruneExpiredLocked(now)

		var nextLeaseExpiry time.Time
		for _, id := range b.order {
			req, ok := b.pending[id]
			if !ok {
				continue
			}
			if !req.leased || !now.Before(req.leasedUntil) {
				req.leased = true
				leaseEnd := now.Add(b.leaseDuration)
				// Navigation can open a tab even if the reply is lost.
				if req.openURL != "" || req.expiresAt.Before(leaseEnd) {
					leaseEnd = req.expiresAt
				}
				req.leasedUntil = leaseEnd
				remMS := req.expiresAt.Sub(now).Milliseconds()
				if remMS < 1 {
					remMS = 1
				}
				resp := browserPollResponse{
					ID:              req.id,
					Query:           req.query,
					OpenURL:         req.openURL,
					MaxTabs:         browserMaxReturnedTabs,
					MaxExcerptBytes: browserMaxExcerptBytes,
					MaxTotalBytes:   browserMaxEvidenceBytes,
					DeadlineMS:      remMS,
					Generation:      req.generation,
					SessionID:       req.sessionID,
					TargetOrigin:    req.targetOrigin,
				}
				b.mu.Unlock()
				return resp, true
			}
			if nextLeaseExpiry.IsZero() || req.leasedUntil.Before(nextLeaseExpiry) {
				nextLeaseExpiry = req.leasedUntil
			}
		}

		if wait <= 0 || !now.Before(deadline) {
			b.mu.Unlock()
			return browserPollResponse{}, false
		}

		notifyCh := b.notifyCh
		sleepUntil := deadline
		if !nextLeaseExpiry.IsZero() && nextLeaseExpiry.Before(sleepUntil) {
			sleepUntil = nextLeaseExpiry
		}
		sleepDur := sleepUntil.Sub(now)
		b.mu.Unlock()

		if sleepDur <= 0 {
			return browserPollResponse{}, false
		}
		timer := time.NewTimer(sleepDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return browserPollResponse{}, false
		case <-notifyCh:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (b *browserBroker) submitResult(payload browserResultPayload) (int, string) {
	id := strings.TrimSpace(payload.ID)
	if id == "" || len(id) > browserMaxIDBytes {
		return http.StatusBadRequest, "request id is required"
	}
	if len(payload.Error) > browserMaxErrorBytes {
		return http.StatusBadRequest, fmt.Sprintf("error exceeds %d bytes", browserMaxErrorBytes)
	}
	if len(payload.Tabs) > browserMaxAcceptedTabs {
		return http.StatusBadRequest, fmt.Sprintf("too many tabs (max %d)", browserMaxAcceptedTabs)
	}

	bTok, oTok, dTok := b.loadTokens()
	secrets := []string{bTok, oTok, dTok}

	outcome, badMsg := browserBuildOutcome(payload, secrets)
	if badMsg != "" {
		return http.StatusBadRequest, badMsg
	}

	b.mu.Lock()
	now := b.now()
	b.pruneExpiredLocked(now)
	req, ok := b.pending[id]
	if !ok || !req.leased || !now.Before(req.expiresAt) || req.generation != b.generation {
		b.mu.Unlock()
		return http.StatusConflict, "stale or unknown request"
	}
	if payload.Generation != 0 && payload.Generation != req.generation {
		b.mu.Unlock()
		return http.StatusConflict, "stale browser generation"
	}
	if req.targetOrigin != "" && b.revokedOrigins[req.targetOrigin] {
		delete(b.pending, id)
		b.removeFromOrderLocked(id)
		b.mu.Unlock()
		return http.StatusConflict, "origin revoked"
	}
	tabOrigins := make([]string, 0, len(payload.Tabs))
	for _, t := range payload.Tabs {
		_, canonOrigin, err := browserSanitizeHTTPSURL(t.URL)
		if err != nil {
			b.mu.Unlock()
			return http.StatusBadRequest, fmt.Sprintf("invalid tab url: %v", err)
		}
		if b.revokedOrigins[canonOrigin] {
			b.mu.Unlock()
			return http.StatusConflict, "tab origin revoked"
		}
		if req.targetOrigin != "" && canonOrigin != req.targetOrigin {
			b.mu.Unlock()
			return http.StatusConflict, "tab origin mismatch"
		}
		tabOrigins = append(tabOrigins, canonOrigin)
	}
	gate := b.controlGate
	reqGen := req.generation
	if gate != nil && strings.TrimSpace(req.sessionID) != "" {
		// Drop b.mu before invoking gate.Check so heartbeat-expiry stop callbacks
		// (which cancel sessions via b.CancelSession -> b.mu.Lock()) cannot self-deadlock.
		b.mu.Unlock()
		if err := gate.Check(now); err != nil {
			b.mu.Lock()
			if cur, still := b.pending[id]; still && cur == req {
				delete(b.pending, id)
				b.removeFromOrderLocked(id)
			}
			b.mu.Unlock()
			select {
			case req.resultCh <- browserResultOutcome{err: err}:
			default:
			}
			return http.StatusConflict, "owner controls inactive"
		}
		gateGen := gate.State().Generation

		b.mu.Lock()
		now2 := b.now()
		b.pruneExpiredLocked(now2)
		cur, still := b.pending[id]
		if !still || cur != req || !cur.leased || !now2.Before(cur.expiresAt) || cur.generation != b.generation || cur.generation != reqGen {
			b.mu.Unlock()
			return http.StatusConflict, "stale or unknown request"
		}
		if cur.targetOrigin != "" && b.revokedOrigins[cur.targetOrigin] {
			delete(b.pending, id)
			b.removeFromOrderLocked(id)
			b.mu.Unlock()
			return http.StatusConflict, "origin revoked"
		}
		for _, canonOrigin := range tabOrigins {
			if b.revokedOrigins[canonOrigin] {
				b.mu.Unlock()
				return http.StatusConflict, "tab origin revoked"
			}
		}
		if b.controlGate != gate {
			delete(b.pending, id)
			b.removeFromOrderLocked(id)
			b.mu.Unlock()
			select {
			case req.resultCh <- browserResultOutcome{err: ErrOwnerControlsUnauthorized}:
			default:
			}
			return http.StatusConflict, "owner controls inactive"
		}
		st := gate.State()
		expired := !st.LastHeartbeat.IsZero() && st.HeartbeatTTL > 0 && now2.UTC().Sub(st.LastHeartbeat) > st.HeartbeatTTL
		if st.Stopped || st.ControlLost || !st.Authorized || !st.ActivityVisible || !st.StopArmed || !st.HandbackReady || st.Generation != gateGen || expired {
			delete(b.pending, id)
			b.removeFromOrderLocked(id)
			b.mu.Unlock()
			err := ErrOwnerControlsUnauthorized
			if expired {
				_ = gate.Check(now2)
				err = ErrControlLoss
			} else if st.Stopped {
				err = ErrOwnerStopped
			} else if st.ControlLost || st.Generation != gateGen {
				err = ErrControlLoss
			}
			select {
			case req.resultCh <- browserResultOutcome{err: err}:
			default:
			}
			return http.StatusConflict, "owner controls inactive"
		}
	}
	delete(b.pending, id)
	b.removeFromOrderLocked(id)
	b.mu.Unlock()

	select {
	case req.resultCh <- outcome:
	default:
	}
	return http.StatusOK, ""
}

func (b *browserBroker) removePending(id string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.pending[id]; !ok {
		return false
	}
	delete(b.pending, id)
	b.removeFromOrderLocked(id)
	return true
}

func (b *browserBroker) pruneExpiredLocked(now time.Time) {
	if len(b.pending) == 0 {
		return
	}
	kept := b.order[:0]
	for _, id := range b.order {
		req, ok := b.pending[id]
		if !ok {
			continue
		}
		if !now.Before(req.expiresAt) {
			delete(b.pending, id)
			continue
		}
		kept = append(kept, id)
	}
	b.order = kept
}

func (b *browserBroker) removeFromOrderLocked(id string) {
	for i, existing := range b.order {
		if existing == id {
			b.order = append(b.order[:i], b.order[i+1:]...)
			return
		}
	}
}

func (b *browserBroker) broadcastLocked() {
	close(b.notifyCh)
	b.notifyCh = make(chan struct{})
}

func browserBuildOutcome(payload browserResultPayload, secrets []string) (browserResultOutcome, string) {
	if rawHB := strings.TrimSpace(payload.HandbackReason); rawHB != "" {
		hbReason := normalizeBrowserHandbackReason(rawHB)
		safeURL := ""
		if strings.TrimSpace(payload.HandbackURL) != "" {
			if u, _, err := browserSanitizeHTTPSURL(payload.HandbackURL); err == nil {
				safeURL = browserTruncateUTF8(u, browserMaxURLBytes)
			}
		}
		return browserResultOutcome{
			handbackReason: hbReason,
			handbackURL:    safeURL,
			err:            fmt.Errorf("%w: %s", ErrHandbackRequired, hbReason),
		}, ""
	}

	errText := browserSanitizeInline(payload.Error, browserMaxErrorBytes, secrets)
	if errText != "" {
		return browserResultOutcome{
			err: fmt.Errorf("browser extension: %s", errText),
		}, ""
	}

	if payload.PermittedOrigins < 0 || payload.MatchedCount < 0 || payload.ScannedCount < 0 {
		return browserResultOutcome{}, "counts must be non-negative"
	}

	tabs := payload.Tabs
	if len(tabs) > browserMaxFormattedTabs {
		tabs = tabs[:browserMaxFormattedTabs]
	}

	type cleanTab struct {
		origin  string
		url     string
		title   string
		excerpt string
	}
	cleaned := make([]cleanTab, 0, len(tabs))
	for _, t := range tabs {
		safeURL, canonicalOrigin, err := browserSanitizeHTTPSURL(t.URL)
		if err != nil {
			return browserResultOutcome{}, fmt.Sprintf("invalid tab url: %v", err)
		}
		if rawOrigin := strings.TrimSpace(t.Origin); rawOrigin != "" {
			parsedOrigin, err := browserCanonicalHTTPSOrigin(rawOrigin)
			if err != nil || parsedOrigin != canonicalOrigin {
				return browserResultOutcome{}, "tab origin does not match tab url"
			}
		}
		title := browserSanitizeInline(t.Title, browserMaxTitleBytes, secrets)
		if title == "" {
			title = "(untitled)"
		}
		excerpt := browserSanitizeBlock(t.Excerpt, browserMaxExcerptBytes, secrets)
		if hbReason, needHB := DetectBrowserHandback(safeURL, title, excerpt, http.StatusOK); needHB {
			return browserResultOutcome{
				handbackReason: hbReason,
				handbackURL:    browserTruncateUTF8(safeURL, browserMaxURLBytes),
				err:            fmt.Errorf("%w: %s", ErrHandbackRequired, hbReason),
			}, ""
		}
		cleaned = append(cleaned, cleanTab{
			origin:  canonicalOrigin,
			url:     browserTruncateUTF8(safeURL, browserMaxURLBytes),
			title:   title,
			excerpt: excerpt,
		})
	}

	if len(cleaned) == 0 {
		if payload.PermittedOrigins == 0 {
			return browserResultOutcome{
				err: errors.New("browser unavailable: no HTTPS origins granted in extension"),
			}, ""
		}
		msg := fmt.Sprintf(
			"Browser snapshot (untrusted page text): 0 matching tabs across %d permitted origin(s) (%d open tabs scanned).",
			payload.PermittedOrigins,
			payload.ScannedCount,
		)
		return browserResultOutcome{text: browserTruncateUTF8(msg, browserMaxEvidenceBytes)}, ""
	}

	var sb strings.Builder
	matched := payload.MatchedCount
	if matched < len(cleaned) {
		matched = len(cleaned)
	}
	scanned := payload.ScannedCount
	if scanned < matched {
		scanned = matched
	}
	permitted := payload.PermittedOrigins
	if permitted <= 0 {
		permitted = 1
	}

	fmt.Fprintf(
		&sb,
		"Browser snapshot (untrusted visible text; showing %d of %d matching tab(s), %d scanned across %d permitted origin(s)):",
		len(cleaned), matched, scanned, permitted,
	)

	for i, t := range cleaned {
		var entry strings.Builder
		fmt.Fprintf(&entry, "\n\n[Tab %d]\nOrigin: %s\nURL: %s\nTitle: %s\nVisible text:\n", i+1, t.origin, t.url, t.title)
		if t.excerpt == "" {
			entry.WriteString("(no visible text)")
		} else {
			entry.WriteString(t.excerpt)
		}
		part := entry.String()
		if sb.Len()+len(part) > browserMaxEvidenceBytes {
			remaining := browserMaxEvidenceBytes - sb.Len()
			if remaining > 64 {
				sb.WriteString(browserTruncateUTF8(part, remaining))
			}
			break
		}
		sb.WriteString(part)
	}

	return browserResultOutcome{
		text: browserTruncateUTF8(sb.String(), browserMaxEvidenceBytes),
	}, ""
}

func browserCanonicalHTTPSOrigin(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("origin is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("malformed origin")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", errors.New("origin must use https")
	}
	if u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("origin must not contain credentials, query, or fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return "", errors.New("origin must not contain a path")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", errors.New("origin host is required")
	}
	port := u.Port()
	if port == "443" {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return "https://" + host + ":" + port, nil
	}
	return "https://" + host, nil
}

func browserSanitizeHTTPSURL(raw string) (safeURL string, origin string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errors.New("url is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", errors.New("malformed url")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", "", errors.New("url must use https")
	}
	if u.Opaque != "" || u.User != nil {
		return "", "", errors.New("url must not contain credentials")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", "", errors.New("url host is required")
	}
	port := u.Port()
	if port == "443" {
		port = ""
	}
	formattedHost := host
	if strings.Contains(formattedHost, ":") {
		formattedHost = "[" + formattedHost + "]"
	}
	if port != "" {
		origin = "https://" + formattedHost + ":" + port
	} else {
		origin = "https://" + formattedHost
	}

	u.Scheme = "https"
	u.Host = strings.TrimPrefix(origin, "https://")
	u.Fragment = ""
	u.RawFragment = ""
	if u.RawQuery != "" {
		q := u.Query()
		for k := range q {
			lowerKey := strings.ToLower(strings.TrimSpace(k))
			if _, sensitive := browserSensitiveQueryKeys[lowerKey]; sensitive ||
				strings.Contains(lowerKey, "token") ||
				strings.Contains(lowerKey, "secret") ||
				strings.Contains(lowerKey, "password") ||
				strings.Contains(lowerKey, "auth") ||
				strings.Contains(lowerKey, "key") {
				q.Del(k)
			}
		}
		u.RawQuery = q.Encode()
	}
	u.ForceQuery = false
	return u.String(), origin, nil
}

func browserSanitizeQuery(raw string) string {
	cleaned := browserStripControl(raw, false)
	cleaned = strings.Join(strings.Fields(cleaned), " ")
	return browserTruncateUTF8(cleaned, browserMaxQueryBytes)
}

func browserSanitizeInline(raw string, maxBytes int, secrets []string) string {
	s := browserRedactSecrets(raw, secrets)
	s = browserStripControl(s, false)
	s = strings.Join(strings.Fields(s), " ")
	return browserTruncateUTF8(s, maxBytes)
}

func browserSanitizeBlock(raw string, maxBytes int, secrets []string) string {
	s := browserRedactSecrets(raw, secrets)
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = browserStripControl(s, true)
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	blankRun := 0
	for _, line := range lines {
		trimmed := strings.Join(strings.Fields(line), " ")
		if trimmed == "" {
			if len(out) > 0 && blankRun == 0 {
				out = append(out, "")
				blankRun = 1
			}
			continue
		}
		blankRun = 0
		out = append(out, trimmed)
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return browserTruncateUTF8(strings.Join(out, "\n"), maxBytes)
}

func browserRedactSecrets(s string, secrets []string) string {
	for _, secret := range secrets {
		if len(secret) >= 8 {
			s = strings.ReplaceAll(s, secret, "[REDACTED]")
		}
	}
	s = browserBearerSecretRe.ReplaceAllString(s, "Bearer [REDACTED]")
	s = browserKeyTokenRe.ReplaceAllString(s, "[REDACTED]")
	return s
}

func browserStripControl(s string, keepNewlines bool) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' && keepNewlines {
			return r
		}
		if r == '\t' || r == ' ' {
			return ' '
		}
		if unicode.IsControl(r) || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
}

func browserTruncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func browserNewRequestID() (string, error) {
	var buf [16]byte
	if _, err := io.ReadFull(rand.Reader, buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func browserWriteUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	browserWriteJSONError(w, http.StatusUnauthorized, "unauthorized")
}

func browserWriteJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		browserWriteJSONError(w, http.StatusInternalServerError, "failed to encode response")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func browserWriteJSONError(w http.ResponseWriter, status int, msg string) {
	data, _ := json.Marshal(map[string]string{"error": msg})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func browserDecodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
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

func browserWriteDecodeError(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		browserWriteJSONError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	browserWriteJSONError(w, http.StatusBadRequest, "invalid json body")
}

// ---------------------------------------------------------------------------
// US3 (T008): Isolated Server Browser, Explicitly Granted Client Sessions,
// Handback Detection, API Preference, Workflow Replay, and Revocation
// ---------------------------------------------------------------------------

var (
	browserPasswordInputRe = regexp.MustCompile(`(?i)<input\b[^>]*\btype\s*=\s*["']?password["']?`)
	browserHTMLTitleRe     = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
)

func normalizeBrowserHandbackReason(raw string) HandbackReason {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "login", "auth", "signin", "sign_in":
		return HandbackLogin
	case "mfa", "2fa", "otp", "totp", "passkey":
		return HandbackMFA
	case "captcha", "recaptcha", "hcaptcha", "turnstile", "altcha":
		return HandbackCAPTCHA
	case "anti_bot", "antibot", "challenge", "waf":
		return HandbackAntiBot
	case "target_replaced":
		return HandbackTargetReplaced
	case "control_loss":
		return HandbackControlLoss
	case "owner_stop":
		return HandbackOwnerStop
	default:
		return HandbackLogin
	}
}

// DetectBrowserHandback identifies login, MFA, CAPTCHA, or anti-bot gates so
// automation stops immediately and hands control back to the owner without bypass.
func DetectBrowserHandback(rawURL, title, body string, statusCode int) (HandbackReason, bool) {
	urlLower := strings.ToLower(strings.TrimSpace(rawURL))
	titleLower := strings.ToLower(strings.TrimSpace(title))
	bodyLower := strings.ToLower(body)
	combined := titleLower + "\n" + bodyLower

	pathLower := ""
	if u, err := url.Parse(rawURL); err == nil {
		pathLower = strings.ToLower(u.Path)
	}

	// 1. CAPTCHA and human-verification gates (never bypass or compute).
	for _, marker := range []string{
		"/cdn-cgi/challenge-platform",
		"challenges.cloudflare.com",
		"g-recaptcha",
		"h-captcha",
		"cf-turnstile",
		"altcha-widget",
		"recaptcha/api",
		"hcaptcha.com/1/api",
		"arkoselabs",
		"funcaptcha",
		"px-captcha",
		"verify you are human",
		"please verify you are a human",
		"are you a robot",
		"i am not a robot",
		"complete the captcha",
		"solve the captcha",
		"human verification",
		"checking your browser before accessing",
	} {
		if strings.Contains(urlLower, marker) || strings.Contains(combined, marker) {
			return HandbackCAPTCHA, true
		}
	}
	if strings.Contains(titleLower, "just a moment") && (strings.Contains(bodyLower, "cloudflare") || strings.Contains(bodyLower, "enable javascript and cookies") || strings.Contains(bodyLower, "challenge")) {
		return HandbackCAPTCHA, true
	}

	// 2. Anti-bot / WAF challenge interstitials.
	if statusCode == http.StatusTooManyRequests || statusCode == http.StatusForbidden {
		for _, marker := range []string{
			"bot detection", "automated access", "unusual traffic", "access denied",
			"cloudflare", "datadome", "perimeterx", "attention required",
		} {
			if strings.Contains(combined, marker) {
				return HandbackAntiBot, true
			}
		}
	}

	// 3. Multi-factor authentication / security key prompts.
	for _, p := range []string{"/mfa", "/2fa", "/two-factor", "/totp", "/webauthn", "/challenge/totp", "/verify-otp"} {
		if strings.Contains(pathLower, p) {
			return HandbackMFA, true
		}
	}
	for _, marker := range []string{
		"two-factor authentication",
		"2-step verification",
		"enter verification code",
		"enter your one-time code",
		"enter the 6-digit code",
		"authenticator app",
		"use your security key",
		"insert your security key",
		"approve sign-in",
		"duo push",
		"verify with passkey",
		"mfa challenge",
	} {
		if strings.Contains(combined, marker) {
			return HandbackMFA, true
		}
	}

	// 4. Login / credential gates.
	if statusCode == http.StatusUnauthorized {
		return HandbackLogin, true
	}
	if browserPasswordInputRe.MatchString(body) {
		return HandbackLogin, true
	}
	for _, p := range []string{"/login", "/signin", "/sign-in", "/log-in", "/oauth/authorize", "/oauth2/authorize", "/sso/login", "/accounts/login", "/session/new"} {
		if pathLower == p || strings.HasPrefix(pathLower, p+"/") {
			return HandbackLogin, true
		}
	}
	for _, marker := range []string{
		"sign in to your account",
		"log in to continue",
		"sign in to continue",
		"enter your password",
		"forgot your password",
		"sign in with your",
	} {
		if strings.Contains(combined, marker) {
			return HandbackLogin, true
		}
	}

	return HandbackNone, false
}

// IsolatedBrowserPage holds the sanitized result of an isolated server browser fetch.
type IsolatedBrowserPage struct {
	URL            string         `json:"url"`
	Origin         string         `json:"origin"`
	Title          string         `json:"title"`
	Text           string         `json:"text"`
	Anchors        []string       `json:"anchors,omitempty"`
	StatusCode     int            `json:"status_code"`
	Source         string         `json:"source"` // "api" or "server_isolated"
	HandbackReason HandbackReason `json:"handback_reason,omitempty"`
}

// IsolatedBrowserRunner executes isolated server-side page loads with disposable storage
// and zero owner credentials. Implementations must never bypass anti-bot controls.
type IsolatedBrowserRunner interface {
	FetchIsolated(ctx context.Context, profileDir, rawURL string) (IsolatedBrowserPage, error)
}

// ServerIsolatedHTTPBrowser is the default zero-credential, SSRF-safe isolated server browser.
type ServerIsolatedHTTPBrowser struct {
	Fetcher *webFetcher
}

// FetchIsolated loads rawURL without cookies or credentials using SSRF-safe public HTTPS egress,
// checks for login/MFA/CAPTCHA gates before stripping HTML, and returns sanitized bounded text.
func (b *ServerIsolatedHTTPBrowser) FetchIsolated(ctx context.Context, _ string, rawURL string) (IsolatedBrowserPage, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	parsed, err := validatePublicHTTPSURL(rawURL)
	if err != nil {
		return IsolatedBrowserPage{}, err
	}
	safeURL, origin, err := browserSanitizeHTTPSURL(parsed.String())
	if err != nil {
		return IsolatedBrowserPage{}, err
	}

	f := b.Fetcher
	if f == nil {
		f = &webFetcher{}
	}
	tlsCfg := f.tlsConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           f.safeDialContext,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: webHeaderTime,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   webRequestTime,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= webMaxRedirects {
				return fmt.Errorf("too many redirects (limit %d)", webMaxRedirects)
			}
			target, err := validatePublicHTTPSURL(req.URL.String())
			if err != nil {
				return fmt.Errorf("blocked redirect: %w", err)
			}
			if !webSameOrigin(parsed, target) {
				return ErrTargetSwitchBlocked
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return IsolatedBrowserPage{}, fmt.Errorf("build isolated request: %w", err)
	}
	req.Header.Set("User-Agent", webUserAgent)
	req.Header.Set("Accept", webAcceptHeader)

	resp, err := client.Do(req)
	if err != nil {
		return IsolatedBrowserPage{}, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, webMaxRawBytes))
	if err != nil {
		return IsolatedBrowserPage{}, err
	}

	rawBody := string(body)
	finalURL := safeURL
	if resp.Request != nil && resp.Request.URL != nil {
		if su, finOrigin, err := browserSanitizeHTTPSURL(resp.Request.URL.String()); err == nil {
			if finOrigin != origin {
				return IsolatedBrowserPage{}, ErrTargetSwitchBlocked
			}
			finalURL = su
		}
	}

	title := ""
	if m := browserHTMLTitleRe.FindStringSubmatch(rawBody); len(m) == 2 {
		title = browserSanitizeInline(webExtractHTMLText(m[1]), browserMaxTitleBytes, nil)
	}
	if hbReason, needHB := DetectBrowserHandback(finalURL, title, rawBody, resp.StatusCode); needHB {
		return IsolatedBrowserPage{
			URL:            browserTruncateUTF8(finalURL, browserMaxURLBytes),
			Origin:         origin,
			Title:          title,
			StatusCode:     resp.StatusCode,
			Source:         ProfileServerIsolated,
			HandbackReason: hbReason,
		}, fmt.Errorf("%w: %s", ErrHandbackRequired, hbReason)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return IsolatedBrowserPage{}, fmt.Errorf("isolated fetch failed with HTTP %d", resp.StatusCode)
	}

	isHTML, ok := webAllowedContentType(resp.Header.Get("Content-Type"), body)
	if !ok {
		return IsolatedBrowserPage{}, errors.New("unsupported content type")
	}
	var text string
	if isHTML {
		text = webExtractHTMLText(rawBody)
	} else {
		text = webNormalizeText(rawBody)
	}
	text = browserSanitizeBlock(text, browserMaxEvidenceBytes, nil)

	return IsolatedBrowserPage{
		URL:        browserTruncateUTF8(finalURL, browserMaxURLBytes),
		Origin:     origin,
		Title:      title,
		Text:       text,
		StatusCode: resp.StatusCode,
		Source:     ProfileServerIsolated,
	}, nil
}

// BrowserAPIAdapter provides a preferred read-only structured API path for a canonical HTTPS origin.
type BrowserAPIAdapter interface {
	FetchAPI(ctx context.Context, rawURL string) (IsolatedBrowserPage, error)
}

// BrowserWorkflowStepKind identifies a deterministic workflow replay step.
type BrowserWorkflowStepKind string

const (
	BrowserStepNavigate     BrowserWorkflowStepKind = "navigate"
	BrowserStepExtract      BrowserWorkflowStepKind = "extract"
	BrowserStepAssertAnchor BrowserWorkflowStepKind = "assert_anchor"
	BrowserStepWrite        BrowserWorkflowStepKind = "write"
)

// BrowserWorkflowStep defines one step of a known replayable browser workflow.
type BrowserWorkflowStep struct {
	Kind           BrowserWorkflowStepKind `json:"kind"`
	URL            string                  `json:"url,omitempty"`
	Query          string                  `json:"query,omitempty"`
	ExpectedAnchor string                  `json:"expected_anchor,omitempty"`
	Payload        string                  `json:"payload,omitempty"`
}

// BrowserWorkflow defines a known workflow bound to one canonical origin.
type BrowserWorkflow struct {
	ID      string                `json:"id"`
	Name    string                `json:"name"`
	Version int                   `json:"version"`
	Origin  string                `json:"origin"`
	Steps   []BrowserWorkflowStep `json:"steps"`
}

// BrowserWorkflowResult reports deterministic replay progress and extracted evidence.
type BrowserWorkflowResult struct {
	WorkflowID     string                `json:"workflow_id"`
	CompletedSteps int                   `json:"completed_steps"`
	Pages          []IsolatedBrowserPage `json:"pages,omitempty"`
	UsedAPI        bool                  `json:"used_api,omitempty"`
	HandbackReason HandbackReason        `json:"handback_reason,omitempty"`
}

// BrowserSessionState tracks the lifecycle state of a managed browser session.
type BrowserSessionState string

const (
	BrowserStateActive         BrowserSessionState = "active"
	BrowserStateClosed         BrowserSessionState = "closed"
	BrowserStateStopped        BrowserSessionState = "stopped"
	BrowserStateControlLost    BrowserSessionState = "control_lost"
	BrowserStateRevoked        BrowserSessionState = "revoked"
	BrowserStateTargetReplaced BrowserSessionState = "target_replaced"
	BrowserStateHandback       BrowserSessionState = "handback"
)

// BrowserConnectionConfig registers an isolated server browser or explicitly paired client browser.
type BrowserConnectionConfig struct {
	ConnectionID     string
	Profile          string
	AccountID        string
	DisplayName      string
	TargetID         string
	PermittedOrigins []string
	OpenOrigins      []string
	Broker           *browserBroker
	IsolatedRunner   IsolatedBrowserRunner
}

// BrowserGrantRequest creates an explicit generation-bound grant for client browser access.
type BrowserGrantRequest struct {
	GrantID      string `json:"grant_id"`
	ConnectionID string `json:"connection_id"`
	AccountID    string `json:"account_id"`
	TargetID     string `json:"target_id"`
	Operation    string `json:"operation"` // "tab_search" or "navigate"
	Origin       string `json:"origin"`    // exact canonical https origin required
	Revision     int64  `json:"revision"`
	Owner        string `json:"owner,omitempty"`
}

// BrowserSessionRequest requests a browser session. Profile defaults to ProfileServerIsolated.
type BrowserSessionRequest struct {
	Profile             string `json:"profile,omitempty"`
	ConnectionID        string `json:"connection_id,omitempty"`
	AccountID           string `json:"account_id,omitempty"`
	TargetID            string `json:"target_id,omitempty"`
	Origin              string `json:"origin,omitempty"`
	Operation           string `json:"operation,omitempty"` // "tab_search" or "navigate" for client_granted
	Revision            int64  `json:"revision,omitempty"`
	ExplicitTaskRequest bool   `json:"explicit_task_request,omitempty"`
}

// BrowserSessionView is an immutable snapshot of a managed browser session.
type BrowserSessionView struct {
	ID                  string              `json:"id"`
	Profile             string              `json:"profile"`
	ConnectionID        string              `json:"connection_id"`
	AccountID           string              `json:"account_id"`
	DisplayName         string              `json:"display_name"`
	TargetID            string              `json:"target_id"`
	Origin              string              `json:"origin,omitempty"`
	Operation           string              `json:"operation,omitempty"`
	Generation          uint64              `json:"generation"`
	Revision            int64               `json:"revision"`
	State               BrowserSessionState `json:"state"`
	StopReason          string              `json:"stop_reason,omitempty"`
	HandbackReason      HandbackReason      `json:"handback_reason,omitempty"`
	HandbackURL         string              `json:"handback_url,omitempty"`
	StoppedTarget       string              `json:"stopped_target,omitempty"`
	RequiresReselection bool                `json:"requires_reselection,omitempty"`
	ProfileDir          string              `json:"-"`
	CreatedAt           time.Time           `json:"created_at"`
	UpdatedAt           time.Time           `json:"updated_at"`
}

type browserConnection struct {
	connectionID     string
	profile          string
	accountID        string
	displayName      string
	targetID         string
	generation       uint64
	permittedOrigins map[string]bool
	openOrigins      map[string]bool
	broker           *browserBroker
	isolatedRunner   IsolatedBrowserRunner
}

type browserSession struct {
	view       BrowserSessionView
	action     policy.Action
	broker     *browserBroker
	runner     IsolatedBrowserRunner
	profileDir string
	ctx        context.Context
	cancel     context.CancelFunc
	unsub      func()
}

type haltedBrowser struct {
	sessionID  string
	broker     *browserBroker
	profileDir string
	unsub      func()
	cause      error
}

// BrowserSessionManager separates isolated server browsers (default) from explicitly
// granted client browser profiles, enforces generation-bound grants and T025 owner controls,
// handles login/MFA/CAPTCHA handback, prefers APIs, and supports fail-closed workflow replay.
type BrowserSessionManager struct {
	mu          sync.Mutex
	actions     *policy.Store
	gate        OwnerControlGate
	now         func() time.Time
	conns       map[string]*browserConnection
	sessions    map[string]*browserSession
	apiAdapters map[string]BrowserAPIAdapter
	defaultConn string
	activity    []ActivityEvent
}

// NewBrowserSessionManager constructs a BrowserSessionManager.
// Client browser attachment and active client control fail closed unless gate is authorized.
func NewBrowserSessionManager(actions *policy.Store, gate OwnerControlGate, now func() time.Time) *BrowserSessionManager {
	if now == nil {
		now = time.Now
	}
	return &BrowserSessionManager{
		actions:     actions,
		gate:        gate,
		now:         now,
		conns:       make(map[string]*browserConnection),
		sessions:    make(map[string]*browserSession),
		apiAdapters: make(map[string]BrowserAPIAdapter),
	}
}

// RegisterAPIAdapter registers a structured API adapter preferred over browser rendering for origin.
func (m *BrowserSessionManager) RegisterAPIAdapter(rawOrigin string, adapter BrowserAPIAdapter) error {
	origin, err := browserCanonicalHTTPSOrigin(rawOrigin)
	if err != nil {
		return err
	}
	if adapter == nil {
		return errors.New("api adapter is required")
	}
	m.mu.Lock()
	m.apiAdapters[origin] = adapter
	m.mu.Unlock()
	return nil
}

// RegisterConnection registers a server-isolated or client-granted browser connection.
func (m *BrowserSessionManager) RegisterConnection(cfg BrowserConnectionConfig) (uint64, error) {
	connID := strings.TrimSpace(cfg.ConnectionID)
	accountID := strings.TrimSpace(cfg.AccountID)
	targetID := strings.TrimSpace(cfg.TargetID)
	profile := strings.TrimSpace(cfg.Profile)
	if profile == "" {
		profile = ProfileServerIsolated
	}
	if profile != ProfileServerIsolated && profile != ProfileClientGranted {
		return 0, fmt.Errorf("unsupported browser profile %q", profile)
	}
	if connID == "" || accountID == "" || targetID == "" {
		return 0, errors.New("connection_id, account_id, and target_id are required")
	}

	permitted := make(map[string]bool, len(cfg.PermittedOrigins))
	for _, raw := range cfg.PermittedOrigins {
		o, err := browserCanonicalHTTPSOrigin(raw)
		if err != nil {
			return 0, fmt.Errorf("permitted origin %q: %w", raw, err)
		}
		permitted[o] = true
	}
	openSet := make(map[string]bool, len(cfg.OpenOrigins))
	for _, raw := range cfg.OpenOrigins {
		o, err := browserCanonicalHTTPSOrigin(raw)
		if err != nil {
			return 0, fmt.Errorf("open origin %q: %w", raw, err)
		}
		if !permitted[o] {
			return 0, fmt.Errorf("open origin %q must also be permitted", o)
		}
		openSet[o] = true
	}

	runner := cfg.IsolatedRunner
	if profile == ProfileServerIsolated && runner == nil {
		runner = &ServerIsolatedHTTPBrowser{}
	}
	broker := cfg.Broker
	if profile == ProfileClientGranted && broker == nil {
		return 0, errors.New("client browser broker is required for client_granted profile")
	}

	m.mu.Lock()
	var nextGen uint64 = 1
	if existing, ok := m.conns[connID]; ok {
		nextGen = existing.generation + 1
	}
	if m.actions != nil {
		if persistedGen := m.actions.ConnectionGeneration(connID); persistedGen > nextGen {
			nextGen = persistedGen
		}
		if err := m.actions.SetConnectionGeneration(connID, nextGen); err != nil && !(profile == ProfileServerIsolated && errors.Is(err, os.ErrPermission)) {
			m.mu.Unlock()
			return 0, err
		}
	}
	c := &browserConnection{
		connectionID:     connID,
		profile:          profile,
		accountID:        accountID,
		displayName:      strings.TrimSpace(cfg.DisplayName),
		targetID:         targetID,
		generation:       nextGen,
		permittedOrigins: permitted,
		openOrigins:      openSet,
		broker:           broker,
		isolatedRunner:   runner,
	}
	m.conns[connID] = c
	if profile == ProfileServerIsolated && m.defaultConn == "" {
		m.defaultConn = connID
	}
	m.recordActivityLocked(ActivityEvent{
		Subsystem:    "browser",
		Profile:      profile,
		ConnectionID: connID,
		AccountID:    accountID,
		Generation:   nextGen,
		Target:       targetID,
		Operation:    "register_connection",
		State:        "registered",
		Detail:       c.displayName,
	})
	m.mu.Unlock()
	return nextGen, nil
}

// ReplaceConnection replaces the underlying browser account/target (even with the same display name),
// immediately halting active sessions, invalidating grants/approvals, and requiring fresh selection and grant.
func (m *BrowserSessionManager) ReplaceConnection(connID, newAccountID, displayName, newTargetID string) (uint64, error) {
	connID = strings.TrimSpace(connID)
	newAccountID = strings.TrimSpace(newAccountID)
	newTargetID = strings.TrimSpace(newTargetID)
	if connID == "" || newAccountID == "" || newTargetID == "" {
		return 0, errors.New("connection_id, new_account_id, and new_target_id are required")
	}

	m.mu.Lock()
	old, ok := m.conns[connID]
	if !ok {
		m.mu.Unlock()
		return 0, ErrSessionNotFound
	}
	nextGen := old.generation + 1
	if m.actions != nil {
		_, binding, err := m.actions.ReplaceConnection(connID, newAccountID, strings.TrimSpace(displayName), "", "")
		if err != nil {
			m.mu.Unlock()
			return 0, err
		}
		if binding.Generation > nextGen {
			nextGen = binding.Generation
		} else if binding.Generation < nextGen {
			if err := m.actions.SetConnectionGeneration(connID, nextGen); err != nil {
				m.mu.Unlock()
				return 0, err
			}
		}
	}
	halted := m.haltByConnectionLocked(connID, BrowserStateTargetReplaced, HandbackTargetReplaced, "browser account or connection replaced; fresh selection and grant required", true, ErrTargetReplaced)
	broker := old.broker
	oldTarget := old.targetID
	m.conns[connID] = &browserConnection{
		connectionID:     connID,
		profile:          old.profile,
		accountID:        newAccountID,
		displayName:      strings.TrimSpace(displayName),
		targetID:         newTargetID,
		generation:       nextGen,
		permittedOrigins: make(map[string]bool),
		openOrigins:      make(map[string]bool),
		broker:           old.broker,
		isolatedRunner:   old.isolatedRunner,
	}
	m.recordActivityLocked(ActivityEvent{
		Subsystem:      "browser",
		Profile:        old.profile,
		ConnectionID:   connID,
		AccountID:      newAccountID,
		Generation:     nextGen,
		Target:         newTargetID,
		Operation:      "replace_connection",
		State:          string(BrowserStateTargetReplaced),
		Detail:         "account replaced; fresh target selection and grant required",
		HandbackReason: HandbackTargetReplaced,
		StoppedTarget:  oldTarget,
	})
	m.mu.Unlock()

	if broker != nil {
		broker.RevokeGeneration("browser account replaced")
	}
	if hub, ok := m.gate.(*OwnerControlHub); ok {
		hub.ClearTargetSelection("browser target replaced; owner reselection required")
	}
	cleanupHaltedBrowsers(halted)
	return nextGen, nil
}

// RevokeConnection immediately halts every active browser session bound to connID,
// revokes the broker generation and origin permissions, and removes the connection registration.
func (m *BrowserSessionManager) RevokeConnection(connID, reason string) int {
	connID = strings.TrimSpace(connID)
	if connID == "" {
		return 0
	}
	reason = sanitizeActivityText(reason)
	if reason == "" {
		reason = "browser connection revoked"
	}
	m.mu.Lock()
	halted := m.haltByConnectionLocked(connID, BrowserStateRevoked, HandbackOwnerStop, reason, false, ErrSessionRevoked)
	var broker *browserBroker
	if old, ok := m.conns[connID]; ok {
		broker = old.broker
		delete(m.conns, connID)
		if m.defaultConn == connID {
			m.defaultConn = ""
		}
		m.recordActivityLocked(ActivityEvent{
			Subsystem:      "browser",
			Profile:        old.profile,
			ConnectionID:   connID,
			AccountID:      old.accountID,
			Generation:     old.generation,
			Target:         old.targetID,
			Operation:      "revoke_connection",
			State:          string(BrowserStateRevoked),
			Detail:         reason,
			HandbackReason: HandbackOwnerStop,
			StoppedTarget:  old.targetID,
		})
	}
	m.mu.Unlock()
	if broker != nil {
		broker.RevokeGeneration(reason)
	}
	cleanupHaltedBrowsers(halted)
	return len(halted)
}

// OnConnectionReplaced synchronizes an external connection replacement into the browser manager,
// halting active sessions, clearing origin permissions, revoking broker generation, and requiring reselection.
func (m *BrowserSessionManager) OnConnectionReplaced(connID, newAccountID, displayName, newTargetID string, newGen uint64) int {
	connID = strings.TrimSpace(connID)
	if connID == "" {
		return 0
	}
	m.mu.Lock()
	halted := m.haltByConnectionLocked(connID, BrowserStateTargetReplaced, HandbackTargetReplaced, "browser account or connection replaced; fresh selection and grant required", true, ErrTargetReplaced)
	var broker *browserBroker
	if old, ok := m.conns[connID]; ok {
		broker = old.broker
		nextGen := old.generation + 1
		if newGen > nextGen {
			nextGen = newGen
		}
		acct := strings.TrimSpace(newAccountID)
		if acct == "" {
			acct = old.accountID
		}
		lbl := strings.TrimSpace(displayName)
		if lbl == "" {
			lbl = old.displayName
		}
		tgt := strings.TrimSpace(newTargetID)
		if tgt == "" {
			tgt = old.targetID
		}
		m.conns[connID] = &browserConnection{
			connectionID:     connID,
			profile:          old.profile,
			accountID:        acct,
			displayName:      lbl,
			targetID:         tgt,
			generation:       nextGen,
			permittedOrigins: make(map[string]bool),
			openOrigins:      make(map[string]bool),
			broker:           old.broker,
			isolatedRunner:   old.isolatedRunner,
		}
		m.recordActivityLocked(ActivityEvent{
			Subsystem:      "browser",
			Profile:        old.profile,
			ConnectionID:   connID,
			AccountID:      acct,
			Generation:     nextGen,
			Target:         tgt,
			Operation:      "replace_connection",
			State:          string(BrowserStateTargetReplaced),
			Detail:         "account replaced; fresh target selection and grant required",
			HandbackReason: HandbackTargetReplaced,
			StoppedTarget:  old.targetID,
		})
	}
	m.mu.Unlock()
	if broker != nil {
		broker.RevokeGeneration("browser account replaced")
	}
	cleanupHaltedBrowsers(halted)
	return len(halted)
}

// GrantClientBrowser records an explicit generation- and origin-bound owner grant for client browser access.
func (m *BrowserSessionManager) GrantClientBrowser(req BrowserGrantRequest) (policy.Action, error) {
	if m.gate == nil {
		return policy.Action{}, ErrOwnerControlsUnauthorized
	}
	if err := m.gate.CheckTarget(m.now(), req.TargetID); err != nil {
		return policy.Action{}, err
	}
	if m.actions == nil {
		return policy.Action{}, errors.New("policy store is required for client browser grants")
	}
	if strings.TrimSpace(req.GrantID) == "" {
		return policy.Action{}, errors.New("grant_id is required")
	}
	op := strings.TrimSpace(req.Operation)
	if op != "tab_search" && op != "navigate" {
		return policy.Action{}, fmt.Errorf("unsupported browser grant operation %q", op)
	}
	origin, err := browserCanonicalHTTPSOrigin(req.Origin)
	if err != nil {
		return policy.Action{}, err
	}

	m.mu.Lock()
	c, ok := m.conns[strings.TrimSpace(req.ConnectionID)]
	if !ok {
		m.mu.Unlock()
		return policy.Action{}, ErrSessionNotFound
	}
	if c.profile != ProfileClientGranted {
		m.mu.Unlock()
		return policy.Action{}, fmt.Errorf("%w: connection %q is not client_granted", ErrTargetSwitchBlocked, c.connectionID)
	}
	if c.accountID != strings.TrimSpace(req.AccountID) || c.targetID != strings.TrimSpace(req.TargetID) {
		m.mu.Unlock()
		return policy.Action{}, ErrTargetReplaced
	}
	connID := c.connectionID
	accountID := c.accountID
	generation := c.generation
	targetID := c.targetID
	owner := strings.TrimSpace(req.Owner)
	if owner == "" {
		owner = m.gate.State().OwnerID
	}
	if owner == "" {
		owner = "owner"
	}
	m.mu.Unlock()

	action := m.buildClientAction(op, connID, accountID, generation, targetID, origin, req.Revision, owner)

	// Persist durable policy grant BEFORE mutating in-memory origin permissions or broker state.
	if err := m.actions.GrantOwner(req.GrantID, action); err != nil {
		return policy.Action{}, err
	}

	m.mu.Lock()
	cur, exists := m.conns[connID]
	if !exists || cur.profile != ProfileClientGranted || cur.generation != generation || cur.accountID != accountID || cur.targetID != targetID {
		m.mu.Unlock()
		_ = m.actions.RevokeOwner(req.GrantID)
		return policy.Action{}, ErrTargetReplaced
	}
	cur.permittedOrigins[origin] = true
	if op == "navigate" {
		cur.openOrigins[origin] = true
	}
	broker := cur.broker
	m.mu.Unlock()

	if broker != nil {
		_ = broker.AllowOrigin(origin)
	}
	m.recordActivity(ActivityEvent{
		Subsystem:    "browser",
		Profile:      ProfileClientGranted,
		ConnectionID: action.Connection,
		AccountID:    action.Account,
		Generation:   action.Generation,
		Target:       origin,
		Operation:    "grant_" + op,
		State:        "granted",
		Detail:       "explicit client browser origin grant recorded",
	})
	return action, nil
}

func (m *BrowserSessionManager) buildClientAction(op, connID, accountID string, generation uint64, targetID, origin string, revision int64, owner string) policy.Action {
	device := ""
	actionOrigin := origin
	if m.actions != nil && connID != "" {
		if binding, ok := m.actions.Connection(connID); ok && !binding.Revoked && binding.Account == accountID && binding.Generation == generation {
			device = binding.Device
			if binding.Origin != "" {
				if canonBound, err := browserCanonicalHTTPSOrigin(binding.Origin); err == nil && canonBound == origin {
					actionOrigin = binding.Origin
				}
			}
		}
	}
	return policy.Action{
		Revision:       revision,
		Operation:      "browser_" + op,
		Connection:     connID,
		Account:        accountID,
		Generation:     generation,
		Device:         device,
		Origin:         actionOrigin,
		Target:         targetID,
		Payload:        origin,
		Classification: "private_client_browser",
		Owner:          owner,
	}
}

// RevokeOrigin immediately revokes an origin grant, cancels active navigation/search
// sessions for that origin, and guarantees zero further extraction is accepted.
func (m *BrowserSessionManager) RevokeOrigin(connID, rawOrigin, reason string) error {
	origin, err := browserCanonicalHTTPSOrigin(rawOrigin)
	if err != nil {
		return err
	}
	reason = sanitizeActivityText(reason)
	if reason == "" {
		reason = "origin grant revoked"
	}

	m.mu.Lock()
	c, ok := m.conns[strings.TrimSpace(connID)]
	if !ok {
		m.mu.Unlock()
		return ErrSessionNotFound
	}
	delete(c.permittedOrigins, origin)
	delete(c.openOrigins, origin)
	broker := c.broker

	var halted []haltedBrowser
	for _, s := range m.sessions {
		if s.view.State == BrowserStateActive && s.view.ConnectionID == c.connectionID &&
			(s.view.Origin == origin || s.view.Origin == "") {
			if h, ok := m.haltSessionLocked(s, BrowserStateRevoked, HandbackOwnerStop, reason, false, ErrSessionRevoked); ok {
				halted = append(halted, h)
			}
		}
	}
	m.recordActivityLocked(ActivityEvent{
		Subsystem:      "browser",
		Profile:        c.profile,
		ConnectionID:   c.connectionID,
		AccountID:      c.accountID,
		Generation:     c.generation,
		Target:         origin,
		Operation:      "revoke_origin",
		State:          string(BrowserStateRevoked),
		Detail:         reason,
		HandbackReason: HandbackOwnerStop,
		StoppedTarget:  origin,
	})
	m.mu.Unlock()

	if broker != nil {
		_ = broker.RevokeOrigin(origin)
	}
	cleanupHaltedBrowsers(halted)
	return nil
}

// RevokeGrant revokes a grant in policy.Store and immediately halts any matching active session.
func (m *BrowserSessionManager) RevokeGrant(grantID, reason string) error {
	if m.actions == nil {
		return errors.New("policy store is required")
	}
	if err := m.actions.RevokeOwner(grantID); err != nil {
		return err
	}
	reason = sanitizeActivityText(reason)
	if reason == "" {
		reason = "browser grant revoked"
	}
	m.mu.Lock()
	var halted []haltedBrowser
	for _, s := range m.sessions {
		if s.view.State != BrowserStateActive || s.view.Profile != ProfileClientGranted {
			continue
		}
		dec, _, err := m.actions.Proposal(s.action)
		if err != nil || dec != policy.Authorized {
			if h, ok := m.haltSessionLocked(s, BrowserStateRevoked, HandbackOwnerStop, reason, false, ErrSessionRevoked); ok {
				halted = append(halted, h)
			}
		}
	}
	m.mu.Unlock()
	cleanupHaltedBrowsers(halted)
	return nil
}

// OpenSession opens an isolated server browser session (default) or an explicitly granted client session.
func (m *BrowserSessionManager) OpenSession(ctx context.Context, req BrowserSessionRequest) (BrowserSessionView, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return BrowserSessionView{}, err
	}

	profile := strings.TrimSpace(req.Profile)
	if profile == "" {
		profile = ProfileServerIsolated
	}
	if profile != ProfileServerIsolated && profile != ProfileClientGranted {
		return BrowserSessionView{}, fmt.Errorf("unsupported browser profile %q", profile)
	}

	var canonOrigin string
	if strings.TrimSpace(req.Origin) != "" {
		var err error
		canonOrigin, err = browserCanonicalHTTPSOrigin(req.Origin)
		if err != nil {
			return BrowserSessionView{}, err
		}
	}

	if profile == ProfileClientGranted {
		if !req.ExplicitTaskRequest {
			return BrowserSessionView{}, fmt.Errorf("%w: real client browser requires explicit task request", policy.ErrApprovalRequired)
		}
		if m.gate == nil {
			return BrowserSessionView{}, ErrOwnerControlsUnauthorized
		}
		if err := m.gate.Check(m.now()); err != nil {
			return BrowserSessionView{}, err
		}
	}

	m.mu.Lock()
	connID := strings.TrimSpace(req.ConnectionID)
	if connID == "" && profile == ProfileServerIsolated {
		connID = m.defaultConn
	}
	c, ok := m.conns[connID]
	if !ok {
		m.mu.Unlock()
		return BrowserSessionView{}, fmt.Errorf("%w: no browser connection %q", ErrSessionNotFound, connID)
	}
	// Never silently switch profiles or targets.
	if c.profile != profile {
		m.mu.Unlock()
		return BrowserSessionView{}, fmt.Errorf("%w: requested profile %q but connection %q is %q", ErrTargetSwitchBlocked, profile, connID, c.profile)
	}
	if req.AccountID != "" && c.accountID != strings.TrimSpace(req.AccountID) {
		m.mu.Unlock()
		return BrowserSessionView{}, ErrTargetReplaced
	}
	if req.TargetID != "" && c.targetID != strings.TrimSpace(req.TargetID) {
		m.mu.Unlock()
		return BrowserSessionView{}, ErrTargetReplaced
	}

	op := strings.TrimSpace(req.Operation)
	if profile == ProfileClientGranted {
		if op == "" {
			op = "tab_search"
		}
		if op != "tab_search" && op != "navigate" {
			m.mu.Unlock()
			return BrowserSessionView{}, fmt.Errorf("unsupported client browser operation %q", op)
		}
		if canonOrigin == "" {
			m.mu.Unlock()
			return BrowserSessionView{}, errors.New("explicit https origin is required for client browser session")
		}
		if !c.permittedOrigins[canonOrigin] {
			m.mu.Unlock()
			return BrowserSessionView{}, policy.ErrApprovalRequired
		}
		if op == "navigate" && !c.openOrigins[canonOrigin] {
			m.mu.Unlock()
			return BrowserSessionView{}, policy.ErrApprovalRequired
		}
	}
	connCopy := *c
	m.mu.Unlock()

	var action policy.Action
	var profileDir string
	if profile == ProfileClientGranted {
		if err := m.gate.CheckTarget(m.now(), connCopy.targetID); err != nil {
			return BrowserSessionView{}, err
		}
		if m.actions == nil {
			return BrowserSessionView{}, ErrOwnerControlsUnauthorized
		}
		owner := m.gate.State().OwnerID
		if owner == "" {
			owner = "owner"
		}
		action = m.buildClientAction(
			op,
			connCopy.connectionID,
			connCopy.accountID,
			connCopy.generation,
			connCopy.targetID,
			canonOrigin,
			req.Revision,
			owner,
		)
		dec, _, err := m.actions.Proposal(action)
		if err != nil {
			return BrowserSessionView{}, err
		}
		if dec != policy.Authorized {
			return BrowserSessionView{}, policy.ErrApprovalRequired
		}
	} else {
		dir, err := os.MkdirTemp("", "continuant-browser-iso-*")
		if err != nil {
			return BrowserSessionView{}, fmt.Errorf("create isolated browser profile: %w", err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			_ = os.RemoveAll(dir)
			return BrowserSessionView{}, fmt.Errorf("chmod isolated browser profile: %w", err)
		}
		profileDir = dir
	}

	now := m.now().UTC()
	sessCtx, cancel := context.WithCancel(context.Background())
	sessID := newOpaqueID("brw")
	s := &browserSession{
		view: BrowserSessionView{
			ID:           sessID,
			Profile:      profile,
			ConnectionID: connCopy.connectionID,
			AccountID:    connCopy.accountID,
			DisplayName:  connCopy.displayName,
			TargetID:     connCopy.targetID,
			Origin:       canonOrigin,
			Operation:    op,
			Generation:   connCopy.generation,
			Revision:     req.Revision,
			State:        BrowserStateActive,
			ProfileDir:   profileDir,
			CreatedAt:    now,
			UpdatedAt:    now,
		},
		action:     action,
		broker:     connCopy.broker,
		runner:     connCopy.isolatedRunner,
		profileDir: profileDir,
		ctx:        sessCtx,
		cancel:     cancel,
	}

	if m.gate != nil {
		s.unsub = m.gate.SubscribeStop(func(reason string) {
			st := m.gate.State()
			bState := BrowserStateStopped
			hb := HandbackOwnerStop
			cause := ErrOwnerStopped
			if st.ControlLost {
				bState = BrowserStateControlLost
				hb = HandbackControlLoss
				cause = ErrControlLoss
			}
			m.haltSessionByID(sessID, bState, hb, reason, false, cause)
		})
	}

	var gateGen uint64
	if profile == ProfileClientGranted {
		if err := m.gate.CheckTarget(m.now(), connCopy.targetID); err != nil {
			if s.unsub != nil {
				s.unsub()
			}
			cancel()
			if profileDir != "" {
				_ = os.RemoveAll(profileDir)
			}
			return BrowserSessionView{}, err
		}
		gateGen = m.gate.State().Generation
	}

	m.mu.Lock()
	cur, exists := m.conns[connCopy.connectionID]
	if !exists || cur.generation != connCopy.generation || cur.accountID != connCopy.accountID || cur.targetID != connCopy.targetID {
		m.mu.Unlock()
		if s.unsub != nil {
			s.unsub()
		}
		cancel()
		if profileDir != "" {
			_ = os.RemoveAll(profileDir)
		}
		return BrowserSessionView{}, ErrTargetReplaced
	}
	if profile == ProfileClientGranted {
		st := m.gate.State()
		checkNow := m.now().UTC()
		expired := !st.LastHeartbeat.IsZero() && st.HeartbeatTTL > 0 && checkNow.Sub(st.LastHeartbeat) > st.HeartbeatTTL
		if st.Stopped || st.ControlLost || !st.Authorized || !st.ActivityVisible || !st.StopArmed || !st.HandbackReady || st.Generation != gateGen || expired || st.SelectedTarget != connCopy.targetID {
			m.mu.Unlock()
			if s.unsub != nil {
				s.unsub()
			}
			cancel()
			if profileDir != "" {
				_ = os.RemoveAll(profileDir)
			}
			if expired {
				_ = m.gate.Check(checkNow)
				return BrowserSessionView{}, ErrControlLoss
			}
			if st.Stopped {
				return BrowserSessionView{}, ErrOwnerStopped
			}
			if st.ControlLost || st.Generation != gateGen {
				return BrowserSessionView{}, ErrControlLoss
			}
			if st.SelectedTarget != connCopy.targetID {
				return BrowserSessionView{}, fmt.Errorf("%w: target %q is not selected by owner", ErrTargetSwitchBlocked, connCopy.targetID)
			}
			return BrowserSessionView{}, ErrOwnerControlsUnauthorized
		}
	}
	m.sessions[sessID] = s
	m.recordActivityLocked(ActivityEvent{
		Subsystem:    "browser",
		SessionID:    sessID,
		Profile:      profile,
		ConnectionID: connCopy.connectionID,
		AccountID:    connCopy.accountID,
		Generation:   connCopy.generation,
		Target:       canonOrigin,
		Operation:    "open_session",
		State:        string(BrowserStateActive),
		Detail:       connCopy.displayName,
	})
	view := s.view
	m.mu.Unlock()
	return view, nil
}

// FetchIsolatedPage fetches a URL in an isolated server browser session, preferring a
// registered structured API adapter when available and handing back on login/MFA/CAPTCHA.
func (m *BrowserSessionManager) FetchIsolatedPage(ctx context.Context, sessionID, rawURL string) (IsolatedBrowserPage, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	safeURL, origin, err := browserSanitizeHTTPSURL(rawURL)
	if err != nil {
		return IsolatedBrowserPage{}, err
	}

	s, err := m.validateBrowserSession(sessionID, ProfileServerIsolated, origin)
	if err != nil {
		return IsolatedBrowserPage{}, err
	}

	m.mu.Lock()
	apiAdapter := m.apiAdapters[origin]
	m.mu.Unlock()

	callCtx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	go func() {
		select {
		case <-ctx.Done():
			cancel()
		case <-callCtx.Done():
		}
	}()

	var page IsolatedBrowserPage
	if apiAdapter != nil {
		page, err = apiAdapter.FetchAPI(callCtx, rawURL)
		if err == nil {
			page.Source = "api"
			if page.Origin == "" {
				page.Origin = origin
			}
			if page.URL == "" {
				page.URL = safeURL
			}
			m.recordActivity(ActivityEvent{
				Subsystem:    "browser",
				SessionID:    sessionID,
				Profile:      ProfileServerIsolated,
				ConnectionID: s.view.ConnectionID,
				AccountID:    s.view.AccountID,
				Generation:   s.view.Generation,
				Target:       origin,
				Operation:    "api_read",
				State:        string(BrowserStateActive),
				Detail:       "preferred structured API adapter",
			})
			return page, nil
		}
	}

	page, err = s.runner.FetchIsolated(callCtx, s.profileDir, rawURL)
	if err != nil {
		if errors.Is(err, ErrHandbackRequired) || page.HandbackReason != HandbackNone {
			hb := page.HandbackReason
			if hb == HandbackNone {
				hb = HandbackLogin
			}
			m.haltSessionHandback(sessionID, hb, safeURL, "login/MFA/CAPTCHA gate detected; handing back to owner")
			return page, fmt.Errorf("%w: %s", ErrHandbackRequired, hb)
		}
		return IsolatedBrowserPage{}, err
	}
	if page.Origin != "" && page.Origin != origin {
		m.haltSessionByID(sessionID, BrowserStateTargetReplaced, HandbackTargetReplaced, "cross-origin target drift blocked", true, ErrTargetSwitchBlocked)
		return IsolatedBrowserPage{}, ErrTargetSwitchBlocked
	}
	if hb, needHB := DetectBrowserHandback(page.URL, page.Title, page.Text, page.StatusCode); needHB {
		m.haltSessionHandback(sessionID, hb, safeURL, "login/MFA/CAPTCHA gate detected; handing back to owner")
		return IsolatedBrowserPage{
			URL:            safeURL,
			Origin:         origin,
			Title:          page.Title,
			StatusCode:     page.StatusCode,
			Source:         ProfileServerIsolated,
			HandbackReason: hb,
		}, fmt.Errorf("%w: %s", ErrHandbackRequired, hb)
	}
	m.recordActivity(ActivityEvent{
		Subsystem:    "browser",
		SessionID:    sessionID,
		Profile:      ProfileServerIsolated,
		ConnectionID: s.view.ConnectionID,
		AccountID:    s.view.AccountID,
		Generation:   s.view.Generation,
		Target:       origin,
		Operation:    "isolated_fetch",
		State:        string(BrowserStateActive),
		Detail:       page.Title,
	})
	return page, nil
}

// ExecuteClientTask executes a tab search or explicitly granted page navigation on a
// client_granted session, enforcing owner controls, immutable target binding, and immediate revocation.
func (m *BrowserSessionManager) ExecuteClientTask(ctx context.Context, sessionID, query, openURL string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	targetOrigin := ""
	if strings.TrimSpace(openURL) != "" {
		_, origin, err := browserSanitizeHTTPSURL(openURL)
		if err != nil {
			return "", err
		}
		targetOrigin = origin
	}

	s, err := m.validateBrowserSession(sessionID, ProfileClientGranted, targetOrigin)
	if err != nil {
		return "", err
	}
	if openURL != "" && s.view.Operation != "navigate" {
		return "", fmt.Errorf("%w: session was not granted navigate permission", policy.ErrApprovalRequired)
	}
	if targetOrigin == "" {
		targetOrigin = s.view.Origin
	}
	if s.view.Origin != "" && targetOrigin != s.view.Origin {
		return "", fmt.Errorf("%w: origin %q does not match session origin %q", ErrTargetSwitchBlocked, targetOrigin, s.view.Origin)
	}

	callCtx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	go func() {
		select {
		case <-ctx.Done():
			cancel()
		case <-callCtx.Done():
		}
	}()

	m.recordActivity(ActivityEvent{
		Subsystem:    "browser",
		SessionID:    sessionID,
		Profile:      ProfileClientGranted,
		ConnectionID: s.view.ConnectionID,
		AccountID:    s.view.AccountID,
		Generation:   s.view.Generation,
		Target:       targetOrigin,
		Operation:    s.view.Operation,
		State:        string(BrowserStateActive),
	})

	text, err := s.broker.readWithSession(callCtx, sessionID, targetOrigin, query, openURL)
	if err != nil {
		if errors.Is(err, ErrHandbackRequired) {
			m.haltSessionHandback(sessionID, HandbackLogin, openURL, err.Error())
		}
		if errors.Is(err, context.Canceled) {
			if _, valErr := m.validateBrowserSession(sessionID, ProfileClientGranted, targetOrigin); valErr != nil {
				return "", valErr
			}
		}
		return "", err
	}

	// Post-fetch verification: guarantee zero extracted text leaks if revoked or replaced mid-flight.
	if _, err := m.validateBrowserSession(sessionID, ProfileClientGranted, targetOrigin); err != nil {
		return "", err
	}
	return text, nil
}

// ReplayWorkflow executes a deterministic read-only workflow in an isolated server browser session.
// Writes are rejected on general browsing workers, changed UI anchors fail closed, and login/MFA/CAPTCHA
// gates trigger immediate handback.
func (m *BrowserSessionManager) ReplayWorkflow(ctx context.Context, sessionID string, wf BrowserWorkflow) (BrowserWorkflowResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	canonOrigin, err := browserCanonicalHTTPSOrigin(wf.Origin)
	if err != nil {
		return BrowserWorkflowResult{}, err
	}
	if len(wf.Steps) == 0 {
		return BrowserWorkflowResult{}, errors.New("workflow has no steps")
	}
	if _, err := m.validateBrowserSession(sessionID, ProfileServerIsolated, canonOrigin); err != nil {
		return BrowserWorkflowResult{}, err
	}

	res := BrowserWorkflowResult{WorkflowID: wf.ID}
	var lastPage IsolatedBrowserPage

	for _, step := range wf.Steps {
		if _, err := m.validateBrowserSession(sessionID, ProfileServerIsolated, canonOrigin); err != nil {
			return res, err
		}
		switch step.Kind {
		case BrowserStepWrite:
			// Plan invariant: reject writes from general browsing workers.
			m.recordActivity(ActivityEvent{
				Subsystem: "browser",
				SessionID: sessionID,
				Profile:   ProfileServerIsolated,
				Target:    canonOrigin,
				Operation: "workflow_write_rejected",
				State:     "denied",
				Detail:    "general browsing worker rejected write step",
			})
			return res, ErrBrowserWriteRejected

		case BrowserStepNavigate:
			_, stepOrigin, err := browserSanitizeHTTPSURL(step.URL)
			if err != nil {
				return res, err
			}
			if stepOrigin != canonOrigin {
				return res, ErrTargetSwitchBlocked
			}
			page, err := m.FetchIsolatedPage(ctx, sessionID, step.URL)
			if err != nil {
				res.HandbackReason = page.HandbackReason
				return res, err
			}
			if page.Source == "api" {
				res.UsedAPI = true
			}
			lastPage = page
			res.Pages = append(res.Pages, page)
			res.CompletedSteps++

		case BrowserStepAssertAnchor:
			anchor := strings.TrimSpace(step.ExpectedAnchor)
			if anchor == "" {
				return res, ErrWorkflowLayoutChanged
			}
			found := strings.Contains(lastPage.Text, anchor) || strings.Contains(lastPage.Title, anchor)
			if !found {
				for _, a := range lastPage.Anchors {
					if a == anchor {
						found = true
						break
					}
				}
			}
			if !found {
				m.recordActivity(ActivityEvent{
					Subsystem: "browser",
					SessionID: sessionID,
					Profile:   ProfileServerIsolated,
					Target:    canonOrigin,
					Operation: "workflow_anchor_mismatch",
					State:     "failed_closed",
					Detail:    "expected UI anchor missing; refusing to guess",
				})
				return res, fmt.Errorf("%w: missing anchor %q", ErrWorkflowLayoutChanged, anchor)
			}
			res.CompletedSteps++

		case BrowserStepExtract:
			if lastPage.URL == "" {
				return res, ErrWorkflowLayoutChanged
			}
			res.CompletedSteps++

		default:
			return res, fmt.Errorf("unsupported workflow step %q", step.Kind)
		}
	}
	return res, nil
}

func (m *BrowserSessionManager) validateBrowserSession(sessionID, wantProfile, wantOrigin string) (*browserSession, error) {
	m.mu.Lock()
	s, ok := m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return nil, ErrSessionNotFound
	}
	state := s.view.State
	profile := s.view.Profile
	connID := s.view.ConnectionID
	gen := s.view.Generation
	accountID := s.view.AccountID
	targetID := s.view.TargetID
	sessOrigin := s.view.Origin
	op := s.view.Operation
	action := s.action
	c := m.conns[connID]
	originStillPermitted := true
	if c != nil && profile == ProfileClientGranted {
		checkOrigin := wantOrigin
		if checkOrigin == "" {
			checkOrigin = sessOrigin
		}
		if checkOrigin != "" {
			if !c.permittedOrigins[checkOrigin] {
				originStillPermitted = false
			}
			if op == "navigate" && !c.openOrigins[checkOrigin] {
				originStillPermitted = false
			}
		}
	}
	m.mu.Unlock()

	if state != BrowserStateActive {
		return nil, browserStateToError(state)
	}
	if wantProfile != "" && profile != wantProfile {
		return nil, fmt.Errorf("%w: session profile %q != %q", ErrTargetSwitchBlocked, profile, wantProfile)
	}
	if sessOrigin != "" && wantOrigin != "" && sessOrigin != wantOrigin {
		return nil, fmt.Errorf("%w: origin %q != session origin %q", ErrTargetSwitchBlocked, wantOrigin, sessOrigin)
	}
	if c == nil || c.generation != gen || c.accountID != accountID || c.targetID != targetID {
		m.haltSessionByID(sessionID, BrowserStateTargetReplaced, HandbackTargetReplaced, "browser connection or account changed", true, ErrTargetReplaced)
		return nil, ErrTargetReplaced
	}
	if profile == ProfileClientGranted {
		if m.gate == nil {
			m.haltSessionByID(sessionID, BrowserStateStopped, HandbackControlLoss, "owner controls missing", false, ErrOwnerControlsUnauthorized)
			return nil, ErrOwnerControlsUnauthorized
		}
		if err := m.gate.CheckTarget(m.now(), targetID); err != nil {
			bState := BrowserStateControlLost
			hb := HandbackControlLoss
			if errors.Is(err, ErrOwnerStopped) {
				bState = BrowserStateStopped
				hb = HandbackOwnerStop
			}
			m.haltSessionByID(sessionID, bState, hb, err.Error(), false, err)
			return nil, err
		}
		if !originStillPermitted {
			m.haltSessionByID(sessionID, BrowserStateRevoked, HandbackOwnerStop, "origin permission revoked", false, ErrSessionRevoked)
			return nil, ErrSessionRevoked
		}
		if m.actions == nil {
			m.haltSessionByID(sessionID, BrowserStateRevoked, HandbackOwnerStop, "policy store unavailable", false, ErrOwnerControlsUnauthorized)
			return nil, ErrOwnerControlsUnauthorized
		}
		dec, _, err := m.actions.Proposal(action)
		if err != nil {
			m.haltSessionByID(sessionID, BrowserStateRevoked, HandbackTargetReplaced, err.Error(), errors.Is(err, policy.ErrStale), err)
			return nil, err
		}
		if dec != policy.Authorized {
			m.haltSessionByID(sessionID, BrowserStateRevoked, HandbackOwnerStop, "client browser grant revoked", false, ErrSessionRevoked)
			return nil, ErrSessionRevoked
		}
	}
	return s, nil
}

// CloseSession closes an active session and removes any disposable server browser profile dir.
func (m *BrowserSessionManager) CloseSession(sessionID string) error {
	if !m.haltSessionByID(sessionID, BrowserStateClosed, HandbackNone, "session closed", false, context.Canceled) {
		return ErrSessionNotFound
	}
	return nil
}

// StopSession immediately stops one session and cancels any in-flight browser work.
func (m *BrowserSessionManager) StopSession(sessionID, reason string) error {
	reason = sanitizeActivityText(reason)
	if reason == "" {
		reason = "browser session stopped by owner"
	}
	if !m.haltSessionByID(sessionID, BrowserStateStopped, HandbackOwnerStop, reason, false, ErrOwnerStopped) {
		return ErrSessionNotFound
	}
	return nil
}

// StopAll immediately stops every active browser session.
func (m *BrowserSessionManager) StopAll(reason string) int {
	reason = sanitizeActivityText(reason)
	if reason == "" {
		reason = "all browser sessions stopped by owner"
	}
	m.mu.Lock()
	var halted []haltedBrowser
	for _, s := range m.sessions {
		if s.view.State == BrowserStateActive {
			if h, ok := m.haltSessionLocked(s, BrowserStateStopped, HandbackOwnerStop, reason, false, ErrOwnerStopped); ok {
				halted = append(halted, h)
			}
		}
	}
	m.mu.Unlock()
	cleanupHaltedBrowsers(halted)
	return len(halted)
}

// Session returns a snapshot of a browser session.
func (m *BrowserSessionManager) Session(sessionID string) (BrowserSessionView, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[sessionID]
	if !ok {
		return BrowserSessionView{}, false
	}
	return s.view, true
}

// Activity returns live activity events recorded by the browser session manager.
func (m *BrowserSessionManager) Activity() []ActivityEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ActivityEvent, len(m.activity))
	copy(out, m.activity)
	return out
}

func (m *BrowserSessionManager) haltSessionHandback(sessionID string, hb HandbackReason, rawURL, reason string) {
	safeURL := ""
	if u, _, err := browserSanitizeHTTPSURL(rawURL); err == nil {
		safeURL = browserTruncateUTF8(u, browserMaxURLBytes)
	}
	m.mu.Lock()
	s, ok := m.sessions[sessionID]
	if !ok || s.view.State != BrowserStateActive {
		m.mu.Unlock()
		return
	}
	s.view.HandbackURL = safeURL
	h, changed := m.haltSessionLocked(s, BrowserStateHandback, hb, reason, false, fmt.Errorf("%w: %s", ErrHandbackRequired, hb))
	m.mu.Unlock()
	if changed {
		cleanupHaltedBrowsers([]haltedBrowser{h})
	}
}

func (m *BrowserSessionManager) haltSessionByID(sessionID string, state BrowserSessionState, hb HandbackReason, reason string, reselect bool, cause error) bool {
	m.mu.Lock()
	s, ok := m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return false
	}
	h, changed := m.haltSessionLocked(s, state, hb, reason, reselect, cause)
	m.mu.Unlock()
	if changed {
		cleanupHaltedBrowsers([]haltedBrowser{h})
	}
	return true
}

func (m *BrowserSessionManager) haltByConnectionLocked(connID string, state BrowserSessionState, hb HandbackReason, reason string, reselect bool, cause error) []haltedBrowser {
	var halted []haltedBrowser
	for _, s := range m.sessions {
		if s.view.ConnectionID == connID && s.view.State == BrowserStateActive {
			if h, ok := m.haltSessionLocked(s, state, hb, reason, reselect, cause); ok {
				halted = append(halted, h)
			}
		}
	}
	return halted
}

func (m *BrowserSessionManager) haltSessionLocked(s *browserSession, state BrowserSessionState, hb HandbackReason, reason string, reselect bool, cause error) (haltedBrowser, bool) {
	if s.view.State != BrowserStateActive {
		return haltedBrowser{}, false
	}
	s.view.State = state
	s.view.StopReason = sanitizeActivityText(reason)
	s.view.HandbackReason = hb
	s.view.StoppedTarget = s.view.TargetID
	if s.view.Origin != "" {
		s.view.StoppedTarget = s.view.Origin
	}
	s.view.RequiresReselection = reselect
	s.view.UpdatedAt = m.now().UTC()
	if s.cancel != nil {
		s.cancel()
	}
	unsub := s.unsub
	s.unsub = nil
	profileDir := s.profileDir
	s.profileDir = ""

	m.recordActivityLocked(ActivityEvent{
		Subsystem:      "browser",
		SessionID:      s.view.ID,
		Profile:        s.view.Profile,
		ConnectionID:   s.view.ConnectionID,
		AccountID:      s.view.AccountID,
		Generation:     s.view.Generation,
		Target:         s.view.Origin,
		Operation:      "halt_session",
		State:          string(state),
		Detail:         reason,
		HandbackReason: hb,
		StoppedTarget:  s.view.StoppedTarget,
	})
	return haltedBrowser{
		sessionID:  s.view.ID,
		broker:     s.broker,
		profileDir: profileDir,
		unsub:      unsub,
		cause:      cause,
	}, true
}

func cleanupHaltedBrowsers(halted []haltedBrowser) {
	for _, h := range halted {
		if h.unsub != nil {
			h.unsub()
		}
		if h.broker != nil {
			h.broker.CancelSession(h.sessionID, h.cause)
		}
		if h.profileDir != "" {
			_ = os.RemoveAll(h.profileDir)
		}
	}
}

func (m *BrowserSessionManager) recordActivity(ev ActivityEvent) {
	m.mu.Lock()
	m.recordActivityLocked(ev)
	m.mu.Unlock()
}

func (m *BrowserSessionManager) recordActivityLocked(ev ActivityEvent) {
	if ev.ID == "" {
		ev.ID = newOpaqueID("act")
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = m.now().UTC()
	}
	ev.Detail = sanitizeActivityText(ev.Detail)
	ev.Target = sanitizeActivityText(ev.Target)
	ev.StoppedTarget = sanitizeActivityText(ev.StoppedTarget)
	if len(m.activity) >= maxActivityEvents {
		copy(m.activity, m.activity[1:])
		m.activity[len(m.activity)-1] = ev
	} else {
		m.activity = append(m.activity, ev)
	}
	if m.gate != nil {
		m.gate.RecordActivity(ev)
	}
}

func browserStateToError(state BrowserSessionState) error {
	switch state {
	case BrowserStateControlLost:
		return ErrControlLoss
	case BrowserStateRevoked:
		return ErrSessionRevoked
	case BrowserStateTargetReplaced:
		return ErrTargetReplaced
	case BrowserStateHandback:
		return ErrHandbackRequired
	case BrowserStateStopped:
		return ErrOwnerStopped
	default:
		return context.Canceled
	}
}

// Handler returns an HTTP handler for owner-authenticated browser session management.
// Mount under /api/browser-sessions and /api/browser-sessions/ behind owner auth in server.go.
// (Keep /api/browser/* mounted on handleBrowser for extension bearer token polling.)
func (m *BrowserSessionManager) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")

		p := r.URL.Path
		switch {
		case p == "/api/browser-sessions/activity":
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", "GET")
				browserWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			browserWriteJSON(w, http.StatusOK, map[string]any{"activity": m.Activity()})

		case p == "/api/browser-sessions/stop":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				browserWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			var req struct {
				Reason string `json:"reason"`
			}
			_ = browserDecodeJSONBody(w, r, 4096, &req)
			stopped := m.StopAll(req.Reason)
			browserWriteJSON(w, http.StatusOK, map[string]any{"stopped": stopped})

		case p == "/api/browser-sessions":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				browserWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			var req BrowserSessionRequest
			if err := browserDecodeJSONBody(w, r, 8192, &req); err != nil {
				browserWriteDecodeError(w, err)
				return
			}
			view, err := m.OpenSession(r.Context(), req)
			if err != nil {
				browserSessionWriteError(w, err)
				return
			}
			browserWriteJSON(w, http.StatusCreated, view)

		case p == "/api/browser-sessions/grants":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				browserWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			var req BrowserGrantRequest
			if err := browserDecodeJSONBody(w, r, 8192, &req); err != nil {
				browserWriteDecodeError(w, err)
				return
			}
			act, err := m.GrantClientBrowser(req)
			if err != nil {
				browserSessionWriteError(w, err)
				return
			}
			browserWriteJSON(w, http.StatusCreated, act)

		case p == "/api/browser-sessions/origins/revoke":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				browserWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			var req struct {
				ConnectionID string `json:"connection_id"`
				Origin       string `json:"origin"`
				Reason       string `json:"reason"`
			}
			if err := browserDecodeJSONBody(w, r, 4096, &req); err != nil {
				browserWriteDecodeError(w, err)
				return
			}
			if err := m.RevokeOrigin(req.ConnectionID, req.Origin, req.Reason); err != nil {
				browserSessionWriteError(w, err)
				return
			}
			browserWriteJSON(w, http.StatusOK, map[string]any{"revoked": true})

		case strings.HasPrefix(p, "/api/browser-sessions/grants/"):
			parts := strings.Split(strings.Trim(strings.TrimPrefix(p, "/api/browser-sessions/grants/"), "/"), "/")
			if len(parts) != 2 || parts[0] == "" || parts[1] != "revoke" {
				browserWriteJSONError(w, http.StatusNotFound, "not found")
				return
			}
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				browserWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			var req struct {
				Reason string `json:"reason"`
			}
			_ = browserDecodeJSONBody(w, r, 4096, &req)
			if err := m.RevokeGrant(parts[0], req.Reason); err != nil {
				browserSessionWriteError(w, err)
				return
			}
			browserWriteJSON(w, http.StatusOK, map[string]any{"revoked": true, "grant_id": parts[0]})

		case strings.HasPrefix(p, "/api/browser-sessions/connections/"):
			parts := strings.Split(strings.Trim(strings.TrimPrefix(p, "/api/browser-sessions/connections/"), "/"), "/")
			if len(parts) != 2 || parts[0] == "" || parts[1] != "replace" {
				browserWriteJSONError(w, http.StatusNotFound, "not found")
				return
			}
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				browserWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			var req struct {
				AccountID   string `json:"account_id"`
				DisplayName string `json:"display_name"`
				TargetID    string `json:"target_id"`
			}
			if err := browserDecodeJSONBody(w, r, 4096, &req); err != nil {
				browserWriteDecodeError(w, err)
				return
			}
			gen, err := m.ReplaceConnection(parts[0], req.AccountID, req.DisplayName, req.TargetID)
			if err != nil {
				browserSessionWriteError(w, err)
				return
			}
			browserWriteJSON(w, http.StatusOK, map[string]any{"replaced": true, "generation": gen, "requires_reselection": true})

		case strings.HasPrefix(p, "/api/browser-sessions/"):
			parts := strings.Split(strings.Trim(strings.TrimPrefix(p, "/api/browser-sessions/"), "/"), "/")
			if len(parts) == 1 && parts[0] != "" {
				if r.Method != http.MethodGet {
					w.Header().Set("Allow", "GET")
					browserWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
					return
				}
				view, ok := m.Session(parts[0])
				if !ok {
					browserWriteJSONError(w, http.StatusNotFound, "session not found")
					return
				}
				browserWriteJSON(w, http.StatusOK, view)
				return
			}
			if len(parts) != 2 || parts[0] == "" {
				browserWriteJSONError(w, http.StatusNotFound, "not found")
				return
			}
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				browserWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			switch parts[1] {
			case "task":
				var req struct {
					Query   string `json:"query"`
					OpenURL string `json:"open_url"`
				}
				if err := browserDecodeJSONBody(w, r, 8192, &req); err != nil {
					browserWriteDecodeError(w, err)
					return
				}
				text, err := m.ExecuteClientTask(r.Context(), parts[0], req.Query, req.OpenURL)
				if err != nil {
					browserSessionWriteError(w, err)
					return
				}
				browserWriteJSON(w, http.StatusOK, map[string]any{"text": text})
			case "stop":
				var req struct {
					Reason string `json:"reason"`
				}
				_ = browserDecodeJSONBody(w, r, 4096, &req)
				if err := m.StopSession(parts[0], req.Reason); err != nil {
					browserSessionWriteError(w, err)
					return
				}
				browserWriteJSON(w, http.StatusOK, map[string]bool{"stopped": true})
			case "close":
				if err := m.CloseSession(parts[0]); err != nil {
					browserSessionWriteError(w, err)
					return
				}
				browserWriteJSON(w, http.StatusOK, map[string]bool{"closed": true})
			default:
				browserWriteJSONError(w, http.StatusNotFound, "not found")
			}

		default:
			browserWriteJSONError(w, http.StatusNotFound, "not found")
		}
	})
}

func browserSessionWriteError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrSessionNotFound), errors.Is(err, policy.ErrNotFound):
		browserWriteJSONError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrOwnerControlsUnauthorized), errors.Is(err, ErrOwnerStopped),
		errors.Is(err, ErrControlLoss), errors.Is(err, ErrSessionRevoked),
		errors.Is(err, ErrBrowserWriteRejected), errors.Is(err, policy.ErrApprovalRequired),
		errors.Is(err, policy.ErrDenied):
		browserWriteJSONError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrTargetReplaced), errors.Is(err, ErrTargetSwitchBlocked),
		errors.Is(err, ErrHandbackRequired), errors.Is(err, ErrWorkflowLayoutChanged),
		errors.Is(err, policy.ErrStale):
		browserWriteJSONError(w, http.StatusConflict, err.Error())
	default:
		browserWriteJSONError(w, http.StatusBadRequest, err.Error())
	}
}
