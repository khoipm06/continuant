package main

import (
	"context"
	"crypto/rand"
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
}

type browserResultOutcome struct {
	text string
	err  error
}

type browserPendingRequest struct {
	id          string
	query       string
	openURL     string
	expiresAt   time.Time
	leased      bool
	leasedUntil time.Time
	resultCh    chan browserResultOutcome
}

type browserBrokerConfig struct {
	RequestTimeout time.Duration
	LeaseDuration  time.Duration
	MaxPollWait    time.Duration
	MaxPending     int
	Now            func() time.Time
	LoadTokens     func() (browserToken, ownerToken, deviceToken string)
}

type browserBroker struct {
	requestTimeout time.Duration
	leaseDuration  time.Duration
	maxPollWait    time.Duration
	maxPending     int
	now            func() time.Time
	loadTokens     func() (browserToken, ownerToken, deviceToken string)

	mu       sync.Mutex
	pending  map[string]*browserPendingRequest
	order    []string
	notifyCh chan struct{}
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
	if ownerToken != "" && coordTokensEqual(token, ownerToken) {
		return fmt.Errorf("%s must be distinct from %s", browserTokenEnvVar, browserOwnerTokenEnvVar)
	}
	if deviceToken != "" && coordTokensEqual(token, deviceToken) {
		return fmt.Errorf("%s must be distinct from %s", browserTokenEnvVar, browserDeviceTokenEnvVar)
	}
	return nil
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
	return coordTokensEqual(token, want)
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

func (b *browserBroker) read(ctx context.Context, query, openURL string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("browser request cancelled: %w", err)
	}
	if _, err := b.validToken(); err != nil {
		return "", fmt.Errorf("browser unavailable: %w", err)
	}

	cleanQuery := browserSanitizeQuery(query)
	if cleanQuery == "" {
		return "", errors.New("browser query is required")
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

	req := &browserPendingRequest{
		id:        id,
		query:     cleanQuery,
		openURL:   openURL,
		expiresAt: expiresAt,
		resultCh:  make(chan browserResultOutcome, 1),
	}

	b.mu.Lock()
	b.pruneExpiredLocked(now)
	if len(b.pending) >= b.maxPending {
		b.mu.Unlock()
		return "", errBrowserOverloaded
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
	browserWriteJSON(w, http.StatusOK, map[string]any{"ok": true})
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
	if !ok || !req.leased || !now.Before(req.expiresAt) {
		b.mu.Unlock()
		return http.StatusConflict, "stale or unknown request"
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
