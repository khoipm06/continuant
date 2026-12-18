package main

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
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
	pkSessionCookieName    = "continuant_session"
	pkCSRFHeaderName       = "X-Continuant-CSRF"
	pkFileLimitBytes       = 4 << 20
	pkChallengeTTL         = 5 * time.Minute
	pkSessionTTL           = 12 * time.Hour
	pkMaxChallenges        = 64
	pkMaxCredentials       = 32
	pkMaxSessions          = 64
	pkMaxCBORDepth         = 16
	pkMaxCBORFieldBytes    = 64 * 1024
	pkAlgES256             = -7
	pkAlgRS256             = -257
	pkFlagUserPresent      = 0x01
	pkFlagUserVerified     = 0x04
	pkFlagAttestedCredData = 0x40
)

var (
	errPKNotFound        = errors.New("passkey not found")
	errPKInvalid         = errors.New("invalid passkey payload")
	errPKChallenge       = errors.New("invalid or expired passkey challenge")
	errPKOrigin          = errors.New("passkey origin mismatch")
	errPKRPID            = errors.New("passkey relying party mismatch")
	errPKSignature       = errors.New("invalid passkey signature")
	errPKSignCount       = errors.New("passkey sign counter regression detected")
	errPKDuplicate       = errors.New("passkey already registered")
	errPKLimit           = errors.New("maximum number of passkeys reached")
	errPKNoActivePasskey = errors.New("no active passkeys registered")
)

type pkCredential struct {
	ID           string     `json:"id"`
	Label        string     `json:"label"`
	RPID         string     `json:"rp_id,omitempty"`
	Alg          int        `json:"alg"`
	PublicKeyDER string     `json:"public_key_der"`
	SignCount    uint32     `json:"sign_count"`
	CreatedAt    time.Time  `json:"created_at"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	Revoked      bool       `json:"revoked,omitempty"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
}

type pkCredentialView struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	RPID       string `json:"rp_id,omitempty"`
	Alg        int    `json:"alg"`
	SignCount  uint32 `json:"sign_count"`
	CreatedAt  string `json:"created_at"`
	LastUsedAt string `json:"last_used_at,omitempty"`
	Revoked    bool   `json:"revoked,omitempty"`
}

type pkSessionRecord struct {
	TokenHash    string    `json:"token_hash"`
	CredentialID string    `json:"credential_id"`
	CSRFToken    string    `json:"csrf_token"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type pkSessionInfo struct {
	CredentialID string
	CSRFToken    string
	ExpiresAt    time.Time
}

type pkChallenge struct {
	Value     string
	Kind      string // "register", "login", or "assert"
	Purpose   string
	RPID      string
	Origin    string
	Label     string
	ExpiresAt time.Time
}

type pkDiskState struct {
	Version     int               `json:"version"`
	UserID      string            `json:"user_id"`
	Credentials []pkCredential    `json:"credentials"`
	Sessions    []pkSessionRecord `json:"sessions,omitempty"`
}

type ownerPasskeyConfig struct {
	RPID              string
	RPName            string
	RPOrigins         []string
	RequireUV         bool
	TrustProxyHeaders bool
	Now               func() time.Time
	SessionTTL        time.Duration
	ChallengeTTL      time.Duration
}

type ownerPasskeyManager struct {
	mu                sync.Mutex
	path              string
	rpID              string
	rpName            string
	rpOrigins         []string
	requireUV         bool
	trustProxyHeaders bool
	now               func() time.Time
	sessionTTL        time.Duration
	challengeTTL      time.Duration

	userID      string
	credentials map[string]pkCredential
	sessions    map[string]pkSessionRecord // sha256(rawSessionToken) -> record
	challenges  map[string]pkChallenge
}

func newOwnerPasskeyManager(dir string, cfg ownerPasskeyConfig) (*ownerPasskeyManager, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("passkey directory is required")
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve passkey directory: %w", err)
	}
	if err := coordPrepareDataDir(absDir); err != nil {
		return nil, err
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	rpName := strings.TrimSpace(cfg.RPName)
	if rpName == "" {
		rpName = "Continuant"
	}
	sessTTL := cfg.SessionTTL
	if sessTTL <= 0 {
		sessTTL = pkSessionTTL
	}
	chalTTL := cfg.ChallengeTTL
	if chalTTL <= 0 {
		chalTTL = pkChallengeTTL
	}
	var normOrigins []string
	for _, o := range cfg.RPOrigins {
		if clean, err := pkCanonicalOrigin(o); err == nil {
			normOrigins = append(normOrigins, clean)
		}
	}
	m := &ownerPasskeyManager{
		path:              filepath.Join(absDir, "passkeys.json"),
		rpID:              strings.TrimSpace(cfg.RPID),
		rpName:            rpName,
		rpOrigins:         normOrigins,
		requireUV:         cfg.RequireUV,
		trustProxyHeaders: cfg.TrustProxyHeaders,
		now:               nowFn,
		sessionTTL:        sessTTL,
		challengeTTL:      chalTTL,
		credentials:       make(map[string]pkCredential),
		sessions:          make(map[string]pkSessionRecord),
		challenges:        make(map[string]pkChallenge),
	}
	if err := m.loadLocked(); err != nil {
		return nil, err
	}
	if m.userID == "" {
		uid, err := pkRandomBase64URL(24)
		if err != nil {
			return nil, fmt.Errorf("generate passkey user id: %w", err)
		}
		m.userID = uid
	}
	return m, nil
}

func (m *ownerPasskeyManager) loadLocked() error {
	fi, err := os.Lstat(m.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat passkey file: %w", err)
	}
	if err := coordCheckOwnedRegularFile(fi, "passkey file"); err != nil {
		return err
	}
	f, err := os.OpenFile(m.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open passkey file: %w", err)
	}
	defer f.Close()
	openInfo, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat open passkey file: %w", err)
	}
	if err := coordCheckOwnedRegularFile(openInfo, "passkey file"); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(f, pkFileLimitBytes+1))
	if err != nil {
		return fmt.Errorf("read passkey file: %w", err)
	}
	if len(data) > pkFileLimitBytes {
		return errors.New("passkey file exceeds size limit")
	}
	var disk pkDiskState
	if err := json.Unmarshal(data, &disk); err != nil {
		return fmt.Errorf("decode passkey file: %w", err)
	}
	if disk.Version != 1 {
		return fmt.Errorf("decode passkey file: unsupported version %d", disk.Version)
	}
	m.userID = disk.UserID
	for _, c := range disk.Credentials {
		if c.ID != "" {
			m.credentials[c.ID] = c
		}
	}
	now := m.now().UTC()
	for _, sess := range disk.Sessions {
		if sess.TokenHash == "" || !sess.ExpiresAt.After(now) {
			continue
		}
		if c, ok := m.credentials[sess.CredentialID]; ok && !c.Revoked {
			m.sessions[sess.TokenHash] = sess
		}
	}
	return nil
}

func (m *ownerPasskeyManager) persistLocked() error {
	if err := coordVerifyDataDir(filepath.Dir(m.path)); err != nil {
		return err
	}
	if fi, err := os.Lstat(m.path); err == nil {
		if err := coordCheckOwnedRegularFile(fi, "passkey file"); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat passkey file: %w", err)
	}

	creds := make([]pkCredential, 0, len(m.credentials))
	for _, c := range m.credentials {
		creds = append(creds, c)
	}
	sort.Slice(creds, func(i, j int) bool { return creds[i].ID < creds[j].ID })

	now := m.now().UTC()
	sessions := make([]pkSessionRecord, 0, len(m.sessions))
	for h, s := range m.sessions {
		if !s.ExpiresAt.After(now) {
			delete(m.sessions, h)
			continue
		}
		sessions = append(sessions, s)
	}
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].TokenHash < sessions[j].TokenHash })

	payload, err := json.Marshal(pkDiskState{
		Version:     1,
		UserID:      m.userID,
		Credentials: creds,
		Sessions:    sessions,
	})
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	if len(payload) > pkFileLimitBytes {
		return errors.New("passkey store limit reached")
	}

	tmp, err := os.CreateTemp(filepath.Dir(m.path), ".passkeys-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, m.path); err != nil {
		return err
	}
	cleanup = false
	if dirFD, err := syscall.Open(filepath.Dir(m.path), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0); err == nil {
		_ = syscall.Fsync(dirFD)
		_ = syscall.Close(dirFD)
	}
	return nil
}

func (m *ownerPasskeyManager) ActiveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	count := 0
	for _, c := range m.credentials {
		if !c.Revoked {
			count++
		}
	}
	return count
}

func (m *ownerPasskeyManager) IsCredentialActive(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.credentials[id]
	return ok && !c.Revoked
}

func (m *ownerPasskeyManager) ListPasskeyViews() []passkeyView {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]passkeyView, 0, len(m.credentials))
	for _, c := range m.credentials {
		var lastUsed *time.Time
		if c.LastUsedAt != nil {
			t := *c.LastUsedAt
			lastUsed = &t
		}
		out = append(out, passkeyView{
			ID:         c.ID,
			Label:      c.Label,
			RPID:       c.RPID,
			SignCount:  c.SignCount,
			Revoked:    c.Revoked,
			CreatedAt:  c.CreatedAt,
			LastUsedAt: lastUsed,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (m *ownerPasskeyManager) ListViews() []pkCredentialView {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]pkCredentialView, 0, len(m.credentials))
	for _, c := range m.credentials {
		v := pkCredentialView{
			ID:        c.ID,
			Label:     c.Label,
			RPID:      c.RPID,
			Alg:       c.Alg,
			SignCount: c.SignCount,
			CreatedAt: c.CreatedAt.UTC().Format(time.RFC3339),
			Revoked:   c.Revoked,
		}
		if c.LastUsedAt != nil {
			v.LastUsedAt = c.LastUsedAt.UTC().Format(time.RFC3339)
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt < out[j].CreatedAt || (out[i].CreatedAt == out[j].CreatedAt && out[i].ID < out[j].ID)
	})
	return out
}

func pkRequestIsHTTPS(r *http.Request, trustProxy bool) bool {
	if r.TLS != nil {
		return true
	}
	return trustProxy && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func pkIsLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func pkCanonicalHostPort(scheme, rawHost string) (string, error) {
	s := strings.TrimSpace(rawHost)
	if s == "" {
		return "", errPKOrigin
	}
	u, err := url.Parse(scheme + "://" + s)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", errPKOrigin
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", errPKOrigin
	}
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		return net.JoinHostPort(host, port), nil
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]", nil
	}
	return host, nil
}

func (m *ownerPasskeyManager) resolveRPIDAndOrigin(r *http.Request) (string, string, error) {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	reqHost := strings.TrimSpace(r.Host)
	if origin == "" {
		scheme := "http"
		if pkRequestIsHTTPS(r, m.trustProxyHeaders) {
			scheme = "https"
		}
		host := reqHost
		if host == "" {
			host = "127.0.0.1"
		}
		origin = scheme + "://" + host
	}
	canonOrigin, err := pkCanonicalOrigin(origin)
	if err != nil {
		return "", "", errPKOrigin
	}
	u, err := url.Parse(canonOrigin)
	if err != nil {
		return "", "", errPKOrigin
	}
	originHost := strings.ToLower(u.Hostname())
	if len(m.rpOrigins) > 0 {
		allowed := false
		for _, ao := range m.rpOrigins {
			if ao == canonOrigin {
				allowed = true
				break
			}
		}
		if !allowed {
			return "", "", errPKOrigin
		}
	} else {
		if u.Scheme != "https" && !pkIsLoopbackHost(originHost) {
			return "", "", errPKOrigin
		}
		if reqHost == "" {
			return "", "", errPKOrigin
		}
		wantHostPort, err := pkCanonicalHostPort(u.Scheme, reqHost)
		if err != nil {
			return "", "", errPKOrigin
		}
		gotHostPort, err := pkCanonicalHostPort(u.Scheme, u.Host)
		if err != nil || gotHostPort != wantHostPort {
			return "", "", errPKOrigin
		}
	}
	rpID := m.rpID
	if rpID == "" {
		rpID = originHost
	} else {
		rpID = strings.ToLower(rpID)
		if originHost != rpID && !strings.HasSuffix(originHost, "."+rpID) {
			return "", "", errPKOrigin
		}
	}
	return rpID, canonOrigin, nil
}

func (m *ownerPasskeyManager) BeginRegistration(r *http.Request, label string) (map[string]any, error) {
	rpID, origin, err := m.resolveRPIDAndOrigin(r)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	active := 0
	exclude := make([]map[string]any, 0, len(m.credentials))
	for _, c := range m.credentials {
		if !c.Revoked {
			active++
			exclude = append(exclude, map[string]any{
				"type": "public-key",
				"id":   c.ID,
			})
		}
	}
	if active >= pkMaxCredentials {
		return nil, errPKLimit
	}
	m.pruneChallengesLocked()
	if len(m.challenges) >= pkMaxChallenges {
		return nil, errors.New("too many pending passkey challenges")
	}
	challenge, err := pkRandomBase64URL(32)
	if err != nil {
		return nil, err
	}
	cleanLabel := strings.TrimSpace(label)
	if cleanLabel == "" {
		cleanLabel = fmt.Sprintf("Owner passkey %d", len(m.credentials)+1)
	}
	if len(cleanLabel) > 80 {
		cleanLabel = cleanLabel[:80]
	}
	m.challenges[challenge] = pkChallenge{
		Value:     challenge,
		Kind:      "register",
		RPID:      rpID,
		Origin:    origin,
		Label:     cleanLabel,
		ExpiresAt: m.now().UTC().Add(m.challengeTTL),
	}
	uv := "preferred"
	if m.requireUV {
		uv = "required"
	}
	return map[string]any{
		"challenge": challenge,
		"rp": map[string]any{
			"id":   rpID,
			"name": m.rpName,
		},
		"user": map[string]any{
			"id":          m.userID,
			"name":        "owner",
			"displayName": "Owner",
		},
		"pubKeyCredParams": []map[string]any{
			{"type": "public-key", "alg": pkAlgES256},
			{"type": "public-key", "alg": pkAlgRS256},
		},
		"timeout":            int(m.challengeTTL / time.Millisecond),
		"attestation":        "none",
		"excludeCredentials": exclude,
		"authenticatorSelection": map[string]any{
			"residentKey":      "preferred",
			"userVerification": uv,
		},
	}, nil
}

type pkRegisterFinishRequest struct {
	ID                string `json:"id"`
	Label             string `json:"label"`
	ClientDataJSON    string `json:"clientDataJSON"`
	AttestationObject string `json:"attestationObject"`
	AuthenticatorData string `json:"authenticatorData"`
	PublicKey         string `json:"publicKey"`
	PublicKeyAlg      int    `json:"publicKeyAlgorithm"`
}

func (m *ownerPasskeyManager) FinishRegistration(r *http.Request, req pkRegisterFinishRequest) (pkCredentialView, error) {
	_, reqOrigin, err := m.resolveRPIDAndOrigin(r)
	if err != nil {
		return pkCredentialView{}, err
	}
	rawClientData, err := pkDecodeBase64URL(req.ClientDataJSON)
	if err != nil || len(rawClientData) == 0 || len(rawClientData) > 16*1024 {
		return pkCredentialView{}, errPKInvalid
	}
	var clientData struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}
	if err := json.Unmarshal(rawClientData, &clientData); err != nil {
		return pkCredentialView{}, errPKInvalid
	}
	if clientData.Type != "webauthn.create" || clientData.CrossOrigin {
		return pkCredentialView{}, errPKInvalid
	}
	canonClientOrigin, err := pkCanonicalOrigin(clientData.Origin)
	if err != nil {
		return pkCredentialView{}, errPKOrigin
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneChallengesLocked()
	ch, ok := m.challenges[clientData.Challenge]
	if !ok || ch.Kind != "register" || !ch.ExpiresAt.After(m.now().UTC()) {
		return pkCredentialView{}, errPKChallenge
	}
	// Single-use challenge consumed immediately.
	delete(m.challenges, clientData.Challenge)

	if canonClientOrigin != ch.Origin || canonClientOrigin != reqOrigin {
		return pkCredentialView{}, errPKOrigin
	}

	var authData []byte
	var credIDBytes []byte
	var alg int
	var pubDER []byte
	var signCount uint32

	if strings.TrimSpace(req.AttestationObject) != "" {
		rawAtt, err := pkDecodeBase64URL(req.AttestationObject)
		if err != nil {
			return pkCredentialView{}, errPKInvalid
		}
		attVal, err := pkDecodeCBORValue(rawAtt)
		if err != nil {
			return pkCredentialView{}, errPKInvalid
		}
		attMap, ok := attVal.(map[any]any)
		if !ok {
			return pkCredentialView{}, errPKInvalid
		}
		authRaw, ok := attMap["authData"].([]byte)
		if !ok {
			return pkCredentialView{}, errPKInvalid
		}
		authData = authRaw
		parsed, err := pkParseAuthData(authData, true)
		if err != nil {
			return pkCredentialView{}, err
		}
		if err := pkVerifyRPAndFlags(parsed, ch.RPID, m.requireUV); err != nil {
			return pkCredentialView{}, err
		}
		credIDBytes = parsed.CredID
		alg = parsed.Alg
		pubDER = parsed.PublicKeyDER
		signCount = parsed.SignCount
	} else if strings.TrimSpace(req.AuthenticatorData) != "" && strings.TrimSpace(req.PublicKey) != "" {
		rawAuth, err := pkDecodeBase64URL(req.AuthenticatorData)
		if err != nil {
			return pkCredentialView{}, errPKInvalid
		}
		rawPub, err := pkDecodeBase64URL(req.PublicKey)
		if err != nil {
			return pkCredentialView{}, errPKInvalid
		}
		parsed, err := pkParseAuthData(rawAuth, false)
		if err != nil {
			return pkCredentialView{}, err
		}
		if err := pkVerifyRPAndFlags(parsed, ch.RPID, m.requireUV); err != nil {
			return pkCredentialView{}, err
		}
		validatedAlg, validatedDER, err := pkValidateSPKIPublicKey(rawPub, req.PublicKeyAlg)
		if err != nil {
			return pkCredentialView{}, err
		}
		cid, err := pkDecodeBase64URL(req.ID)
		if err != nil || len(cid) == 0 || len(cid) > 1023 {
			return pkCredentialView{}, errPKInvalid
		}
		credIDBytes = cid
		alg = validatedAlg
		pubDER = validatedDER
		signCount = parsed.SignCount
	} else {
		return pkCredentialView{}, errPKInvalid
	}

	credID := base64.RawURLEncoding.EncodeToString(credIDBytes)
	if req.ID != "" {
		reqIDBytes, err := pkDecodeBase64URL(req.ID)
		if err != nil || subtle.ConstantTimeCompare(reqIDBytes, credIDBytes) != 1 {
			return pkCredentialView{}, errPKInvalid
		}
	}
	if _, exists := m.credentials[credID]; exists {
		return pkCredentialView{}, errPKDuplicate
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = ch.Label
	}
	if len(label) > 80 {
		label = label[:80]
	}
	now := m.now().UTC()
	rec := pkCredential{
		ID:           credID,
		Label:        label,
		RPID:         ch.RPID,
		Alg:          alg,
		PublicKeyDER: base64.RawURLEncoding.EncodeToString(pubDER),
		SignCount:    signCount,
		CreatedAt:    now,
	}
	m.credentials[credID] = rec
	if err := m.persistLocked(); err != nil {
		delete(m.credentials, credID)
		return pkCredentialView{}, err
	}
	return pkCredentialView{
		ID:        rec.ID,
		Label:     rec.Label,
		RPID:      rec.RPID,
		Alg:       rec.Alg,
		SignCount: rec.SignCount,
		CreatedAt: rec.CreatedAt.Format(time.RFC3339),
	}, nil
}

func (m *ownerPasskeyManager) BeginLogin(r *http.Request) (map[string]any, error) {
	rpID, origin, err := m.resolveRPIDAndOrigin(r)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	allow := make([]map[string]any, 0, len(m.credentials))
	for _, c := range m.credentials {
		if !c.Revoked && (c.RPID == "" || strings.EqualFold(c.RPID, rpID)) {
			allow = append(allow, map[string]any{
				"type": "public-key",
				"id":   c.ID,
			})
		}
	}
	if len(allow) == 0 {
		return nil, errPKNoActivePasskey
	}
	m.pruneChallengesLocked()
	if len(m.challenges) >= pkMaxChallenges {
		return nil, errors.New("too many pending passkey challenges")
	}
	challenge, err := pkRandomBase64URL(32)
	if err != nil {
		return nil, err
	}
	m.challenges[challenge] = pkChallenge{
		Value:     challenge,
		Kind:      "login",
		RPID:      rpID,
		Origin:    origin,
		ExpiresAt: m.now().UTC().Add(m.challengeTTL),
	}
	uv := "preferred"
	if m.requireUV {
		uv = "required"
	}
	return map[string]any{
		"challenge":        challenge,
		"rpId":             rpID,
		"timeout":          int(m.challengeTTL / time.Millisecond),
		"allowCredentials": allow,
		"userVerification": uv,
	}, nil
}

type pkLoginFinishRequest struct {
	ID                string `json:"id"`
	ClientDataJSON    string `json:"clientDataJSON"`
	AuthenticatorData string `json:"authenticatorData"`
	Signature         string `json:"signature"`
}

func (m *ownerPasskeyManager) FinishLogin(r *http.Request, req pkLoginFinishRequest) (rawCookieToken string, info pkSessionInfo, err error) {
	_, reqOrigin, err := m.resolveRPIDAndOrigin(r)
	if err != nil {
		return "", pkSessionInfo{}, err
	}
	rawClientData, err := pkDecodeBase64URL(req.ClientDataJSON)
	if err != nil || len(rawClientData) == 0 || len(rawClientData) > 16*1024 {
		return "", pkSessionInfo{}, errPKInvalid
	}
	rawAuthData, err := pkDecodeBase64URL(req.AuthenticatorData)
	if err != nil || len(rawAuthData) < 37 || len(rawAuthData) > 16*1024 {
		return "", pkSessionInfo{}, errPKInvalid
	}
	rawSig, err := pkDecodeBase64URL(req.Signature)
	if err != nil || len(rawSig) == 0 || len(rawSig) > 1024 {
		return "", pkSessionInfo{}, errPKInvalid
	}
	var clientData struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}
	if err := json.Unmarshal(rawClientData, &clientData); err != nil {
		return "", pkSessionInfo{}, errPKInvalid
	}
	if clientData.Type != "webauthn.get" || clientData.CrossOrigin {
		return "", pkSessionInfo{}, errPKInvalid
	}
	canonClientOrigin, err := pkCanonicalOrigin(clientData.Origin)
	if err != nil {
		return "", pkSessionInfo{}, errPKOrigin
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneChallengesLocked()
	ch, ok := m.challenges[clientData.Challenge]
	if !ok || ch.Kind != "login" || !ch.ExpiresAt.After(m.now().UTC()) {
		return "", pkSessionInfo{}, errPKChallenge
	}
	// Single-use challenge consumed immediately.
	delete(m.challenges, clientData.Challenge)

	if canonClientOrigin != ch.Origin || canonClientOrigin != reqOrigin {
		return "", pkSessionInfo{}, errPKOrigin
	}

	credIDBytes, err := pkDecodeBase64URL(req.ID)
	if err != nil || len(credIDBytes) == 0 {
		return "", pkSessionInfo{}, errPKInvalid
	}
	credID := base64.RawURLEncoding.EncodeToString(credIDBytes)
	cred, ok := m.credentials[credID]
	if !ok || cred.Revoked {
		return "", pkSessionInfo{}, errPKNotFound
	}
	if cred.RPID != "" && !strings.EqualFold(cred.RPID, ch.RPID) {
		return "", pkSessionInfo{}, errPKRPID
	}

	parsed, err := pkParseAuthData(rawAuthData, false)
	if err != nil {
		return "", pkSessionInfo{}, err
	}
	if err := pkVerifyRPAndFlags(parsed, ch.RPID, m.requireUV); err != nil {
		return "", pkSessionInfo{}, err
	}
	if err := pkVerifyAssertionSignature(cred, rawAuthData, rawClientData, rawSig); err != nil {
		return "", pkSessionInfo{}, err
	}
	// WebAuthn signCount rollback / clone detection: 0->0 is allowed for synced passkeys,
	// whereas any non-zero counter must strictly increase.
	if (cred.SignCount > 0 || parsed.SignCount > 0) && parsed.SignCount <= cred.SignCount {
		return "", pkSessionInfo{}, errPKSignCount
	}

	rawToken, err := pkRandomBase64URL(32)
	if err != nil {
		return "", pkSessionInfo{}, err
	}
	csrfToken, err := pkRandomBase64URL(24)
	if err != nil {
		return "", pkSessionInfo{}, err
	}
	now := m.now().UTC()
	tokenHash := pkHashToken(rawToken)

	prevCred := cred
	cred.SignCount = parsed.SignCount
	usedAt := now
	cred.LastUsedAt = &usedAt
	m.credentials[credID] = cred

	if len(m.sessions) >= pkMaxSessions {
		m.pruneSessionsLocked(now)
	}
	sess := pkSessionRecord{
		TokenHash:    tokenHash,
		CredentialID: credID,
		CSRFToken:    csrfToken,
		CreatedAt:    now,
		ExpiresAt:    now.Add(m.sessionTTL),
	}
	m.sessions[tokenHash] = sess
	if err := m.persistLocked(); err != nil {
		m.credentials[credID] = prevCred
		delete(m.sessions, tokenHash)
		return "", pkSessionInfo{}, err
	}
	return rawToken, pkSessionInfo{
		CredentialID: sess.CredentialID,
		CSRFToken:    sess.CSRFToken,
		ExpiresAt:    sess.ExpiresAt,
	}, nil
}

// BeginAssertion starts a WebAuthn step-up assertion ceremony bound to purpose (e.g. "takeover", "raw_media").
func (m *ownerPasskeyManager) BeginAssertion(r *http.Request, purpose string) (map[string]any, error) {
	rpID, origin, err := m.resolveRPIDAndOrigin(r)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	allow := make([]map[string]any, 0, len(m.credentials))
	for _, c := range m.credentials {
		if !c.Revoked && (c.RPID == "" || strings.EqualFold(c.RPID, rpID)) {
			allow = append(allow, map[string]any{
				"type": "public-key",
				"id":   c.ID,
			})
		}
	}
	if len(allow) == 0 {
		return nil, errPKNoActivePasskey
	}
	m.pruneChallengesLocked()
	if len(m.challenges) >= pkMaxChallenges {
		return nil, errors.New("too many pending passkey challenges")
	}
	challenge, err := pkRandomBase64URL(32)
	if err != nil {
		return nil, err
	}
	cleanPurpose := sanitizeLabel(purpose, "verify", 32)
	m.challenges[challenge] = pkChallenge{
		Value:     challenge,
		Kind:      "assert",
		Purpose:   cleanPurpose,
		RPID:      rpID,
		Origin:    origin,
		ExpiresAt: m.now().UTC().Add(m.challengeTTL),
	}
	uv := "preferred"
	if m.requireUV {
		uv = "required"
	}
	return map[string]any{
		"challenge":        challenge,
		"rpId":             rpID,
		"timeout":          int(m.challengeTTL / time.Millisecond),
		"allowCredentials": allow,
		"userVerification": uv,
	}, nil
}

// FinishAssertion verifies a single-use step-up WebAuthn assertion and updates the credential's signCount.
func (m *ownerPasskeyManager) FinishAssertion(r *http.Request, req pkLoginFinishRequest) (credID, label, purpose string, err error) {
	_, reqOrigin, err := m.resolveRPIDAndOrigin(r)
	if err != nil {
		return "", "", "", err
	}
	rawClientData, err := pkDecodeBase64URL(req.ClientDataJSON)
	if err != nil || len(rawClientData) == 0 || len(rawClientData) > 16*1024 {
		return "", "", "", errPKInvalid
	}
	rawAuthData, err := pkDecodeBase64URL(req.AuthenticatorData)
	if err != nil || len(rawAuthData) < 37 || len(rawAuthData) > 16*1024 {
		return "", "", "", errPKInvalid
	}
	rawSig, err := pkDecodeBase64URL(req.Signature)
	if err != nil || len(rawSig) == 0 || len(rawSig) > 1024 {
		return "", "", "", errPKInvalid
	}
	var clientData struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}
	if err := json.Unmarshal(rawClientData, &clientData); err != nil {
		return "", "", "", errPKInvalid
	}
	if clientData.Type != "webauthn.get" || clientData.CrossOrigin {
		return "", "", "", errPKInvalid
	}
	canonClientOrigin, err := pkCanonicalOrigin(clientData.Origin)
	if err != nil {
		return "", "", "", errPKOrigin
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneChallengesLocked()
	ch, ok := m.challenges[clientData.Challenge]
	if !ok || ch.Kind != "assert" || !ch.ExpiresAt.After(m.now().UTC()) {
		return "", "", "", errPKChallenge
	}
	delete(m.challenges, clientData.Challenge)

	if canonClientOrigin != ch.Origin || canonClientOrigin != reqOrigin {
		return "", "", "", errPKOrigin
	}

	credIDBytes, err := pkDecodeBase64URL(req.ID)
	if err != nil || len(credIDBytes) == 0 {
		return "", "", "", errPKInvalid
	}
	credID = base64.RawURLEncoding.EncodeToString(credIDBytes)
	cred, ok := m.credentials[credID]
	if !ok || cred.Revoked {
		return "", "", "", errPKNotFound
	}
	if cred.RPID != "" && !strings.EqualFold(cred.RPID, ch.RPID) {
		return "", "", "", errPKRPID
	}

	parsed, err := pkParseAuthData(rawAuthData, false)
	if err != nil {
		return "", "", "", err
	}
	if err := pkVerifyRPAndFlags(parsed, ch.RPID, m.requireUV); err != nil {
		return "", "", "", err
	}
	if err := pkVerifyAssertionSignature(cred, rawAuthData, rawClientData, rawSig); err != nil {
		return "", "", "", err
	}
	if (cred.SignCount > 0 || parsed.SignCount > 0) && parsed.SignCount <= cred.SignCount {
		return "", "", "", errPKSignCount
	}

	now := m.now().UTC()
	prevCred := cred
	cred.SignCount = parsed.SignCount
	usedAt := now
	cred.LastUsedAt = &usedAt
	m.credentials[credID] = cred
	if err := m.persistLocked(); err != nil {
		m.credentials[credID] = prevCred
		return "", "", "", err
	}
	return cred.ID, cred.Label, ch.Purpose, nil
}

func (m *ownerPasskeyManager) AuthorizeRequest(r *http.Request, requireCSRF bool) (pkSessionInfo, bool) {
	cookie, err := r.Cookie(pkSessionCookieName)
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		return pkSessionInfo{}, false
	}
	tokenHash := pkHashToken(cookie.Value)

	m.mu.Lock()
	sess, ok := m.sessions[tokenHash]
	if !ok {
		m.mu.Unlock()
		return pkSessionInfo{}, false
	}
	now := m.now().UTC()
	if !sess.ExpiresAt.After(now) {
		delete(m.sessions, tokenHash)
		m.mu.Unlock()
		return pkSessionInfo{}, false
	}
	cred, credOK := m.credentials[sess.CredentialID]
	if !credOK || cred.Revoked {
		delete(m.sessions, tokenHash)
		m.mu.Unlock()
		return pkSessionInfo{}, false
	}
	info := pkSessionInfo{
		CredentialID: sess.CredentialID,
		CSRFToken:    sess.CSRFToken,
		ExpiresAt:    sess.ExpiresAt,
	}
	m.mu.Unlock()

	if requireCSRF {
		if orig := strings.TrimSpace(r.Header.Get("Origin")); orig != "" {
			if _, _, err := m.resolveRPIDAndOrigin(r); err != nil {
				return pkSessionInfo{}, false
			}
		}
		gotCSRF := strings.TrimSpace(r.Header.Get(pkCSRFHeaderName))
		if gotCSRF == "" || subtle.ConstantTimeCompare([]byte(gotCSRF), []byte(info.CSRFToken)) != 1 {
			return pkSessionInfo{}, false
		}
	}
	return info, true
}

func (m *ownerPasskeyManager) Logout(r *http.Request) error {
	cookie, err := r.Cookie(pkSessionCookieName)
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		return nil
	}
	tokenHash := pkHashToken(cookie.Value)
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[tokenHash]; !ok {
		return nil
	}
	prev := m.sessions[tokenHash]
	delete(m.sessions, tokenHash)
	if err := m.persistLocked(); err != nil {
		m.sessions[tokenHash] = prev
		return err
	}
	return nil
}

func (m *ownerPasskeyManager) RevokeCredential(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cred, ok := m.credentials[id]
	if !ok {
		return errPKNotFound
	}
	prevCred := cred
	prevSessions := make(map[string]pkSessionRecord, len(m.sessions))
	for k, v := range m.sessions {
		prevSessions[k] = v
	}
	now := m.now().UTC()
	cred.Revoked = true
	cred.RevokedAt = &now
	m.credentials[id] = cred
	for k, sess := range m.sessions {
		if sess.CredentialID == id {
			delete(m.sessions, k)
		}
	}
	if err := m.persistLocked(); err != nil {
		m.credentials[id] = prevCred
		m.sessions = prevSessions
		return err
	}
	return nil
}

func (m *ownerPasskeyManager) pruneChallengesLocked() {
	now := m.now().UTC()
	for k, ch := range m.challenges {
		if !ch.ExpiresAt.After(now) {
			delete(m.challenges, k)
		}
	}
}

func (m *ownerPasskeyManager) pruneSessionsLocked(now time.Time) {
	for k, s := range m.sessions {
		if !s.ExpiresAt.After(now) {
			delete(m.sessions, k)
		}
	}
	for len(m.sessions) >= pkMaxSessions {
		var oldestKey string
		var oldestTime time.Time
		for k, s := range m.sessions {
			if oldestKey == "" || s.CreatedAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = s.CreatedAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(m.sessions, oldestKey)
	}
}

func (m *ownerPasskeyManager) SetSessionCookie(w http.ResponseWriter, r *http.Request, rawToken string, expires time.Time) {
	pkSetSessionCookie(w, r, rawToken, expires, m.trustProxyHeaders)
}

func (m *ownerPasskeyManager) ClearSessionCookie(w http.ResponseWriter, r *http.Request) {
	pkClearSessionCookie(w, r, m.trustProxyHeaders)
}

func pkSetSessionCookie(w http.ResponseWriter, r *http.Request, rawToken string, expires time.Time, trustProxy bool) {
	secure := pkRequestIsHTTPS(r, trustProxy)
	http.SetCookie(w, &http.Cookie{
		Name:     pkSessionCookieName,
		Value:    rawToken,
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
}

func pkClearSessionCookie(w http.ResponseWriter, r *http.Request, trustProxy bool) {
	secure := pkRequestIsHTTPS(r, trustProxy)
	http.SetCookie(w, &http.Cookie{
		Name:     pkSessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
}

type pkParsedAuthData struct {
	RPIDHash     []byte
	Flags        byte
	SignCount    uint32
	CredID       []byte
	Alg          int
	PublicKeyDER []byte
}

func pkParseAuthData(authData []byte, expectAttested bool) (pkParsedAuthData, error) {
	if len(authData) < 37 {
		return pkParsedAuthData{}, errPKInvalid
	}
	out := pkParsedAuthData{
		RPIDHash:  authData[0:32],
		Flags:     authData[32],
		SignCount: binary.BigEndian.Uint32(authData[33:37]),
	}
	if !expectAttested {
		return out, nil
	}
	if out.Flags&pkFlagAttestedCredData == 0 {
		return pkParsedAuthData{}, errPKInvalid
	}
	if len(authData) < 55 {
		return pkParsedAuthData{}, errPKInvalid
	}
	credIDLen := int(binary.BigEndian.Uint16(authData[53:55]))
	if credIDLen <= 0 || credIDLen > 1023 || 55+credIDLen >= len(authData) {
		return pkParsedAuthData{}, errPKInvalid
	}
	out.CredID = append([]byte(nil), authData[55:55+credIDLen]...)
	coseBytes := authData[55+credIDLen:]
	hasExtensions := out.Flags&0x80 != 0
	alg, pubDER, err := pkParseCOSEPublicKey(coseBytes, hasExtensions)
	if err != nil {
		return pkParsedAuthData{}, err
	}
	out.Alg = alg
	out.PublicKeyDER = pubDER
	return out, nil
}

func pkVerifyRPAndFlags(parsed pkParsedAuthData, expectedRPID string, requireUV bool) error {
	wantHash := sha256.Sum256([]byte(expectedRPID))
	if subtle.ConstantTimeCompare(parsed.RPIDHash, wantHash[:]) != 1 {
		return errPKRPID
	}
	if parsed.Flags&pkFlagUserPresent == 0 {
		return errPKInvalid
	}
	if requireUV && parsed.Flags&pkFlagUserVerified == 0 {
		return errPKInvalid
	}
	return nil
}

func pkVerifyAssertionSignature(cred pkCredential, authData, clientDataJSON, sig []byte) error {
	pubDER, err := pkDecodeBase64URL(cred.PublicKeyDER)
	if err != nil {
		return errPKSignature
	}
	pubAny, err := x509.ParsePKIXPublicKey(pubDER)
	if err != nil {
		return errPKSignature
	}
	clientHash := sha256.Sum256(clientDataJSON)
	signed := make([]byte, 0, len(authData)+len(clientHash))
	signed = append(signed, authData...)
	signed = append(signed, clientHash[:]...)
	msgHash := sha256.Sum256(signed)

	switch cred.Alg {
	case pkAlgES256:
		ecPub, ok := pubAny.(*ecdsa.PublicKey)
		if !ok || ecPub.Curve != elliptic.P256() {
			return errPKSignature
		}
		if !ecdsa.VerifyASN1(ecPub, msgHash[:], sig) {
			return errPKSignature
		}
		return nil
	case pkAlgRS256:
		rsaPub, ok := pubAny.(*rsa.PublicKey)
		if !ok {
			return errPKSignature
		}
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, msgHash[:], sig); err != nil {
			return errPKSignature
		}
		return nil
	default:
		return errPKSignature
	}
}

func pkValidateSPKIPublicKey(der []byte, algHint int) (int, []byte, error) {
	pubAny, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return 0, nil, errPKInvalid
	}
	switch pub := pubAny.(type) {
	case *ecdsa.PublicKey:
		if pub.Curve != elliptic.P256() || (algHint != 0 && algHint != pkAlgES256) {
			return 0, nil, errPKInvalid
		}
		canon, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return 0, nil, errPKInvalid
		}
		return pkAlgES256, canon, nil
	case *rsa.PublicKey:
		if pub.N.BitLen() < 2048 || pub.E < 3 || pub.E%2 == 0 || (algHint != 0 && algHint != pkAlgRS256) {
			return 0, nil, errPKInvalid
		}
		canon, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return 0, nil, errPKInvalid
		}
		return pkAlgRS256, canon, nil
	default:
		return 0, nil, errPKInvalid
	}
}

func pkParseCOSEPublicKey(raw []byte, hasExtensions bool) (int, []byte, error) {
	dec := &pkCBORDecoder{buf: raw}
	val, err := dec.readValue(0)
	if err != nil {
		return 0, nil, errPKInvalid
	}
	if hasExtensions {
		if _, err := dec.readValue(0); err != nil {
			return 0, nil, errPKInvalid
		}
	}
	if dec.pos != len(dec.buf) {
		return 0, nil, errPKInvalid
	}
	m, ok := val.(map[any]any)
	if !ok {
		return 0, nil, errPKInvalid
	}
	kty, ok := pkCBORInt(m[int64(1)])
	if !ok {
		return 0, nil, errPKInvalid
	}
	alg, ok := pkCBORInt(m[int64(3)])
	if !ok {
		return 0, nil, errPKInvalid
	}
	switch {
	case kty == 2 && alg == pkAlgES256:
		crv, ok := pkCBORInt(m[int64(-1)])
		if !ok || crv != 1 {
			return 0, nil, errPKInvalid
		}
		xb, okX := m[int64(-2)].([]byte)
		yb, okY := m[int64(-3)].([]byte)
		if !okX || !okY || len(xb) != 32 || len(yb) != 32 {
			return 0, nil, errPKInvalid
		}
		uncompressed := make([]byte, 65)
		uncompressed[0] = 0x04
		copy(uncompressed[1:33], xb)
		copy(uncompressed[33:65], yb)
		if _, err := ecdh.P256().NewPublicKey(uncompressed); err != nil {
			return 0, nil, errPKInvalid
		}
		pub := &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xb),
			Y:     new(big.Int).SetBytes(yb),
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return 0, nil, errPKInvalid
		}
		return pkAlgES256, der, nil

	case kty == 3 && alg == pkAlgRS256:
		nb, okN := m[int64(-1)].([]byte)
		eb, okE := m[int64(-2)].([]byte)
		if !okN || !okE || len(nb) < 256 || len(nb) > 1024 || len(eb) == 0 || len(eb) > 8 {
			return 0, nil, errPKInvalid
		}
		eBig := new(big.Int).SetBytes(eb)
		if !eBig.IsInt64() {
			return 0, nil, errPKInvalid
		}
		e := int(eBig.Int64())
		if e < 3 || e%2 == 0 {
			return 0, nil, errPKInvalid
		}
		pub := &rsa.PublicKey{
			N: new(big.Int).SetBytes(nb),
			E: e,
		}
		if pub.N.BitLen() < 2048 {
			return 0, nil, errPKInvalid
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return 0, nil, errPKInvalid
		}
		return pkAlgRS256, der, nil

	default:
		return 0, nil, errPKInvalid
	}
}

func pkCBORInt(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case uint64:
		if n > mathMaxInt64 {
			return 0, false
		}
		return int64(n), true
	default:
		return 0, false
	}
}

const mathMaxInt64 = uint64(1<<63 - 1)

type pkCBORDecoder struct {
	buf []byte
	pos int
}

func pkDecodeCBORValue(raw []byte) (any, error) {
	d := &pkCBORDecoder{buf: raw}
	val, err := d.readValue(0)
	if err != nil || d.pos != len(d.buf) {
		return nil, errPKInvalid
	}
	return val, nil
}

func (d *pkCBORDecoder) readUint(ai byte) (uint64, error) {
	switch {
	case ai < 24:
		return uint64(ai), nil
	case ai == 24:
		if d.pos+1 > len(d.buf) {
			return 0, errPKInvalid
		}
		v := uint64(d.buf[d.pos])
		d.pos++
		return v, nil
	case ai == 25:
		if d.pos+2 > len(d.buf) {
			return 0, errPKInvalid
		}
		v := uint64(binary.BigEndian.Uint16(d.buf[d.pos : d.pos+2]))
		d.pos += 2
		return v, nil
	case ai == 26:
		if d.pos+4 > len(d.buf) {
			return 0, errPKInvalid
		}
		v := uint64(binary.BigEndian.Uint32(d.buf[d.pos : d.pos+4]))
		d.pos += 4
		return v, nil
	case ai == 27:
		if d.pos+8 > len(d.buf) {
			return 0, errPKInvalid
		}
		v := binary.BigEndian.Uint64(d.buf[d.pos : d.pos+8])
		d.pos += 8
		return v, nil
	default:
		return 0, errPKInvalid
	}
}

func (d *pkCBORDecoder) readValue(depth int) (any, error) {
	if depth > pkMaxCBORDepth || d.pos >= len(d.buf) {
		return nil, errPKInvalid
	}
	ib := d.buf[d.pos]
	d.pos++
	major := ib >> 5
	ai := ib & 0x1f

	switch major {
	case 0: // unsigned integer
		u, err := d.readUint(ai)
		if err != nil || u > mathMaxInt64 {
			return nil, errPKInvalid
		}
		return int64(u), nil
	case 1: // negative integer (-1 - u)
		u, err := d.readUint(ai)
		if err != nil || u > mathMaxInt64 {
			return nil, errPKInvalid
		}
		return -1 - int64(u), nil
	case 2: // byte string
		n, err := d.readUint(ai)
		if err != nil || n > pkMaxCBORFieldBytes || d.pos+int(n) > len(d.buf) {
			return nil, errPKInvalid
		}
		b := append([]byte(nil), d.buf[d.pos:d.pos+int(n)]...)
		d.pos += int(n)
		return b, nil
	case 3: // text string
		n, err := d.readUint(ai)
		if err != nil || n > pkMaxCBORFieldBytes || d.pos+int(n) > len(d.buf) {
			return nil, errPKInvalid
		}
		s := string(d.buf[d.pos : d.pos+int(n)])
		d.pos += int(n)
		return s, nil
	case 4: // array
		n, err := d.readUint(ai)
		if err != nil || n > 1024 {
			return nil, errPKInvalid
		}
		arr := make([]any, 0, int(n))
		for range int(n) {
			el, err := d.readValue(depth + 1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, el)
		}
		return arr, nil
	case 5: // map
		n, err := d.readUint(ai)
		if err != nil || n > 256 {
			return nil, errPKInvalid
		}
		m := make(map[any]any, int(n))
		for range int(n) {
			k, err := d.readValue(depth + 1)
			if err != nil {
				return nil, err
			}
			v, err := d.readValue(depth + 1)
			if err != nil {
				return nil, err
			}
			switch kt := k.(type) {
			case string, int64, uint64, bool:
				m[kt] = v
			default:
				return nil, errPKInvalid
			}
		}
		return m, nil
	case 7: // simple values
		switch ai {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22, 23:
			return nil, nil
		default:
			return nil, errPKInvalid
		}
	default:
		return nil, errPKInvalid
	}
}

func pkCanonicalOrigin(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errPKOrigin
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil {
		return "", errPKOrigin
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", errPKOrigin
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", errPKOrigin
	}
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		return scheme + "://" + net.JoinHostPort(host, port), nil
	}
	if strings.Contains(host, ":") {
		return scheme + "://[" + host + "]", nil
	}
	return scheme + "://" + host, nil
}

func pkDecodeBase64URL(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errPKInvalid
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

func pkRandomBase64URL(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func pkHashToken(raw string) string {
	h := sha256.Sum256([]byte("continuant-session:" + raw))
	return hex.EncodeToString(h[:])
}
