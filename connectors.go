package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/khoipm06/continuant/connectors/google"
	"github.com/khoipm06/continuant/connectors/social"
	"github.com/khoipm06/continuant/documents"
	"github.com/khoipm06/continuant/policy"
	"github.com/khoipm06/continuant/research"
)

const (
	connectorsMaxBodyBytes  = 64 * 1024
	connectorsMaxTTLSec     = 3600
	connectorsMinTokenBytes = 24
)

// ConnectorsConfig configures the owner-authenticated /api/connectors/* HTTP handler.
// Mount in server.go on `/api/connectors` and `/api/connectors/`.
type ConnectorsConfig struct {
	Dir        string
	OwnerToken string
	Actions    *policy.Store
	Now        func() time.Time
	Google     *google.Service
	Social     *social.Service
	Documents  *documents.Service
}

// ConnectorsHandler serves authenticated Google Workspace, Document export, and Social feed endpoints.
type ConnectorsHandler struct {
	ownerToken string
	now        func() time.Time
	google     *google.Service
	social     *social.Service
	docs       *documents.Service
}

// newConnectorsHandler constructs an owner-authenticated HTTP handler for /api/connectors/*.
// Outbound email sends, public sharing, external invites, and social publication are blocked by default.
func newConnectorsHandler(cfg ConnectorsConfig) (*ConnectorsHandler, error) {
	if strings.TrimSpace(cfg.Dir) == "" {
		return nil, errors.New("connectors directory is required")
	}
	if err := connectorsValidateOwnerToken(cfg.OwnerToken); err != nil {
		return nil, err
	}
	absDir, err := filepath.Abs(cfg.Dir)
	if err != nil {
		return nil, err
	}
	if err := connectorsPrepareDataDir(absDir); err != nil {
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
			return nil, err
		}
	}

	gSvc := cfg.Google
	if gSvc == nil {
		blockSends := true
		allowExtInv := false
		gSvc, err = google.NewService(google.Config{
			DataDir:             absDir,
			Actions:             actions,
			BlockOutboundSends:  &blockSends,
			AllowExternalInvite: &allowExtInv,
			Now:                 nowFn,
		})
		if err != nil {
			return nil, err
		}
	}

	sSvc := cfg.Social
	if sSvc == nil {
		blockPub := true
		sSvc, err = social.NewService(social.Config{
			DataDir:              absDir,
			Actions:              actions,
			BlockOutboundPublish: &blockPub,
			Now:                  nowFn,
		})
		if err != nil {
			return nil, err
		}
	}

	dSvc := cfg.Documents
	if dSvc == nil {
		dSvc, err = documents.NewService(documents.Config{
			OutputDir: gSvc.ExportDir(),
			Now:       nowFn,
		})
		if err != nil {
			return nil, err
		}
	}

	return &ConnectorsHandler{
		ownerToken: cfg.OwnerToken,
		now:        nowFn,
		google:     gSvc,
		social:     sSvc,
		docs:       dSvc,
	}, nil
}

// SocialService exposes the social connector service so ResearchHandler can fetch authorized feeds.
func (h *ConnectorsHandler) SocialService() *social.Service {
	return h.social
}

// GoogleService exposes the Google Workspace connector service for coordinator integration.
func (h *ConnectorsHandler) GoogleService() *google.Service {
	return h.google
}

// ServeHTTP enforces owner Bearer authentication and strict security headers before routing.
func (h *ConnectorsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setConnectorSecurityHeaders(w)
	if !isOwnerVerifiedContext(r) && !connectorsAuthorizeBearer(r, h.ownerToken) {
		connectorsWriteUnauthorized(w)
		return
	}

	p := r.URL.Path
	switch {
	case p == "/api/connectors/capabilities":
		h.handleCapabilities(w, r)
	case p == "/api/connectors/google/connections" || strings.HasPrefix(p, "/api/connectors/google/connections/"):
		h.handleGoogleConnections(w, r)
	case p == "/api/connectors/google/read":
		h.handleGoogleRead(w, r)
	case p == "/api/connectors/google/propose":
		h.handleGooglePropose(w, r)
	case p == "/api/connectors/google/approve":
		h.handleGoogleApprove(w, r)
	case p == "/api/connectors/google/execute":
		h.handleGoogleExecute(w, r)
	case p == "/api/connectors/google/reconcile":
		h.handleGoogleReconcile(w, r)
	case p == "/api/connectors/documents/studypack":
		h.handleStudyPack(w, r)
	case p == "/api/connectors/social/platforms":
		h.handleSocialPlatforms(w, r)
	case p == "/api/connectors/social/connections" || strings.HasPrefix(p, "/api/connectors/social/connections/"):
		h.handleSocialConnections(w, r)
	case p == "/api/connectors/social/feeds/fetch":
		h.handleSocialFetchFeed(w, r)
	case p == "/api/connectors/social/follows":
		h.handleSocialFollows(w, r)
	case p == "/api/connectors/social/ingest":
		h.handleSocialIngest(w, r)
	case p == "/api/connectors/social/replies" || strings.HasPrefix(p, "/api/connectors/social/replies/"):
		h.handleSocialReplies(w, r)
	default:
		connectorsWriteJSONError(w, http.StatusNotFound, "not found")
	}
}

func connectorsValidateOwnerToken(ownerToken string) error {
	if len(ownerToken) < connectorsMinTokenBytes {
		return fmt.Errorf("owner token must be at least %d bytes", connectorsMinTokenBytes)
	}
	for _, r := range ownerToken {
		if r < 0x21 || r > 0x7e {
			return errors.New("owner token must contain printable ASCII characters without spaces")
		}
	}
	return nil
}

func connectorsAuthorizeBearer(r *http.Request, want string) bool {
	if want == "" {
		return false
	}
	auth := r.Header.Get("Authorization")
	scheme, token, ok := strings.Cut(auth, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(want)) == 1
}

func connectorsWriteUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	connectorsWriteJSONError(w, http.StatusUnauthorized, "unauthorized")
}

func connectorsWriteJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		connectorsWriteJSONError(w, http.StatusInternalServerError, "failed to encode response")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func connectorsWriteJSONError(w http.ResponseWriter, status int, msg string) {
	data, _ := json.Marshal(map[string]string{"error": msg})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func connectorsDecodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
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

func connectorsWriteDecodeError(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		connectorsWriteJSONError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	connectorsWriteJSONError(w, http.StatusBadRequest, "invalid json body")
}

func connectorsPrepareDataDir(absDir string) error {
	if err := os.MkdirAll(absDir, 0o700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	fi, err := os.Lstat(absDir)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("data directory must be a non-symlink directory")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return errors.New("data directory must be owned by current user")
	}
	if fi.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(absDir, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func setConnectorSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Cache-Control", "no-store")
}

func (h *ConnectorsHandler) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	connectorsWriteJSON(w, http.StatusOK, map[string]any{
		"google":    h.google.Capabilities(r.Context()),
		"documents": h.docs.Capabilities(),
		"social":    h.social.Capabilities(),
	})
}

func (h *ConnectorsHandler) handleGoogleConnections(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if p == "/api/connectors/google/connections" {
		switch r.Method {
		case http.MethodGet:
			connectorsWriteJSON(w, http.StatusOK, h.google.ListConnections())
		case http.MethodPost:
			var req google.RegisterConnectionRequest
			if err := connectorsDecodeJSONBody(w, r, connectorsMaxBodyBytes, &req); err != nil {
				connectorsWriteDecodeError(w, err)
				return
			}
			conn, err := h.google.RegisterConnection(req)
			if err != nil {
				writeConnectorError(w, err)
				return
			}
			connectorsWriteJSON(w, http.StatusCreated, conn)
		default:
			w.Header().Set("Allow", "GET, POST")
			connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return
	}

	rest := strings.TrimPrefix(p, "/api/connectors/google/connections/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		connectorsWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	connID, action := parts[0], parts[1]

	switch action {
	case "revoke":
		conn, err := h.google.RevokeConnection(connID)
		if err != nil {
			writeConnectorError(w, err)
			return
		}
		connectorsWriteJSON(w, http.StatusOK, conn)

	case "replace":
		var req struct {
			AccountID    string `json:"account_id"`
			AccountEmail string `json:"account_email"`
			ActiveTarget string `json:"active_target"`
		}
		if err := connectorsDecodeJSONBody(w, r, connectorsMaxBodyBytes, &req); err != nil {
			connectorsWriteDecodeError(w, err)
			return
		}
		conn, err := h.google.ReplaceAccount(connID, req.AccountID, req.AccountEmail, req.ActiveTarget)
		if err != nil {
			writeConnectorError(w, err)
			return
		}
		connectorsWriteJSON(w, http.StatusOK, conn)

	case "reselect":
		var req struct {
			AccountID  string `json:"account_id"`
			Generation uint64 `json:"generation"`
		}
		if err := connectorsDecodeJSONBody(w, r, connectorsMaxBodyBytes, &req); err != nil {
			connectorsWriteDecodeError(w, err)
			return
		}
		conn, err := h.google.ReselectAccount(connID, req.AccountID, req.Generation)
		if err != nil {
			writeConnectorError(w, err)
			return
		}
		connectorsWriteJSON(w, http.StatusOK, conn)

	case "grant":
		var req google.GrantRequest
		if err := connectorsDecodeJSONBody(w, r, connectorsMaxBodyBytes, &req); err != nil {
			connectorsWriteDecodeError(w, err)
			return
		}
		req.ConnectionID = connID
		g, err := h.google.GrantOwner(req)
		if err != nil {
			writeConnectorError(w, err)
			return
		}
		connectorsWriteJSON(w, http.StatusCreated, g)

	default:
		connectorsWriteJSONError(w, http.StatusNotFound, "not found")
	}
}

func (h *ConnectorsHandler) handleGoogleRead(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req google.ReadRequest
	if err := connectorsDecodeJSONBody(w, r, connectorsMaxBodyBytes, &req); err != nil {
		connectorsWriteDecodeError(w, err)
		return
	}
	res, err := h.google.ExecuteRead(r.Context(), req)
	if err != nil {
		writeConnectorError(w, err)
		return
	}
	connectorsWriteJSON(w, http.StatusOK, res)
}

func (h *ConnectorsHandler) handleGooglePropose(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req google.WriteRequest
	if err := connectorsDecodeJSONBody(w, r, connectorsMaxBodyBytes, &req); err != nil {
		connectorsWriteDecodeError(w, err)
		return
	}
	prop, err := h.google.ProposeWrite(req)
	if err != nil {
		if errors.Is(err, google.ErrSendBlocked) {
			connectorsWriteJSON(w, http.StatusForbidden, map[string]any{
				"error":    err.Error(),
				"proposal": prop,
			})
			return
		}
		writeConnectorError(w, err)
		return
	}
	connectorsWriteJSON(w, http.StatusOK, prop)
}

func (h *ConnectorsHandler) handleGoogleApprove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		IntentDigest string `json:"intent_digest"`
		TTLSeconds   int    `json:"ttl_seconds"`
	}
	if err := connectorsDecodeJSONBody(w, r, connectorsMaxBodyBytes, &req); err != nil {
		connectorsWriteDecodeError(w, err)
		return
	}
	ttl := req.TTLSeconds
	if ttl <= 0 {
		ttl = 300
	}
	if ttl > connectorsMaxTTLSec {
		ttl = connectorsMaxTTLSec
	}
	expiry := h.now().Add(time.Duration(ttl) * time.Second)
	if err := h.google.ApproveOwner(req.IntentDigest, expiry); err != nil {
		writeConnectorError(w, err)
		return
	}
	connectorsWriteJSON(w, http.StatusOK, map[string]any{
		"approved":      true,
		"intent_digest": strings.TrimSpace(req.IntentDigest),
		"expires_at":    expiry.UTC(),
	})
}

func (h *ConnectorsHandler) handleGoogleExecute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req google.WriteRequest
	if err := connectorsDecodeJSONBody(w, r, connectorsMaxBodyBytes, &req); err != nil {
		connectorsWriteDecodeError(w, err)
		return
	}
	res, err := h.google.ExecuteWrite(r.Context(), req)
	if err != nil {
		if errors.Is(err, policy.ErrUnknownOutcome) {
			connectorsWriteJSON(w, http.StatusConflict, map[string]any{
				"error":   err.Error(),
				"receipt": res.Receipt,
			})
			return
		}
		writeConnectorError(w, err)
		return
	}
	connectorsWriteJSON(w, http.StatusOK, res)
}

func (h *ConnectorsHandler) handleGoogleReconcile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		IntentID string `json:"intent_id"`
		Outcome  string `json:"outcome"`
		Evidence string `json:"evidence"`
	}
	if err := connectorsDecodeJSONBody(w, r, connectorsMaxBodyBytes, &req); err != nil {
		connectorsWriteDecodeError(w, err)
		return
	}
	rec, err := h.google.ReconcileOwner(req.IntentID, req.Outcome, []byte(strings.TrimSpace(req.Evidence)))
	if err != nil {
		writeConnectorError(w, err)
		return
	}
	connectorsWriteJSON(w, http.StatusOK, rec)
}

func (h *ConnectorsHandler) handleStudyPack(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		ConnectionID string `json:"connection_id,omitempty"`
		AccountID    string `json:"account_id,omitempty"`
		Generation   uint64 `json:"generation,omitempty"`
		documents.StudyPackRequest
	}
	if err := connectorsDecodeJSONBody(w, r, connectorsMaxBodyBytes, &req); err != nil {
		connectorsWriteDecodeError(w, err)
		return
	}
	svc := h.docs
	if strings.TrimSpace(req.ConnectionID) != "" {
		// Validate connection and route Drive exports through its exact generation binding.
		conn, err := h.google.GetConnection(req.ConnectionID)
		if err != nil {
			writeConnectorError(w, err)
			return
		}
		if conn.Status == google.StatusRevoked {
			writeConnectorError(w, google.ErrConnectionRevoked)
			return
		}
		if conn.Status == google.StatusHaltedAccountReplaced ||
			(req.AccountID != "" && conn.AccountID != req.AccountID) ||
			(req.Generation > 0 && conn.Generation != req.Generation) {
			writeConnectorError(w, google.ErrAccountReplaced)
			return
		}
		acctID := req.AccountID
		if acctID == "" {
			acctID = conn.AccountID
		}
		gen := req.Generation
		if gen == 0 {
			gen = conn.Generation
		}
		svc, err = documents.NewService(documents.Config{
			OutputDir:     h.google.ExportDir(),
			DriveExporter: h.google.DriveExporterFor(conn.ID, acctID, gen),
			Now:           h.now,
		})
		if err != nil {
			connectorsWriteJSONError(w, http.StatusInternalServerError, "failed to initialize export service")
			return
		}
	}

	res, err := svc.BuildAndVerifyStudyPack(r.Context(), req.StudyPackRequest)
	if err != nil {
		writeConnectorError(w, err)
		return
	}
	connectorsWriteJSON(w, http.StatusCreated, res)
}

func (h *ConnectorsHandler) handleSocialPlatforms(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	connectorsWriteJSON(w, http.StatusOK, h.social.Capabilities())
}

func (h *ConnectorsHandler) handleSocialConnections(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if p == "/api/connectors/social/connections" {
		switch r.Method {
		case http.MethodGet:
			connectorsWriteJSON(w, http.StatusOK, h.social.ListConnections())
		case http.MethodPost:
			var req social.RegisterConnectionRequest
			if err := connectorsDecodeJSONBody(w, r, connectorsMaxBodyBytes, &req); err != nil {
				connectorsWriteDecodeError(w, err)
				return
			}
			conn, err := h.social.RegisterConnection(req)
			if err != nil {
				writeConnectorError(w, err)
				return
			}
			connectorsWriteJSON(w, http.StatusCreated, conn)
		default:
			w.Header().Set("Allow", "GET, POST")
			connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return
	}

	rest := strings.TrimPrefix(p, "/api/connectors/social/connections/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] != "revoke" {
		connectorsWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	conn, err := h.social.RevokeConnection(parts[0])
	if err != nil {
		writeConnectorError(w, err)
		return
	}
	connectorsWriteJSON(w, http.StatusOK, conn)
}

func (h *ConnectorsHandler) handleSocialFetchFeed(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req social.FetchFeedRequest
	if err := connectorsDecodeJSONBody(w, r, connectorsMaxBodyBytes, &req); err != nil {
		connectorsWriteDecodeError(w, err)
		return
	}
	res, gap, err := h.social.FetchFeed(r.Context(), req)
	if err != nil {
		if errors.Is(err, research.ErrAccessUnavailable) {
			connectorsWriteJSON(w, http.StatusForbidden, map[string]any{
				"error":        err.Error(),
				"coverage":     "partial",
				"coverage_gap": gap,
			})
			return
		}
		writeConnectorError(w, err)
		return
	}
	connectorsWriteJSON(w, http.StatusOK, res)
}

func (h *ConnectorsHandler) handleSocialFollows(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		connectorsWriteJSON(w, http.StatusOK, h.social.ListFollows(r.URL.Query().Get("workspace")))
	case http.MethodPost:
		var req social.FollowRequest
		if err := connectorsDecodeJSONBody(w, r, connectorsMaxBodyBytes, &req); err != nil {
			connectorsWriteDecodeError(w, err)
			return
		}
		rec, err := h.social.AddFollow(req)
		if err != nil {
			writeConnectorError(w, err)
			return
		}
		connectorsWriteJSON(w, http.StatusCreated, rec)
	default:
		w.Header().Set("Allow", "GET, POST")
		connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *ConnectorsHandler) handleSocialIngest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req social.IngestItemRequest
	if err := connectorsDecodeJSONBody(w, r, connectorsMaxBodyBytes, &req); err != nil {
		connectorsWriteDecodeError(w, err)
		return
	}
	obs, err := h.social.IngestItem(req)
	if err != nil {
		writeConnectorError(w, err)
		return
	}
	connectorsWriteJSON(w, http.StatusCreated, obs)
}

func (h *ConnectorsHandler) handleSocialReplies(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if p == "/api/connectors/social/replies" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		connectorsWriteJSON(w, http.StatusOK, h.social.ListReplies(r.URL.Query().Get("workspace")))
		return
	}
	if p == "/api/connectors/social/replies/draft" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var req social.DraftReplyRequest
		if err := connectorsDecodeJSONBody(w, r, connectorsMaxBodyBytes, &req); err != nil {
			connectorsWriteDecodeError(w, err)
			return
		}
		intent, err := h.social.DraftReply(req)
		if err != nil {
			if errors.Is(err, social.ErrModerationBlocked) {
				connectorsWriteJSON(w, http.StatusForbidden, map[string]any{
					"error":  err.Error(),
					"intent": intent,
				})
				return
			}
			writeConnectorError(w, err)
			return
		}
		connectorsWriteJSON(w, http.StatusCreated, intent)
		return
	}

	rest := strings.TrimPrefix(p, "/api/connectors/social/replies/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" {
		connectorsWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		connectorsWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	replyID, action := parts[0], parts[1]

	switch action {
	case "approve":
		var req struct {
			Digest     string `json:"digest"`
			TTLSeconds int    `json:"ttl_seconds"`
		}
		if err := connectorsDecodeJSONBody(w, r, connectorsMaxBodyBytes, &req); err != nil {
			connectorsWriteDecodeError(w, err)
			return
		}
		ttl := req.TTLSeconds
		if ttl <= 0 {
			ttl = 300
		}
		if ttl > connectorsMaxTTLSec {
			ttl = connectorsMaxTTLSec
		}
		intent, err := h.social.ApproveReply(replyID, req.Digest, h.now().Add(time.Duration(ttl)*time.Second))
		if err != nil {
			writeConnectorError(w, err)
			return
		}
		connectorsWriteJSON(w, http.StatusOK, intent)

	case "publish":
		var req social.PublishReplyRequest
		if err := connectorsDecodeJSONBody(w, r, connectorsMaxBodyBytes, &req); err != nil {
			connectorsWriteDecodeError(w, err)
			return
		}
		req.ReplyID = replyID
		rec, err := h.social.PublishReply(r.Context(), req)
		if err != nil {
			writeConnectorError(w, err)
			return
		}
		connectorsWriteJSON(w, http.StatusOK, rec)

	default:
		connectorsWriteJSONError(w, http.StatusNotFound, "not found")
	}
}

func writeConnectorError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, google.ErrConnectionNotFound),
		errors.Is(err, social.ErrConnectionNotFound),
		errors.Is(err, social.ErrReplyNotFound),
		errors.Is(err, social.ErrObservationNotFound),
		errors.Is(err, policy.ErrNotFound):
		connectorsWriteJSONError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, google.ErrConnectionExists),
		errors.Is(err, social.ErrConnectionExists),
		errors.Is(err, google.ErrAccountReplaced),
		errors.Is(err, social.ErrAccountReplaced),
		errors.Is(err, policy.ErrStale),
		errors.Is(err, policy.ErrUnknownOutcome):
		connectorsWriteJSONError(w, http.StatusConflict, err.Error())
	case errors.Is(err, google.ErrConnectionRevoked),
		errors.Is(err, social.ErrConnectionRevoked),
		errors.Is(err, google.ErrDisallowedOperation),
		errors.Is(err, google.ErrServiceNotGranted),
		errors.Is(err, google.ErrWritesDisabled),
		errors.Is(err, google.ErrExternalApprovalRequired),
		errors.Is(err, google.ErrSendBlocked),
		errors.Is(err, google.ErrPathEscape),
		errors.Is(err, google.ErrTokenExpired),
		errors.Is(err, social.ErrCorrespondentCannotCommand),
		errors.Is(err, social.ErrAutoFollowBlocked),
		errors.Is(err, social.ErrCrossAccountShareBlocked),
		errors.Is(err, social.ErrModerationBlocked),
		errors.Is(err, social.ErrPublicationBlocked),
		errors.Is(err, research.ErrUntrustedIdentityMutation),
		errors.Is(err, research.ErrAccessUnavailable),
		errors.Is(err, research.ErrBlockedURL),
		errors.Is(err, policy.ErrDenied),
		errors.Is(err, policy.ErrApprovalRequired):
		connectorsWriteJSONError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, google.ErrBinaryUnavailable):
		connectorsWriteJSONError(w, http.StatusServiceUnavailable, err.Error())
	case errors.Is(err, google.ErrInvalidParameter),
		errors.Is(err, social.ErrUnsupportedPlatform),
		errors.Is(err, social.ErrInvalidFeed):
		connectorsWriteJSONError(w, http.StatusBadRequest, err.Error())
	default:
		connectorsWriteJSONError(w, http.StatusBadRequest, err.Error())
	}
}
