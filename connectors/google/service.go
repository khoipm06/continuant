package google

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/khoipm06/continuant/documents"
	"github.com/khoipm06/continuant/policy"
)

const (
	connStoreLimit = 16 << 20

	StatusActive                = "active"
	StatusRevoked               = "revoked"
	StatusHaltedAccountReplaced = "halted_account_replaced"

	ClassRead               = "read"
	ClassPrivateCalendar    = "private_calendar"
	ClassExternalInvitation = "external_invitation"
	ClassDraft              = "draft"
	ClassWorkspaceWrite     = "workspace_write"
	ClassOutboundSend       = "outbound_send"
)

var (
	ErrConnectionNotFound       = errors.New("google connection not found")
	ErrConnectionExists         = errors.New("google connection already exists")
	ErrConnectionRevoked        = errors.New("google connection is revoked")
	ErrAccountReplaced          = fmt.Errorf("account replaced; session halted and reselection required: %w", policy.ErrStale)
	ErrServiceNotGranted        = errors.New("google service is not granted for this connection")
	ErrWritesDisabled           = errors.New("writes are disabled for this google connection")
	ErrExternalApprovalRequired = errors.New("external invitations and outbound sends require exact single-use owner approval")
	ErrSendBlocked              = errors.New("outbound email sends and public sharing are blocked by policy")
)

// Connection represents one isolated Google account binding with an immutable generation counter.
type Connection struct {
	ID                string    `json:"id"`
	Workspace         string    `json:"workspace"`
	AccountID         string    `json:"account_id"`
	AccountEmail      string    `json:"account_email"`
	DisplayName       string    `json:"display_name,omitempty"`
	Generation        uint64    `json:"generation"`
	Status            string    `json:"status"`
	AllowedServices   []string  `json:"allowed_services"`
	AllowWrites       bool      `json:"allow_writes"`
	HaltedReason      string    `json:"halted_reason,omitempty"`
	StoppedTarget     string    `json:"stopped_target,omitempty"`
	PreviousAccountID string    `json:"previous_account_id,omitempty"`
	TokenExpiresAt    time.Time `json:"token_expires_at,omitempty"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// StandingGrant authorizes a scoped, non-external operation on one exact connection, account, and generation.
type StandingGrant struct {
	ID             string    `json:"id"`
	ConnectionID   string    `json:"connection_id"`
	AccountID      string    `json:"account_id"`
	Generation     uint64    `json:"generation"`
	Operation      string    `json:"operation"`
	Target         string    `json:"target"`
	Classification string    `json:"classification"`
	Revoked        bool      `json:"revoked,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

// RegisterConnectionRequest registers an isolated Google connection.
type RegisterConnectionRequest struct {
	ID              string    `json:"id"`
	Workspace       string    `json:"workspace"`
	AccountID       string    `json:"account_id"`
	AccountEmail    string    `json:"account_email"`
	DisplayName     string    `json:"display_name,omitempty"`
	AllowedServices []string  `json:"allowed_services"`
	AllowWrites     bool      `json:"allow_writes"`
	TokenExpiresAt  time.Time `json:"token_expires_at,omitempty"`
}

// GrantRequest creates a standing owner grant bound to an exact account and connection generation.
type GrantRequest struct {
	ID             string `json:"id"`
	ConnectionID   string `json:"connection_id"`
	AccountID      string `json:"account_id"`
	Generation     uint64 `json:"generation"`
	Operation      string `json:"operation"`
	Target         string `json:"target"`
	Classification string `json:"classification,omitempty"`
}

// ReadRequest executes an allowlisted read-only official gwscli operation.
type ReadRequest struct {
	ConnectionID string            `json:"connection_id"`
	AccountID    string            `json:"account_id,omitempty"`
	Generation   uint64            `json:"generation,omitempty"`
	Operation    string            `json:"operation"`
	Target       string            `json:"target,omitempty"`
	Params       map[string]string `json:"params,omitempty"`
}

// WriteRequest proposes or executes an allowlisted write operation via policy.Store.
type WriteRequest struct {
	IntentID       string            `json:"intent_id"`
	Revision       int64             `json:"revision"`
	ConnectionID   string            `json:"connection_id"`
	AccountID      string            `json:"account_id,omitempty"`
	Generation     uint64            `json:"generation,omitempty"`
	Operation      string            `json:"operation"`
	Target         string            `json:"target"`
	Params         map[string]string `json:"params,omitempty"`
	SourceVersions map[string]uint64 `json:"source_versions,omitempty"`
}

// ProposalResult returns the policy decision, classification, and exact approval digest.
type ProposalResult struct {
	Decision       policy.Decision `json:"decision"`
	Digest         string          `json:"digest"`
	Classification string          `json:"classification"`
	ExternalInvite bool            `json:"external_invitation"`
	ConnectionID   string          `json:"connection_id"`
	AccountID      string          `json:"account_id"`
	Generation     uint64          `json:"generation"`
}

// WriteResult returns the redacted receipt and output of a write execution.
type WriteResult struct {
	Receipt        policy.Receipt `json:"receipt"`
	Classification string         `json:"classification"`
	Output         string         `json:"output,omitempty"`
}

// Config configures the Google Workspace connector service.
type Config struct {
	DataDir             string
	Actions             *policy.Store
	Runner              CommandRunner
	BinaryPath          string
	TokenProvider       TokenProvider
	BlockOutboundSends  *bool // defaults to true
	AllowExternalInvite *bool // when false (default with real runner), external calendar invites are blocked at send time even after approval
	Now                 func() time.Time
}

type persistedConnections struct {
	Connections map[string]Connection    `json:"connections"`
	Grants      map[string]StandingGrant `json:"grants"`
}

// Service manages isolated Google Workspace connections, grants, reads, and policy-gated writes.
type Service struct {
	mu                  sync.Mutex
	dataDir             string
	storePath           string
	exportDir           string
	profilesDir         string
	actions             *policy.Store
	runner              CommandRunner
	binaryPath          string
	tokenProvider       TokenProvider
	blockOutboundSends  bool
	allowExternalInvite bool
	now                 func() time.Time

	state       persistedConnections
	nextCallID  uint64
	connCancels map[string]map[uint64]context.CancelFunc
	accountMu   sync.Mutex
	accountLock map[string]*sync.Mutex
}

// NewService creates or reopens a durable Google Workspace connector service.
func NewService(cfg Config) (*Service, error) {
	if strings.TrimSpace(cfg.DataDir) == "" {
		return nil, errors.New("google connector data directory is required")
	}
	absDir, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("resolve google data dir: %w", err)
	}
	if err := os.MkdirAll(absDir, 0o700); err != nil {
		return nil, fmt.Errorf("create google data dir: %w", err)
	}
	actions := cfg.Actions
	if actions == nil {
		actions, err = policy.Open(filepath.Join(absDir, "actions.json"))
		if err != nil {
			return nil, fmt.Errorf("open policy store: %w", err)
		}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	runner := cfg.Runner
	usingDefaultExec := false
	if runner == nil {
		usingDefaultExec = true
		runner = &ExecRunner{
			BinaryPath: cfg.BinaryPath,
			Now:        nowFn,
		}
	}
	blockSends := true
	if cfg.BlockOutboundSends != nil {
		blockSends = *cfg.BlockOutboundSends
	}
	allowExtInvite := !usingDefaultExec
	if cfg.AllowExternalInvite != nil {
		allowExtInvite = *cfg.AllowExternalInvite
	}

	s := &Service{
		dataDir:             absDir,
		storePath:           filepath.Join(absDir, "google_connections.json"),
		exportDir:           filepath.Join(absDir, "google-exports"),
		profilesDir:         filepath.Join(absDir, "google-profiles"),
		actions:             actions,
		runner:              runner,
		binaryPath:          cfg.BinaryPath,
		tokenProvider:       cfg.TokenProvider,
		blockOutboundSends:  blockSends,
		allowExternalInvite: allowExtInvite,
		now:                 nowFn,
		state: persistedConnections{
			Connections: map[string]Connection{},
			Grants:      map[string]StandingGrant{},
		},
		connCancels: map[string]map[uint64]context.CancelFunc{},
		accountLock: map[string]*sync.Mutex{},
	}
	if err := os.MkdirAll(s.exportDir, 0o700); err != nil && !errors.Is(err, os.ErrPermission) {
		return nil, err
	}
	if err := os.MkdirAll(s.profilesDir, 0o700); err != nil && !errors.Is(err, os.ErrPermission) {
		return nil, err
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	for _, c := range s.state.Connections {
		if c.Generation > 0 {
			_ = s.actions.SetConnectionGeneration(connectionKey(c.ID), c.Generation)
		}
	}
	return s, nil
}

// ExportDir returns the confined export directory for Drive downloads.
func (s *Service) ExportDir() string {
	return s.exportDir
}

// Capabilities probes the actual official gwscli capabilities.
func (s *Service) Capabilities(ctx context.Context) Capabilities {
	caps := ProbeCapabilities(ctx, s.binaryPath)
	caps.OutboundSendsBlockedByDefault = s.blockOutboundSends
	caps.BlockOutboundSends = s.blockOutboundSends
	caps.AllowExternalInvite = s.allowExternalInvite
	return caps
}

// ListConnections returns all registered Google connections sorted by ID.
func (s *Service) ListConnections() []Connection {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Connection, 0, len(s.state.Connections))
	for _, c := range s.state.Connections {
		c.AllowedServices = append([]string(nil), c.AllowedServices...)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// GetConnection returns a single connection by ID.
func (s *Service) GetConnection(id string) (Connection, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.state.Connections[strings.TrimSpace(id)]
	if !ok {
		return Connection{}, ErrConnectionNotFound
	}
	c.AllowedServices = append([]string(nil), c.AllowedServices...)
	return c, nil
}

// RegisterConnection binds a new isolated Google connection and initializes generation 1 in policy.Store.
func (s *Service) RegisterConnection(req RegisterConnectionRequest) (Connection, error) {
	id := strings.TrimSpace(req.ID)
	ws := strings.TrimSpace(req.Workspace)
	acctID := strings.TrimSpace(req.AccountID)
	acctEmail := strings.ToLower(strings.TrimSpace(req.AccountEmail))
	if !isSafeID(id) || ws == "" || !isSafeID(acctID) || acctEmail == "" || !strings.Contains(acctEmail, "@") {
		return Connection{}, fmt.Errorf("%w: valid id, workspace, account_id, and account_email are required", ErrInvalidParameter)
	}
	services, err := normalizeServices(req.AllowedServices)
	if err != nil {
		return Connection{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.state.Connections[id]; exists {
		return Connection{}, ErrConnectionExists
	}
	binding, err := s.actions.BindConnection(connectionKey(id), acctID, strings.TrimSpace(req.DisplayName), "", "")
	if err != nil {
		return Connection{}, err
	}
	conn := Connection{
		ID:              id,
		Workspace:       ws,
		AccountID:       acctID,
		AccountEmail:    acctEmail,
		DisplayName:     strings.TrimSpace(req.DisplayName),
		Generation:      binding.Generation,
		Status:          StatusActive,
		AllowedServices: services,
		AllowWrites:     req.AllowWrites,
		TokenExpiresAt:  req.TokenExpiresAt.UTC(),
		UpdatedAt:       s.now().UTC(),
	}
	s.state.Connections[id] = conn
	if err := s.saveLocked(); err != nil {
		delete(s.state.Connections, id)
		return Connection{}, err
	}
	return conn, nil
}

// RevokeConnection immediately revokes a connection, cancels active operations on it,
// and revokes its standing grants without affecting any other account or connection.
func (s *Service) RevokeConnection(id string) (Connection, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id = strings.TrimSpace(id)
	conn, ok := s.state.Connections[id]
	if !ok {
		return Connection{}, ErrConnectionNotFound
	}
	prev := conn
	prevGrants := maps.Clone(s.state.Grants)

	if _, err := s.actions.RevokeConnection(connectionKey(id)); err != nil {
		return Connection{}, err
	}
	conn.Status = StatusRevoked
	conn.UpdatedAt = s.now().UTC()
	s.state.Connections[id] = conn
	for gid, g := range s.state.Grants {
		if g.ConnectionID == id {
			g.Revoked = true
			s.state.Grants[gid] = g
			_ = s.actions.RevokeOwner(gid)
		}
	}
	if err := s.saveLocked(); err != nil {
		s.state.Connections[id] = prev
		s.state.Grants = prevGrants
		return Connection{}, err
	}
	s.cancelConnectionCallsLocked(id)
	return conn, nil
}

// ReplaceAccount replaces the bound Google account under an existing connection label.
// Per SC-3/4 and Security Review #1, this increments the connection generation in policy.Store,
// cancels active sessions, halts the connection, records the stopped target, invalidates all old
// grants/approvals (even for identically named calendars like "primary"), and requires fresh reselection.
func (s *Service) ReplaceAccount(connID, newAccountID, newAccountEmail, activeTarget string) (Connection, error) {
	connID = strings.TrimSpace(connID)
	newAccountID = strings.TrimSpace(newAccountID)
	newAccountEmail = strings.ToLower(strings.TrimSpace(newAccountEmail))
	if !isSafeID(newAccountID) || newAccountEmail == "" || !strings.Contains(newAccountEmail, "@") {
		return Connection{}, fmt.Errorf("%w: valid replacement account_id and account_email are required", ErrInvalidParameter)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	conn, ok := s.state.Connections[connID]
	if !ok {
		return Connection{}, ErrConnectionNotFound
	}
	prev := conn
	prevGrants := maps.Clone(s.state.Grants)

	_, newBinding, err := s.actions.ReplaceConnection(connectionKey(connID), newAccountID, conn.DisplayName, "", "")
	if err != nil {
		return Connection{}, err
	}
	conn.PreviousAccountID = conn.AccountID
	conn.AccountID = newAccountID
	conn.AccountEmail = newAccountEmail
	conn.Generation = newBinding.Generation
	conn.Status = StatusHaltedAccountReplaced
	conn.HaltedReason = "account_replaced"
	conn.StoppedTarget = strings.TrimSpace(activeTarget)
	conn.UpdatedAt = s.now().UTC()
	s.state.Connections[connID] = conn

	for gid, g := range s.state.Grants {
		if g.ConnectionID == connID {
			g.Revoked = true
			s.state.Grants[gid] = g
			_ = s.actions.RevokeOwner(gid)
		}
	}
	if err := s.saveLocked(); err != nil {
		s.state.Connections[connID] = prev
		s.state.Grants = prevGrants
		return Connection{}, err
	}
	s.cancelConnectionCallsLocked(connID)
	return conn, nil
}

// ReselectAccount records explicit authenticated owner reselection after an account replacement halt.
// Old grants remain revoked; the owner must issue fresh grants for the new generation.
func (s *Service) ReselectAccount(connID, expectedAccountID string, expectedGeneration uint64) (Connection, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	connID = strings.TrimSpace(connID)
	conn, ok := s.state.Connections[connID]
	if !ok {
		return Connection{}, ErrConnectionNotFound
	}
	if conn.Status == StatusRevoked {
		return Connection{}, ErrConnectionRevoked
	}
	if conn.AccountID != strings.TrimSpace(expectedAccountID) || conn.Generation != expectedGeneration {
		return Connection{}, ErrAccountReplaced
	}
	prev := conn
	conn.Status = StatusActive
	conn.HaltedReason = ""
	conn.StoppedTarget = ""
	conn.UpdatedAt = s.now().UTC()
	s.state.Connections[connID] = conn
	if err := s.saveLocked(); err != nil {
		s.state.Connections[connID] = prev
		return Connection{}, err
	}
	return conn, nil
}

// GrantOwner records a standing owner grant bound to immutable (connection, account, generation, operation, target).
// External invitations and outbound sends cannot be covered by standing grants.
func (s *Service) GrantOwner(req GrantRequest) (StandingGrant, error) {
	gid := strings.TrimSpace(req.ID)
	connID := strings.TrimSpace(req.ConnectionID)
	op := strings.TrimSpace(req.Operation)
	target := strings.TrimSpace(req.Target)
	if gid == "" || connID == "" || op == "" || target == "" {
		return StandingGrant{}, fmt.Errorf("%w: id, connection_id, operation, and target are required", ErrInvalidParameter)
	}
	spec, ok := LookupOperation(op)
	if !ok {
		return StandingGrant{}, fmt.Errorf("%w: %q", ErrDisallowedOperation, op)
	}
	class := strings.TrimSpace(req.Classification)
	if class == "" {
		class = defaultStandingClassification(spec)
	}
	if spec.Access == AccessSend || class == ClassExternalInvitation || class == ClassOutboundSend {
		return StandingGrant{}, ErrExternalApprovalRequired
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	conn, ok := s.state.Connections[connID]
	if !ok {
		return StandingGrant{}, ErrConnectionNotFound
	}
	if err := checkConnectionActive(conn, req.AccountID, req.Generation); err != nil {
		return StandingGrant{}, err
	}
	if !serviceAllowed(conn.AllowedServices, spec.Service) {
		return StandingGrant{}, fmt.Errorf("%w: %s", ErrServiceNotGranted, spec.Service)
	}
	g := StandingGrant{
		ID:             gid,
		ConnectionID:   conn.ID,
		AccountID:      conn.AccountID,
		Generation:     conn.Generation,
		Operation:      spec.Name,
		Target:         target,
		Classification: class,
		CreatedAt:      s.now().UTC(),
	}
	s.state.Grants[gid] = g
	if err := s.saveLocked(); err != nil {
		delete(s.state.Grants, gid)
		return StandingGrant{}, err
	}
	return g, nil
}

// ExecuteRead executes a strictly allowlisted read-only official gwscli operation on an active connection.
func (s *Service) ExecuteRead(ctx context.Context, req ReadRequest) (CommandResult, error) {
	spec, ok := LookupOperation(req.Operation)
	if !ok {
		return CommandResult{}, fmt.Errorf("%w: %q", ErrDisallowedOperation, req.Operation)
	}
	if spec.Access != AccessRead {
		return CommandResult{}, fmt.Errorf("%w: %q is not a read-only operation", ErrDisallowedOperation, spec.Name)
	}
	if err := os.MkdirAll(s.exportDir, 0o700); err != nil {
		return CommandResult{}, err
	}
	if err := os.MkdirAll(s.profilesDir, 0o700); err != nil {
		return CommandResult{}, err
	}
	args, err := BuildArgs(spec, req.Params, s.exportDir)
	if err != nil {
		return CommandResult{}, err
	}

	conn, callCtx, release, err := s.prepareConnectionCall(ctx, req.ConnectionID, req.AccountID, req.Generation, spec.Service, false)
	if err != nil {
		return CommandResult{}, err
	}
	defer release()
	tok, err := s.resolveToken(callCtx, conn)
	if err != nil {
		return CommandResult{}, err
	}
	res, err := s.runner.Run(callCtx, Invocation{
		Spec:         spec,
		ConnectionID: conn.ID,
		AccountID:    conn.AccountID,
		ProfileDir:   s.profileDir(conn.ID, conn.AccountID),
		Args:         args,
		Token:        tok,
	})
	if err != nil {
		return res, err
	}
	// Re-check revocation/replacement before returning results (contracts/actions.md: reject late results!).
	if err := s.verifyUnchanged(conn.ID, conn.AccountID, conn.Generation); err != nil {
		return CommandResult{}, err
	}
	return res, nil
}

// ProposeWrite evaluates authority and computes the exact immutable approval digest for a write action.
func (s *Service) ProposeWrite(req WriteRequest) (ProposalResult, error) {
	spec, ok := LookupOperation(req.Operation)
	if !ok {
		return ProposalResult{}, fmt.Errorf("%w: %q", ErrDisallowedOperation, req.Operation)
	}
	if spec.Access == AccessRead {
		return ProposalResult{}, fmt.Errorf("%w: %q is read-only", ErrDisallowedOperation, spec.Name)
	}
	if _, err := BuildArgs(spec, req.Params, s.exportDir); err != nil {
		return ProposalResult{}, err
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return ProposalResult{}, fmt.Errorf("%w: target is required", ErrInvalidParameter)
	}

	s.mu.Lock()
	conn, ok := s.state.Connections[strings.TrimSpace(req.ConnectionID)]
	if !ok {
		s.mu.Unlock()
		return ProposalResult{}, ErrConnectionNotFound
	}
	if err := checkConnectionActive(conn, req.AccountID, req.Generation); err != nil {
		s.mu.Unlock()
		return ProposalResult{}, err
	}
	if !serviceAllowed(conn.AllowedServices, spec.Service) {
		s.mu.Unlock()
		return ProposalResult{}, fmt.Errorf("%w: %s", ErrServiceNotGranted, spec.Service)
	}
	if !conn.AllowWrites {
		s.mu.Unlock()
		return ProposalResult{}, ErrWritesDisabled
	}
	class, extInvite := ClassifyWrite(spec, conn.AccountEmail, req.Params)
	standing := s.hasStandingGrantLocked(conn, spec.Name, target, class)
	s.mu.Unlock()

	action := buildPolicyAction(conn, spec, target, class, req)
	decision, digest, err := s.actions.Proposal(action)
	if err != nil {
		return ProposalResult{}, err
	}
	if class == ClassOutboundSend && s.blockOutboundSends {
		return ProposalResult{
			Decision:       policy.Denied,
			Digest:         digest,
			Classification: class,
			ExternalInvite: extInvite,
			ConnectionID:   conn.ID,
			AccountID:      conn.AccountID,
			Generation:     conn.Generation,
		}, ErrSendBlocked
	}
	if standing && !extInvite && class != ClassOutboundSend {
		decision = policy.Authorized
	}
	return ProposalResult{
		Decision:       decision,
		Digest:         digest,
		Classification: class,
		ExternalInvite: extInvite,
		ConnectionID:   conn.ID,
		AccountID:      conn.AccountID,
		Generation:     conn.Generation,
	}, nil
}

// ApproveOwner records a single-use exact owner approval for an intent digest.
func (s *Service) ApproveOwner(intentDigest string, expiry time.Time) error {
	return s.actions.ApproveOwner(strings.TrimSpace(intentDigest), expiry)
}

// ExecuteWrite atomically verifies authority, consumes single-use approval, persists a pending receipt
// via policy.Store.Execute, and runs at most one concurrent writer per Google account.
func (s *Service) ExecuteWrite(ctx context.Context, req WriteRequest) (WriteResult, error) {
	if strings.TrimSpace(req.IntentID) == "" {
		return WriteResult{}, fmt.Errorf("%w: intent_id is required", ErrInvalidParameter)
	}
	spec, ok := LookupOperation(req.Operation)
	if !ok {
		return WriteResult{}, fmt.Errorf("%w: %q", ErrDisallowedOperation, req.Operation)
	}
	if spec.Access == AccessRead {
		return WriteResult{}, fmt.Errorf("%w: %q is read-only", ErrDisallowedOperation, spec.Name)
	}
	if err := os.MkdirAll(s.exportDir, 0o700); err != nil {
		return WriteResult{}, err
	}
	if err := os.MkdirAll(s.profilesDir, 0o700); err != nil {
		return WriteResult{}, err
	}
	args, err := BuildArgs(spec, req.Params, s.exportDir)
	if err != nil {
		return WriteResult{}, err
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return WriteResult{}, fmt.Errorf("%w: target is required", ErrInvalidParameter)
	}

	conn, callCtx, release, err := s.prepareConnectionCall(ctx, req.ConnectionID, req.AccountID, req.Generation, spec.Service, true)
	if err != nil {
		return WriteResult{}, err
	}
	defer release()
	class, extInvite := ClassifyWrite(spec, conn.AccountEmail, req.Params)
	if class == ClassOutboundSend && s.blockOutboundSends {
		return WriteResult{}, ErrSendBlocked
	}

	// Serialize writers per Google account (plan.md: default one concurrent writer per account).
	acctMu := s.accountMutex(conn.AccountID)
	acctMu.Lock()
	defer acctMu.Unlock()

	// Re-check connection state after acquiring account write lock.
	if err := s.verifyUnchanged(conn.ID, conn.AccountID, conn.Generation); err != nil {
		return WriteResult{}, err
	}

	action := buildPolicyAction(conn, spec, target, class, req)

	// If this is a non-external, non-send write authorized by a standing owner grant bound to
	// this exact connection, account, generation, operation, target, and classification,
	// materialize the exact action grant in policy.Store right before atomic outbox execution.
	s.mu.Lock()
	standing := !extInvite && class != ClassOutboundSend && s.hasStandingGrantLocked(conn, spec.Name, target, class)
	s.mu.Unlock()
	if standing {
		if _, err := s.actions.Receipt(req.IntentID); err != nil {
			if err := s.actions.GrantOwner("standing:"+req.IntentID, action); err != nil {
				return WriteResult{}, err
			}
		}
	}

	if extInvite && !s.allowExternalInvite {
		// Verify approval first so callers still see ErrApprovalRequired on missing/tampered approvals,
		// and refuse live external invitation send when external invites are disabled.
		if _, err := s.actions.Receipt(req.IntentID); err != nil {
			dec, digest, propErr := s.actions.Proposal(action)
			if propErr != nil {
				return WriteResult{}, propErr
			}
			if dec != policy.Authorized && !s.actions.HasApproval(digest) {
				return WriteResult{}, policy.ErrApprovalRequired
			}
		}
		return WriteResult{}, ErrSendBlocked
	}

	tok, err := s.resolveToken(callCtx, conn)
	if err != nil {
		return WriteResult{}, err
	}

	var out string
	receipt, err := s.actions.Execute(req.IntentID, action, func(_ string) (string, error) {
		if err := s.verifyUnchanged(conn.ID, conn.AccountID, conn.Generation); err != nil {
			return "", err
		}
		if err := s.actions.VerifyEffect(req.IntentID, action); err != nil {
			return "", err
		}
		res, runErr := s.runner.Run(callCtx, Invocation{
			Spec:         spec,
			ConnectionID: conn.ID,
			AccountID:    conn.AccountID,
			ProfileDir:   s.profileDir(conn.ID, conn.AccountID),
			Args:         args,
			Token:        tok,
		})
		if runErr != nil {
			return "", runErr
		}
		out = res.Stdout
		return summarizeOutcome(res.Stdout), nil
	})
	return WriteResult{
		Receipt:        receipt,
		Classification: class,
		Output:         out,
	}, err
}

// ReconcileOwner resolves an uncertain pending receipt using provider evidence without re-dispatching.
func (s *Service) ReconcileOwner(intentID, outcome string, evidence []byte) (policy.Receipt, error) {
	return s.actions.ReconcileOwner(strings.TrimSpace(intentID), RedactSecrets(outcome), evidence)
}

// Receipt looks up an action receipt by intent ID.
func (s *Service) Receipt(intentID string) (policy.Receipt, error) {
	return s.actions.Receipt(strings.TrimSpace(intentID))
}

// DriveExporterFor returns a documents.DriveExporter scoped to one exact connection, account, and generation.
func (s *Service) DriveExporterFor(connID, accountID string, generation uint64) documents.DriveExporter {
	return &driveExporterAdapter{
		svc:        s,
		connID:     connID,
		accountID:  accountID,
		generation: generation,
	}
}

type driveExporterAdapter struct {
	svc        *Service
	connID     string
	accountID  string
	generation uint64
}

func (a *driveExporterAdapter) ExportFile(ctx context.Context, fileID, exportMIME, destPath string) error {
	_, err := a.svc.ExecuteRead(ctx, ReadRequest{
		ConnectionID: a.connID,
		AccountID:    a.accountID,
		Generation:   a.generation,
		Operation:    "drive.download_file_content",
		Target:       fileID,
		Params: map[string]string{
			"fileId":          fileID,
			"exportMimeType":  exportMIME,
			"destinationPath": destPath,
		},
	})
	return err
}

// ClassifyWrite classifies a write operation and detects external calendar invitations independently of LLM output.
func ClassifyWrite(spec OperationSpec, accountEmail string, params map[string]string) (classification string, externalInvite bool) {
	if spec.Access == AccessSend {
		return ClassOutboundSend, false
	}
	switch spec.Name {
	case "calendar.create_event", "calendar.update_event":
		if hasExternalAttendees(accountEmail, params["attendees"]) {
			return ClassExternalInvitation, true
		}
		return ClassPrivateCalendar, false
	case "gmail.create_draft", "gmail.update_draft":
		return ClassDraft, false
	default:
		return ClassWorkspaceWrite, false
	}
}

func hasExternalAttendees(accountEmail, rawAttendees string) bool {
	raw := strings.TrimSpace(rawAttendees)
	if raw == "" {
		return false
	}
	self := strings.ToLower(strings.TrimSpace(accountEmail))
	var list []string
	if strings.HasPrefix(raw, "[") {
		if err := json.Unmarshal([]byte(raw), &list); err != nil {
			// Fail closed: unparseable attendee list treated as external invitation.
			return true
		}
	} else {
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' || r == '\n' }) {
			if p := strings.TrimSpace(part); p != "" {
				list = append(list, p)
			}
		}
	}
	for _, attendee := range list {
		norm := strings.ToLower(strings.TrimSpace(attendee))
		if norm == "" {
			continue
		}
		if norm != self {
			return true
		}
	}
	return false
}

func defaultStandingClassification(spec OperationSpec) string {
	switch spec.Name {
	case "calendar.create_event", "calendar.update_event":
		return ClassPrivateCalendar
	case "gmail.create_draft", "gmail.update_draft":
		return ClassDraft
	default:
		if spec.Access == AccessRead {
			return ClassRead
		}
		return ClassWorkspaceWrite
	}
}

func buildPolicyAction(conn Connection, spec OperationSpec, target, class string, req WriteRequest) policy.Action {
	payloadStruct := struct {
		Workspace string            `json:"workspace"`
		Operation string            `json:"operation"`
		Target    string            `json:"target"`
		Params    map[string]string `json:"params,omitempty"`
	}{
		Workspace: conn.Workspace,
		Operation: spec.Name,
		Target:    target,
		Params:    req.Params,
	}
	raw, _ := json.Marshal(payloadStruct)
	sum := sha256.Sum256(raw)
	return policy.Action{
		Workspace:      conn.Workspace,
		Revision:       req.Revision,
		Operation:      spec.Name,
		Connection:     connectionKey(conn.ID),
		Account:        conn.AccountID,
		Target:         target,
		Payload:        hex.EncodeToString(sum[:]),
		Classification: class,
		Owner:          "owner",
		Effect:         true,
		Generation:     conn.Generation,
		SourceVersions: maps.Clone(req.SourceVersions),
	}
}

func (s *Service) prepareConnectionCall(ctx context.Context, connID, expectedAcct string, expectedGen uint64, serviceName string, needWrite bool) (Connection, context.Context, func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	conn, ok := s.state.Connections[strings.TrimSpace(connID)]
	if !ok {
		return Connection{}, nil, nil, ErrConnectionNotFound
	}
	if err := checkConnectionActive(conn, expectedAcct, expectedGen); err != nil {
		return Connection{}, nil, nil, err
	}
	if !serviceAllowed(conn.AllowedServices, serviceName) {
		return Connection{}, nil, nil, fmt.Errorf("%w: %s", ErrServiceNotGranted, serviceName)
	}
	if needWrite && !conn.AllowWrites {
		return Connection{}, nil, nil, ErrWritesDisabled
	}
	if !conn.TokenExpiresAt.IsZero() && !conn.TokenExpiresAt.After(s.now()) {
		return Connection{}, nil, nil, ErrTokenExpired
	}
	callCtx, cancel := context.WithCancel(ctx)
	s.nextCallID++
	callID := s.nextCallID
	if s.connCancels[conn.ID] == nil {
		s.connCancels[conn.ID] = map[uint64]context.CancelFunc{}
	}
	s.connCancels[conn.ID][callID] = cancel
	release := func() {
		cancel()
		s.mu.Lock()
		if active := s.connCancels[conn.ID]; active != nil {
			delete(active, callID)
			if len(active) == 0 {
				delete(s.connCancels, conn.ID)
			}
		}
		s.mu.Unlock()
	}
	return conn, callCtx, release, nil
}

func (s *Service) cancelConnectionCallsLocked(connID string) {
	active := s.connCancels[connID]
	delete(s.connCancels, connID)
	for _, cancel := range active {
		cancel()
	}
}

func (s *Service) verifyUnchanged(connID, accountID string, generation uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	conn, ok := s.state.Connections[connID]
	if !ok {
		return ErrConnectionNotFound
	}
	return checkConnectionActive(conn, accountID, generation)
}

func checkConnectionActive(conn Connection, expectedAcct string, expectedGen uint64) error {
	switch conn.Status {
	case StatusRevoked:
		return ErrConnectionRevoked
	case StatusHaltedAccountReplaced:
		return ErrAccountReplaced
	case StatusActive:
	default:
		return ErrConnectionRevoked
	}
	if strings.TrimSpace(expectedAcct) != "" && conn.AccountID != strings.TrimSpace(expectedAcct) {
		return ErrAccountReplaced
	}
	if expectedGen > 0 && conn.Generation != expectedGen {
		return ErrAccountReplaced
	}
	return nil
}

func (s *Service) hasStandingGrantLocked(conn Connection, op, target, class string) bool {
	for _, g := range s.state.Grants {
		if g.Revoked {
			continue
		}
		if g.ConnectionID == conn.ID &&
			g.AccountID == conn.AccountID &&
			g.Generation == conn.Generation &&
			g.Operation == op &&
			g.Target == target &&
			g.Classification == class {
			return true
		}
	}
	return false
}

func (s *Service) resolveToken(ctx context.Context, conn Connection) (TokenMaterial, error) {
	if s.tokenProvider == nil {
		return TokenMaterial{ExpiresAt: conn.TokenExpiresAt}, nil
	}
	tok, err := s.tokenProvider(ctx, conn.ID, conn.AccountID)
	if err != nil {
		return TokenMaterial{}, err
	}
	if !tok.ExpiresAt.IsZero() && !tok.ExpiresAt.After(s.now()) {
		return TokenMaterial{}, ErrTokenExpired
	}
	return tok, nil
}

func (s *Service) accountMutex(accountID string) *sync.Mutex {
	s.accountMu.Lock()
	defer s.accountMu.Unlock()
	mu, ok := s.accountLock[accountID]
	if !ok {
		mu = &sync.Mutex{}
		s.accountLock[accountID] = mu
	}
	return mu
}

func (s *Service) profileDir(connID, accountID string) string {
	return filepath.Join(s.profilesDir, connID, accountID)
}

func connectionKey(connID string) string {
	return "google:" + connID
}

func serviceAllowed(allowed []string, svc string) bool {
	for _, a := range allowed {
		if a == svc {
			return true
		}
	}
	return false
}

var validGoogleServices = map[string]struct{}{
	"gmail":    {},
	"calendar": {},
	"drive":    {},
	"docs":     {},
	"sheets":   {},
	"slides":   {},
}

func normalizeServices(in []string) ([]string, error) {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" {
			continue
		}
		if _, ok := validGoogleServices[s]; !ok {
			return nil, fmt.Errorf("%w: unsupported google service %q", ErrInvalidParameter, raw)
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out, nil
}

func isSafeID(id string) bool {
	if id == "" || len(id) > 96 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return id != "." && id != ".." && !strings.Contains(id, "..")
}

func summarizeOutcome(stdout string) string {
	clean := strings.TrimSpace(RedactSecrets(stdout))
	if len(clean) > 256 {
		clean = clean[:256]
	}
	if clean == "" {
		return "ok"
	}
	return clean
}

func (s *Service) load() error {
	fi, err := os.Lstat(s.storePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 || fi.Size() > connStoreLimit {
		return errors.New("invalid google connection store file")
	}
	f, err := os.OpenFile(s.storePath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, connStoreLimit+1))
	if err != nil {
		return err
	}
	if len(data) > connStoreLimit {
		return errors.New("google connection store exceeds size limit")
	}
	var disk persistedConnections
	if err := json.Unmarshal(data, &disk); err != nil {
		return err
	}
	if disk.Connections == nil {
		disk.Connections = map[string]Connection{}
	}
	if disk.Grants == nil {
		disk.Grants = map[string]StandingGrant{}
	}
	s.state = disk
	return nil
}

func (s *Service) saveLocked() error {
	b, err := json.Marshal(s.state)
	if err != nil {
		return err
	}
	if len(b)+1 > connStoreLimit {
		return errors.New("google connection store full")
	}
	f, err := os.CreateTemp(s.dataDir, ".google-conn-*.tmp")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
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
	if err := os.Rename(name, s.storePath); err != nil {
		return err
	}
	if d, err := os.Open(s.dataDir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
