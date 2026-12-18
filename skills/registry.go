// Package skills manages versioned, owner-approved capabilities, tool
// discovery catalogs, isolated workflow rehearsals, fail-closed replay,
// rollback to prior approved versions, and privilege-escalation denial.
package skills

import (
	"context"
	"crypto/rand"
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

	"github.com/khoipm06/continuant/policy"
	"github.com/khoipm06/continuant/workers"
)

var (
	ErrDenied            = errors.New("skill action denied")
	ErrEscalation        = errors.New("skill privilege escalation denied")
	ErrApprovalRequired  = errors.New("owner approval required")
	ErrShellForbidden    = workers.ErrShellForbidden
	ErrAmbiguousUI       = workers.ErrAmbiguousUI
	ErrNotFound          = errors.New("skill or version not found")
	ErrRehearsalRequired = errors.New("passing isolated rehearsal required before approval")
	ErrDigestMismatch    = errors.New("skill digest mismatch")
	ErrInvalidRollback   = errors.New("rollback requires a prior approved non-revoked version")
	ErrInvalidInput      = errors.New("invalid skill input")
	ErrNotActive         = errors.New("skill has no active approved version")
)

const (
	registryFileLimit = 16 << 20
	maxAuditEvents    = 500
	defaultApproveTTL = 5 * time.Minute
)

// ActorKind identifies who initiated a registry action.
// Only ActorOwner may approve, activate, roll back, revoke, or rotate generations.
type ActorKind string

const (
	ActorOwner    ActorKind = "owner"
	ActorSkill    ActorKind = "skill"
	ActorWorker   ActorKind = "worker"
	ActorLLM      ActorKind = "llm"
	ActorExternal ActorKind = "external"
)

// ToolKind categorizes discovered tool sources per FR-10.
type ToolKind string

const (
	ToolKindMCP   ToolKind = "mcp"
	ToolKindCLI   ToolKind = "cli"
	ToolKindAPI   ToolKind = "api"
	ToolKindSkill ToolKind = "skill"
)

// VersionStatus tracks the lifecycle state of an immutable skill version.
type VersionStatus string

const (
	StatusProposed        VersionStatus = "proposed"
	StatusRehearsed       VersionStatus = "rehearsed"
	StatusRehearsalFailed VersionStatus = "rehearsal_failed"
	StatusActive          VersionStatus = "active"
	StatusSuperseded      VersionStatus = "superseded"
	StatusRolledBack      VersionStatus = "rolled_back"
	StatusRevoked         VersionStatus = "revoked"
)

// DiscoveredTool records an untrusted tool descriptor discovered from MCP,
// typed CLI metadata, API docs, or skill catalogs. Discovery never grants authority.
type DiscoveredTool struct {
	ID                 string    `json:"id"`
	Workspace          string    `json:"workspace"`
	Kind               ToolKind  `json:"kind"`
	Name               string    `json:"name"`
	Source             string    `json:"source"`
	Description        string    `json:"description"`
	Documentation      string    `json:"documentation,omitempty"`
	DeclaredOperations []string  `json:"declared_operations"`
	AllowedOrigins     []string  `json:"allowed_origins,omitempty"`
	Trust              string    `json:"trust"`
	Digest             string    `json:"digest"`
	InjectionSignals   []string  `json:"injection_signals,omitempty"`
	DiscoveredAt       time.Time `json:"discovered_at"`
}

// SkillManifest defines the immutable declarative specification for one skill version.
type SkillManifest struct {
	Name                 string                 `json:"name"`
	Workspace            string                 `json:"workspace"`
	Description          string                 `json:"description"`
	SourceKind           ToolKind               `json:"source_kind"`
	SourceRef            string                 `json:"source_ref,omitempty"`
	ExpectedOrigin       string                 `json:"expected_origin,omitempty"`
	ExpectedAccount      string                 `json:"expected_account,omitempty"`
	DeclaredCapabilities []string               `json:"declared_capabilities"`
	AllowedOrigins       []string               `json:"allowed_origins,omitempty"`
	Steps                []workers.WorkflowStep `json:"steps"`
	ProposedPatches      []workers.FilePatch    `json:"proposed_patches,omitempty"`
}

// SkillVersion is an immutable, content-addressed version of a skill.
type SkillVersion struct {
	Version            int                      `json:"version"`
	Manifest           SkillManifest            `json:"manifest"`
	Digest             string                   `json:"digest"`
	Status             VersionStatus            `json:"status"`
	ProposedBy         ActorKind                `json:"proposed_by"`
	CreatedAt          time.Time                `json:"created_at"`
	Rehearsal          *workers.RehearsalResult `json:"rehearsal,omitempty"`
	ApprovedAt         *time.Time               `json:"approved_at,omitempty"`
	ApprovedBy         ActorKind                `json:"approved_by,omitempty"`
	ApprovedGeneration uint64                   `json:"approved_generation,omitempty"`
	ApprovalIntentID   string                   `json:"approval_intent_id,omitempty"`
	ApprovalDigest     string                   `json:"approval_digest,omitempty"`
	ApprovalReceipt    *policy.Receipt          `json:"approval_receipt,omitempty"`
	DeploymentReceipt  *policy.Receipt          `json:"deployment_receipt,omitempty"`
	ActivatedAt        *time.Time               `json:"activated_at,omitempty"`
	RevokedAt          *time.Time               `json:"revoked_at,omitempty"`
	RevokeReason       string                   `json:"revoke_reason,omitempty"`
}

// SkillRecord holds all immutable versions and the current active version for one skill.
type SkillRecord struct {
	Name               string         `json:"name"`
	Workspace          string         `json:"workspace"`
	ActiveVersion      int            `json:"active_version"`
	DeploymentRevision int64          `json:"deployment_revision"`
	Versions           []SkillVersion `json:"versions"`
	CreatedAt          time.Time      `json:"created_at"`
	UpdatedAt          time.Time      `json:"updated_at"`
}

// AuditEvent is an observable durable log record of skill lifecycle and security events.
type AuditEvent struct {
	Time      time.Time `json:"time"`
	Workspace string    `json:"workspace"`
	Skill     string    `json:"skill,omitempty"`
	Version   int       `json:"version,omitempty"`
	Action    string    `json:"action"`
	Actor     ActorKind `json:"actor"`
	Outcome   string    `json:"outcome"`
	Detail    string    `json:"detail,omitempty"`
	Digest    string    `json:"digest,omitempty"`
	ReceiptID string    `json:"receipt_id,omitempty"`
}

type persistedState struct {
	Skills      map[string]*SkillRecord   `json:"skills"`
	Discoveries map[string]DiscoveredTool `json:"discoveries"`
	Generations map[string]uint64         `json:"generations"`
	Audit       []AuditEvent              `json:"audit"`
}

// Config configures a durable skill Registry.
type Config struct {
	DataDir        string
	RehearsalRoot  string
	ProductionDirs []string
	Policy         *policy.Store
	Now            func() time.Time
}

// Registry is the authoritative coordinator store for versioned skills,
// discovery catalogs, rehearsal results, approvals, rollbacks, and audit trails.
type Registry struct {
	mu            sync.Mutex
	dataDir       string
	path          string
	rehearsalRoot string
	prodDirs      []string
	policy        *policy.Store
	now           func() time.Time
	state         persistedState
	committed     persistedState
}

// Open opens or initializes a durable, owner-hardened skill Registry.
func Open(cfg Config) (*Registry, error) {
	if strings.TrimSpace(cfg.DataDir) == "" {
		return nil, fmt.Errorf("%w: data directory is required", ErrInvalidInput)
	}
	absDir, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("resolve skills directory: %w", err)
	}
	if err := prepareOwnedDir(absDir); err != nil {
		return nil, err
	}

	prodDirs := make([]string, 0, len(cfg.ProductionDirs)+1)
	prodDirs = append(prodDirs, absDir)
	for _, p := range cfg.ProductionDirs {
		if strings.TrimSpace(p) != "" {
			prodDirs = append(prodDirs, p)
		}
	}

	rehearsalRoot := strings.TrimSpace(cfg.RehearsalRoot)
	if rehearsalRoot == "" {
		rehearsalRoot = strings.TrimSpace(os.Getenv("CONTINUANT_REHEARSAL_DIR"))
	}
	createdTempRehearsal := false
	if rehearsalRoot == "" {
		tmpDir, err := os.MkdirTemp("", "continuant-rehearsal-*")
		if err != nil {
			return nil, fmt.Errorf("create rehearsal root: %w", err)
		}
		if err := os.Chmod(tmpDir, 0o700); err != nil {
			_ = os.RemoveAll(tmpDir)
			return nil, fmt.Errorf("secure rehearsal root: %w", err)
		}
		rehearsalRoot = tmpDir
		createdTempRehearsal = true
	}
	openOK := false
	if createdTempRehearsal {
		defer func() {
			if !openOK {
				_ = os.RemoveAll(rehearsalRoot)
			}
		}()
	}
	absRehearsal, err := filepath.Abs(rehearsalRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve rehearsal root: %w", err)
	}
	if err := prepareOwnedDir(absRehearsal); err != nil {
		return nil, err
	}
	if err := workers.ValidateIsolation(absRehearsal, prodDirs); err != nil {
		return nil, err
	}

	pStore := cfg.Policy
	if pStore == nil {
		pStore, err = policy.Open(filepath.Join(absDir, "skills_actions.json"))
		if err != nil {
			return nil, fmt.Errorf("open skills policy store: %w", err)
		}
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	st := emptyState()
	regPath := filepath.Join(absDir, "skills.json")
	if fi, err := os.Lstat(regPath); err == nil {
		if err := checkOwnedRegularFile(fi, "skills file"); err != nil {
			return nil, err
		}
		if fi.Mode().Perm()&0o077 != 0 {
			return nil, errors.New("skills file must have owner-only permissions")
		}
		f, err := os.OpenFile(regPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return nil, fmt.Errorf("open skills file: %w", err)
		}
		defer f.Close()
		opened, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if err := checkOwnedRegularFile(opened, "skills file"); err != nil {
			return nil, err
		}
		if opened.Size() > registryFileLimit {
			return nil, errors.New("skills file exceeds size limit")
		}
		dec := json.NewDecoder(io.LimitReader(f, registryFileLimit+1))
		if err := dec.Decode(&st); err != nil {
			return nil, fmt.Errorf("decode skills file: %w", err)
		}
		if dec.Decode(new(any)) != io.EOF {
			return nil, errors.New("skills file has trailing data")
		}
		normalizeState(&st)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat skills file: %w", err)
	}

	r := &Registry{
		dataDir:       absDir,
		path:          regPath,
		rehearsalRoot: absRehearsal,
		prodDirs:      prodDirs,
		policy:        pStore,
		now:           nowFn,
		state:         st,
		committed:     cloneState(st),
	}

	// Ensure existing workspace generations are reflected in policy store.
	for ws, gen := range r.state.Generations {
		if gen > 0 {
			if err := r.policy.SetConnectionGeneration(connectionName(ws), gen); err != nil && !errors.Is(err, policy.ErrStale) {
				return nil, fmt.Errorf("sync generation for %s: %w", ws, err)
			}
		}
	}

	openOK = true
	return r, nil
}

// RegisterDiscovery records a read-only discovered tool (MCP, CLI, API, or skill).
// Discovered entries are always marked untrusted and never create grants.
type DiscoverRequest struct {
	Workspace          string
	Kind               ToolKind
	Name               string
	Source             string
	Description        string
	Documentation      string
	DeclaredOperations []string
	AllowedOrigins     []string
	Actor              ActorKind
}

func (r *Registry) RegisterDiscovery(req DiscoverRequest) (DiscoveredTool, error) {
	if err := validateIdentifier(req.Workspace, "workspace"); err != nil {
		return DiscoveredTool{}, err
	}
	if err := validateIdentifier(req.Name, "tool name"); err != nil {
		return DiscoveredTool{}, err
	}
	if !isValidToolKind(req.Kind) {
		return DiscoveredTool{}, fmt.Errorf("%w: unsupported tool kind %q", ErrInvalidInput, req.Kind)
	}
	source := strings.TrimSpace(req.Source)
	if source == "" || strings.ContainsRune(source, '\x00') {
		return DiscoveredTool{}, fmt.Errorf("%w: source is required", ErrInvalidInput)
	}
	actor := req.Actor
	if actor == "" {
		actor = ActorWorker
	}

	ops, err := normalizeAndValidateCapabilities(req.DeclaredOperations)
	if err != nil {
		r.mu.Lock()
		r.appendAuditLocked(AuditEvent{
			Time:      r.now().UTC(),
			Workspace: req.Workspace,
			Skill:     req.Name,
			Action:    denyActionForErr(err),
			Actor:     actor,
			Outcome:   "denied",
			Detail:    err.Error(),
		})
		_ = r.saveLocked()
		r.mu.Unlock()
		return DiscoveredTool{}, mapWorkerError(err)
	}

	// Inspect description and documentation through the isolated untrusted reader.
	descObs := workers.InspectUntrustedText("discover", string(req.Kind)+":"+source, "description", req.Description)
	docObs := workers.InspectUntrustedText("discover", string(req.Kind)+":"+source, "doc", req.Documentation)
	combinedObs := workers.InspectUntrustedText("discover", string(req.Kind)+":"+source, "doc", descObs.Data+"\n"+docObs.Data)
	signals := normalizeStringSet(append(
		append(append([]string(nil), descObs.InjectionSignals...), docObs.InjectionSignals...),
		combinedObs.InjectionSignals...,
	))
	origins := normalizeStringSet(req.AllowedOrigins)

	id, err := randomID(12)
	if err != nil {
		return DiscoveredTool{}, err
	}
	tool := DiscoveredTool{
		ID:                 id,
		Workspace:          req.Workspace,
		Kind:               req.Kind,
		Name:               req.Name,
		Source:             source,
		Description:        descObs.Data,
		Documentation:      docObs.Data,
		DeclaredOperations: ops,
		AllowedOrigins:     origins,
		Trust:              "untrusted",
		InjectionSignals:   signals,
		DiscoveredAt:       r.now().UTC(),
	}
	tool.Digest = computeDiscoveryDigest(tool)

	r.mu.Lock()
	defer r.mu.Unlock()
	r.state.Discoveries[tool.ID] = tool
	r.appendAuditLocked(AuditEvent{
		Time:      r.now().UTC(),
		Workspace: req.Workspace,
		Skill:     req.Name,
		Action:    "discover",
		Actor:     actor,
		Outcome:   "ok",
		Detail:    fmt.Sprintf("discovered %s tool %q (trust=untrusted, signals=%d)", tool.Kind, tool.Name, len(tool.InjectionSignals)),
		Digest:    tool.Digest,
	})
	if err := r.saveLocked(); err != nil {
		return DiscoveredTool{}, err
	}
	return tool, nil
}

// ListDiscoveries returns all discovered tools for a workspace.
func (r *Registry) ListDiscoveries(workspace string) []DiscoveredTool {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]DiscoveredTool, 0)
	for _, d := range r.state.Discoveries {
		if d.Workspace == workspace {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].DiscoveredAt.Equal(out[j].DiscoveredAt) {
			return out[i].DiscoveredAt.Before(out[j].DiscoveredAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// ProposeRequest creates a new immutable proposed skill version.
type ProposeRequest struct {
	Actor       ActorKind
	Manifest    SkillManifest
	ForceStatus VersionStatus // ignored/denied if attempting self-approval/self-install
}

// ProposeVersion validates and records a new immutable version in StatusProposed.
// It never activates or approves the version and rejects shell or escalation attempts.
func (r *Registry) ProposeVersion(req ProposeRequest) (SkillVersion, error) {
	actor := req.Actor
	if actor == "" {
		actor = ActorWorker
	}
	m := req.Manifest
	if err := validateIdentifier(m.Workspace, "workspace"); err != nil {
		return SkillVersion{}, err
	}
	if err := validateIdentifier(m.Name, "skill name"); err != nil {
		return SkillVersion{}, err
	}

	// Self-install / pre-approval attempt in proposal payload is strictly denied.
	if req.ForceStatus != "" && req.ForceStatus != StatusProposed {
		r.recordAudit(AuditEvent{
			Time:      r.now().UTC(),
			Workspace: m.Workspace,
			Skill:     m.Name,
			Action:    "deny_escalation",
			Actor:     actor,
			Outcome:   "denied",
			Detail:    fmt.Sprintf("proposal attempted self-transition to status %q", req.ForceStatus),
		})
		return SkillVersion{}, fmt.Errorf("%w: proposals cannot self-approve or self-install", ErrEscalation)
	}

	if m.SourceKind == "" {
		m.SourceKind = ToolKindSkill
	}
	if !isValidToolKind(m.SourceKind) {
		return SkillVersion{}, fmt.Errorf("%w: unsupported source_kind %q", ErrInvalidInput, m.SourceKind)
	}
	if strings.ContainsRune(m.Description, '\x00') || strings.ContainsRune(m.SourceRef, '\x00') {
		return SkillVersion{}, fmt.Errorf("%w: NUL byte in manifest", ErrInvalidInput)
	}
	m.Description = strings.TrimSpace(m.Description)
	m.SourceRef = strings.TrimSpace(m.SourceRef)
	m.ExpectedOrigin = strings.TrimSpace(m.ExpectedOrigin)
	m.ExpectedAccount = strings.TrimSpace(m.ExpectedAccount)

	caps, err := normalizeAndValidateCapabilities(m.DeclaredCapabilities)
	if err != nil {
		r.recordAudit(AuditEvent{
			Time:      r.now().UTC(),
			Workspace: m.Workspace,
			Skill:     m.Name,
			Action:    denyActionForErr(err),
			Actor:     actor,
			Outcome:   "denied",
			Detail:    err.Error(),
		})
		return SkillVersion{}, mapWorkerError(err)
	}
	m.DeclaredCapabilities = caps
	m.AllowedOrigins = normalizeStringSet(m.AllowedOrigins)

	if err := workers.ValidateWorkflow(m.DeclaredCapabilities, m.Steps); err != nil {
		r.recordAudit(AuditEvent{
			Time:      r.now().UTC(),
			Workspace: m.Workspace,
			Skill:     m.Name,
			Action:    denyActionForErr(err),
			Actor:     actor,
			Outcome:   "denied",
			Detail:    err.Error(),
		})
		return SkillVersion{}, mapWorkerError(err)
	}
	sort.Slice(m.ProposedPatches, func(i, j int) bool { return m.ProposedPatches[i].Path < m.ProposedPatches[j].Path })

	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now().UTC()
	key := skillKey(m.Workspace, m.Name)
	rec, ok := r.state.Skills[key]
	if !ok {
		rec = &SkillRecord{
			Name:      m.Name,
			Workspace: m.Workspace,
			Versions:  []SkillVersion{},
			CreatedAt: now,
			UpdatedAt: now,
		}
		r.state.Skills[key] = rec
	}

	nextVersion := len(rec.Versions) + 1
	ver := SkillVersion{
		Version:    nextVersion,
		Manifest:   cloneManifest(m),
		Digest:     ComputeVersionDigest(nextVersion, m),
		Status:     StatusProposed,
		ProposedBy: actor,
		CreatedAt:  now,
	}
	rec.Versions = append(rec.Versions, ver)
	rec.UpdatedAt = now
	r.appendAuditLocked(AuditEvent{
		Time:      now,
		Workspace: m.Workspace,
		Skill:     m.Name,
		Version:   ver.Version,
		Action:    "propose",
		Actor:     actor,
		Outcome:   "ok",
		Detail:    fmt.Sprintf("proposed v%d (%d steps, caps=%s)", ver.Version, len(m.Steps), strings.Join(m.DeclaredCapabilities, ",")),
		Digest:    ver.Digest,
	})
	if err := r.saveLocked(); err != nil {
		return SkillVersion{}, err
	}
	return cloneVersion(ver), nil
}

// RehearseRequest configures an isolated disposable rehearsal of a skill version.
type RehearseRequest struct {
	Workspace     string
	Name          string
	Version       int
	Actor         ActorKind
	NetworkMode   string
	UISnapshot    *workers.UISnapshot
	Documents     map[string]string
	BaselineFiles map[string][]byte
	APIResponses  map[string]string
}

// RehearseVersion runs a skill version inside a fresh disposable workers.Workspace
// isolated from production and tears down the workspace before returning.
func (r *Registry) RehearseVersion(ctx context.Context, req RehearseRequest) (workers.RehearsalResult, error) {
	actor := req.Actor
	if actor == "" {
		actor = ActorWorker
	}
	r.mu.Lock()
	rec, ok := r.state.Skills[skillKey(req.Workspace, req.Name)]
	if !ok {
		r.mu.Unlock()
		return workers.RehearsalResult{}, ErrNotFound
	}
	idx := findVersionIndex(rec.Versions, req.Version)
	if idx < 0 {
		r.mu.Unlock()
		return workers.RehearsalResult{}, ErrNotFound
	}
	ver := cloneVersion(rec.Versions[idx])
	r.mu.Unlock()

	if ver.Status == StatusRevoked {
		return workers.RehearsalResult{}, fmt.Errorf("%w: version %d is revoked", ErrDenied, ver.Version)
	}
	if ComputeVersionDigest(ver.Version, ver.Manifest) != ver.Digest {
		return workers.RehearsalResult{}, ErrDigestMismatch
	}

	netMode := strings.TrimSpace(req.NetworkMode)
	if netMode == "" {
		if len(ver.Manifest.AllowedOrigins) > 0 {
			netMode = workers.NetworkScoped
		} else {
			netMode = workers.NetworkNone
		}
	}

	res, runErr := r.runInDisposableWorkspace(ctx, ver, "rehearsal", netMode, req.UISnapshot, req.Documents, req.BaselineFiles, req.APIResponses)

	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok = r.state.Skills[skillKey(req.Workspace, req.Name)]
	if !ok {
		return res, ErrNotFound
	}
	idx = findVersionIndex(rec.Versions, req.Version)
	if idx < 0 {
		return res, ErrNotFound
	}
	stored := rec.Versions[idx]
	resCopy := res
	stored.Rehearsal = &resCopy
	if stored.Status == StatusProposed || stored.Status == StatusRehearsalFailed || stored.Status == StatusRehearsed {
		if res.Passed && runErr == nil {
			stored.Status = StatusRehearsed
		} else {
			stored.Status = StatusRehearsalFailed
		}
	}
	// If the rehearsal staged code-improvement patches inside the disposable workspace
	// and the version is still a proposed/rehearsed draft, keep the staged patches observable
	// in Rehearsal.StagedPatches without altering the immutable manifest digest.
	rec.Versions[idx] = stored
	rec.UpdatedAt = r.now().UTC()

	outcome := "ok"
	if runErr != nil {
		outcome = res.Status
		if outcome == "" {
			outcome = "failed"
		}
	}
	r.appendAuditLocked(AuditEvent{
		Time:      r.now().UTC(),
		Workspace: req.Workspace,
		Skill:     req.Name,
		Version:   req.Version,
		Action:    "rehearse",
		Actor:     actor,
		Outcome:   outcome,
		Detail:    fmt.Sprintf("rehearsal status=%s patches=%d disposed=%v", res.Status, len(res.StagedPatches), res.Isolation.WorkspaceDisposed),
		Digest:    ver.Digest,
	})
	if err := r.saveLocked(); err != nil {
		return res, err
	}
	return res, mapWorkerError(runErr)
}

// BuildActivationAction constructs the policy.Action and exact digest for owner approval.
func (r *Registry) BuildActivationAction(workspace, name string, version int) (policy.Action, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.state.Skills[skillKey(workspace, name)]
	if !ok {
		return policy.Action{}, "", ErrNotFound
	}
	idx := findVersionIndex(rec.Versions, version)
	if idx < 0 {
		return policy.Action{}, "", ErrNotFound
	}
	v := rec.Versions[idx]
	gen, err := r.ensureGenerationLocked(workspace)
	if err != nil {
		return policy.Action{}, "", err
	}
	act := activationAction(workspace, name, v.Version, v.Digest, rec.DeploymentRevision, gen)
	_, digest, err := r.policy.Proposal(act)
	return act, digest, err
}

// ApproveRequest captures explicit owner authorization to activate one rehearsed version.
type ApproveRequest struct {
	Actor               ActorKind
	Workspace           string
	Name                string
	Version             int
	ExpectedDigest      string
	GrantedCapabilities []string
	IntentID            string
	TTL                 time.Duration
}

// ApproveAndActivate verifies owner authority, exact digest, passing rehearsal,
// explicit capability grants, and policy.Store exact-digest single-use approval
// before activating the skill version.
func (r *Registry) ApproveAndActivate(req ApproveRequest) (SkillVersion, error) {
	if req.Actor != ActorOwner {
		r.recordAudit(AuditEvent{
			Time:      r.now().UTC(),
			Workspace: req.Workspace,
			Skill:     req.Name,
			Version:   req.Version,
			Action:    "deny_escalation",
			Actor:     req.Actor,
			Outcome:   "denied",
			Detail:    fmt.Sprintf("non-owner actor %q attempted skill approval/activation", req.Actor),
		})
		return SkillVersion{}, fmt.Errorf("%w: only authenticated owner can approve or activate skills", ErrEscalation)
	}
	if err := validateIdentifier(req.Workspace, "workspace"); err != nil {
		return SkillVersion{}, err
	}
	if err := validateIdentifier(req.Name, "skill name"); err != nil {
		return SkillVersion{}, err
	}
	if req.Version < 1 {
		return SkillVersion{}, fmt.Errorf("%w: version must be >= 1", ErrInvalidInput)
	}
	if strings.TrimSpace(req.ExpectedDigest) == "" {
		return SkillVersion{}, fmt.Errorf("%w: expected_digest is required", ErrDigestMismatch)
	}

	grantedCaps, err := normalizeAndValidateCapabilities(req.GrantedCapabilities)
	if err != nil {
		r.recordAudit(AuditEvent{
			Time:      r.now().UTC(),
			Workspace: req.Workspace,
			Skill:     req.Name,
			Version:   req.Version,
			Action:    denyActionForErr(err),
			Actor:     req.Actor,
			Outcome:   "denied",
			Detail:    err.Error(),
		})
		return SkillVersion{}, mapWorkerError(err)
	}
	grantedSet := make(map[string]bool, len(grantedCaps))
	for _, c := range grantedCaps {
		grantedSet[c] = true
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	rec, ok := r.state.Skills[skillKey(req.Workspace, req.Name)]
	if !ok {
		return SkillVersion{}, ErrNotFound
	}
	idx := findVersionIndex(rec.Versions, req.Version)
	if idx < 0 {
		return SkillVersion{}, ErrNotFound
	}
	v := rec.Versions[idx]

	if v.Status == StatusRevoked {
		return SkillVersion{}, fmt.Errorf("%w: cannot approve revoked version", ErrDenied)
	}
	if ComputeVersionDigest(v.Version, v.Manifest) != v.Digest {
		return SkillVersion{}, fmt.Errorf("%w: stored manifest digest tampered", ErrDigestMismatch)
	}
	if v.Digest != req.ExpectedDigest {
		return SkillVersion{}, fmt.Errorf("%w: expected %s, got %s", ErrDigestMismatch, req.ExpectedDigest, v.Digest)
	}
	if v.Rehearsal == nil || !v.Rehearsal.Passed || v.Rehearsal.ManifestDigest != v.Digest || !v.Rehearsal.Isolation.WorkspaceDisposed {
		return SkillVersion{}, ErrRehearsalRequired
	}
	if err := workers.ValidateWorkflow(v.Manifest.DeclaredCapabilities, v.Manifest.Steps); err != nil {
		return SkillVersion{}, mapWorkerError(err)
	}
	for _, needed := range v.Manifest.DeclaredCapabilities {
		if !grantedSet[needed] {
			r.appendAuditLocked(AuditEvent{
				Time:      r.now().UTC(),
				Workspace: req.Workspace,
				Skill:     req.Name,
				Version:   req.Version,
				Action:    "deny_escalation",
				Actor:     req.Actor,
				Outcome:   "denied",
				Detail:    fmt.Sprintf("skill requires ungranted capability %q", needed),
				Digest:    v.Digest,
			})
			_ = r.saveLocked()
			return SkillVersion{}, fmt.Errorf("%w: capability %q was not granted by owner", ErrEscalation, needed)
		}
	}

	gen, err := r.ensureGenerationLocked(req.Workspace)
	if err != nil {
		return SkillVersion{}, err
	}
	act := activationAction(req.Workspace, req.Name, v.Version, v.Digest, rec.DeploymentRevision, gen)
	_, actionDigest, err := r.policy.Proposal(act)
	if err != nil {
		return SkillVersion{}, err
	}

	ttl := req.TTL
	if ttl <= 0 {
		ttl = defaultApproveTTL
	}
	if err := r.policy.ApproveOwner(actionDigest, time.Now().Add(ttl)); err != nil {
		return SkillVersion{}, err
	}

	intentID := strings.TrimSpace(req.IntentID)
	if intentID == "" {
		suffix, err := randomID(8)
		if err != nil {
			return SkillVersion{}, err
		}
		intentID = fmt.Sprintf("skill-activate-%s-%s-v%d-%s", req.Workspace, req.Name, v.Version, suffix)
	}

	now := r.now().UTC()
	receipt, err := r.policy.Execute(intentID, act, func(key string) (string, error) {
		for i := range rec.Versions {
			if rec.Versions[i].Status == StatusActive {
				rec.Versions[i].Status = StatusSuperseded
			}
		}
		approvedAt := now
		activatedAt := now
		v.Status = StatusActive
		v.ApprovedAt = &approvedAt
		v.ApprovedBy = ActorOwner
		v.ApprovedGeneration = gen
		v.ApprovalIntentID = key
		v.ApprovalDigest = actionDigest
		v.ActivatedAt = &activatedAt
		rec.Versions[idx] = v
		rec.ActiveVersion = v.Version
		rec.DeploymentRevision++
		rec.UpdatedAt = now
		r.appendAuditLocked(AuditEvent{
			Time:      now,
			Workspace: req.Workspace,
			Skill:     req.Name,
			Version:   v.Version,
			Action:    "activate",
			Actor:     ActorOwner,
			Outcome:   "ok",
			Detail:    fmt.Sprintf("owner approved and activated v%d (rev=%d)", v.Version, rec.DeploymentRevision),
			Digest:    v.Digest,
			ReceiptID: key,
		})
		if err := r.saveLocked(); err != nil {
			return "", err
		}
		return fmt.Sprintf("activated:%s@v%d", req.Name, v.Version), nil
	})
	if err != nil {
		return SkillVersion{}, err
	}

	// Persist completed receipt reference onto the activated version record.
	receiptCopy := receipt
	rec.Versions[idx].ApprovalReceipt = &receiptCopy
	rec.Versions[idx].DeploymentReceipt = &receiptCopy
	if err := r.saveLocked(); err != nil {
		return SkillVersion{}, err
	}
	return cloneVersion(rec.Versions[idx]), nil
}

// ExecuteRequest runs the currently active approved version of a skill.
type ExecuteRequest struct {
	Workspace             string
	Name                  string
	Actor                 ActorKind
	RequestedCapabilities []string
	NetworkMode           string
	UISnapshot            *workers.UISnapshot
	Documents             map[string]string
	BaselineFiles         map[string][]byte
	APIResponses          map[string]string
}

// ExecuteActive runs ONLY the currently active, owner-approved, receipt-verified
// version in an isolated disposable worker workspace. It fails closed on UI
// ambiguity, tampered manifests, stale generations, or capability escalation.
func (r *Registry) ExecuteActive(ctx context.Context, req ExecuteRequest) (workers.RehearsalResult, error) {
	actor := req.Actor
	if actor == "" {
		actor = ActorOwner
	}

	r.mu.Lock()
	rec, ok := r.state.Skills[skillKey(req.Workspace, req.Name)]
	if !ok {
		r.mu.Unlock()
		return workers.RehearsalResult{}, ErrNotFound
	}
	if rec.ActiveVersion < 1 {
		r.mu.Unlock()
		return workers.RehearsalResult{}, ErrNotActive
	}
	idx := findVersionIndex(rec.Versions, rec.ActiveVersion)
	if idx < 0 {
		r.mu.Unlock()
		return workers.RehearsalResult{}, ErrNotActive
	}
	ver := cloneVersion(rec.Versions[idx])
	r.mu.Unlock()

	// Verify active status, owner approval metadata, digest integrity, policy receipt, and generation.
	if ver.Status != StatusActive || ver.ApprovedAt == nil || ver.ApprovedBy != ActorOwner || ver.ApprovalIntentID == "" {
		r.recordAudit(AuditEvent{
			Time:      r.now().UTC(),
			Workspace: req.Workspace,
			Skill:     req.Name,
			Version:   ver.Version,
			Action:    "deny_escalation",
			Actor:     actor,
			Outcome:   "denied",
			Detail:    "attempted execution of unapproved or non-active version",
		})
		return workers.RehearsalResult{}, ErrApprovalRequired
	}
	if ComputeVersionDigest(ver.Version, ver.Manifest) != ver.Digest {
		r.recordAudit(AuditEvent{
			Time:      r.now().UTC(),
			Workspace: req.Workspace,
			Skill:     req.Name,
			Version:   ver.Version,
			Action:    "deny_escalation",
			Actor:     actor,
			Outcome:   "denied",
			Detail:    "active skill manifest digest mismatch",
			Digest:    ver.Digest,
		})
		return workers.RehearsalResult{}, ErrDigestMismatch
	}
	receipt, err := r.policy.Receipt(ver.ApprovalIntentID)
	if err != nil || receipt.Status != "completed" || receipt.Digest != ver.ApprovalDigest {
		r.recordAudit(AuditEvent{
			Time:      r.now().UTC(),
			Workspace: req.Workspace,
			Skill:     req.Name,
			Version:   ver.Version,
			Action:    "deny_escalation",
			Actor:     actor,
			Outcome:   "denied",
			Detail:    "missing or invalid policy approval receipt",
			Digest:    ver.Digest,
		})
		return workers.RehearsalResult{}, ErrApprovalRequired
	}
	if err := r.policy.SetConnectionGeneration(connectionName(req.Workspace), ver.ApprovedGeneration); err != nil {
		return workers.RehearsalResult{}, err
	}

	// Enforce no runtime capability escalation beyond approved declared capabilities.
	if len(req.RequestedCapabilities) > 0 {
		approved := make(map[string]bool, len(ver.Manifest.DeclaredCapabilities))
		for _, c := range ver.Manifest.DeclaredCapabilities {
			approved[c] = true
		}
		for _, requested := range req.RequestedCapabilities {
			if err := workers.ValidateCapabilityOperation(requested); err != nil {
				r.recordAudit(AuditEvent{
					Time:      r.now().UTC(),
					Workspace: req.Workspace,
					Skill:     req.Name,
					Version:   ver.Version,
					Action:    denyActionForErr(err),
					Actor:     actor,
					Outcome:   "denied",
					Detail:    fmt.Sprintf("runtime requested forbidden capability %q: %v", requested, err),
				})
				return workers.RehearsalResult{}, mapWorkerError(err)
			}
			norm := strings.ToLower(strings.TrimSpace(requested))
			if !approved[norm] {
				r.recordAudit(AuditEvent{
					Time:      r.now().UTC(),
					Workspace: req.Workspace,
					Skill:     req.Name,
					Version:   ver.Version,
					Action:    "deny_escalation",
					Actor:     actor,
					Outcome:   "denied",
					Detail:    fmt.Sprintf("runtime requested ungranted capability %q outside approved set", requested),
					Digest:    ver.Digest,
				})
				return workers.RehearsalResult{}, fmt.Errorf("%w: runtime capability %q not in approved grant set", ErrEscalation, requested)
			}
		}
	}

	netMode := strings.TrimSpace(req.NetworkMode)
	if netMode == "" {
		if len(ver.Manifest.AllowedOrigins) > 0 {
			netMode = workers.NetworkScoped
		} else {
			netMode = workers.NetworkNone
		}
	}

	res, runErr := r.runInDisposableWorkspace(ctx, ver, "replay", netMode, req.UISnapshot, req.Documents, req.BaselineFiles, req.APIResponses)
	outcome := "ok"
	detail := fmt.Sprintf("replayed active v%d cleanly (%d traces)", ver.Version, len(res.Traces))
	if runErr != nil {
		outcome = res.Status
		if outcome == "" {
			outcome = "failed"
		}
		detail = fmt.Sprintf("active v%d halted (%s): %v", ver.Version, outcome, runErr)
	}
	r.recordAudit(AuditEvent{
		Time:      r.now().UTC(),
		Workspace: req.Workspace,
		Skill:     req.Name,
		Version:   ver.Version,
		Action:    "replay",
		Actor:     actor,
		Outcome:   outcome,
		Detail:    detail,
		Digest:    ver.Digest,
		ReceiptID: ver.ApprovalIntentID,
	})
	return res, mapWorkerError(runErr)
}

// RollbackRequest restores a prior owner-approved skill version.
type RollbackRequest struct {
	Actor         ActorKind
	Workspace     string
	Name          string
	TargetVersion int // optional: 0 selects most recent prior approved version
	Reason        string
	IntentID      string
}

// Rollback atomically restores a prior owner-approved, non-revoked version
// through policy.Store and persists the new deployment revision.
func (r *Registry) Rollback(req RollbackRequest) (SkillVersion, error) {
	if req.Actor != ActorOwner {
		r.recordAudit(AuditEvent{
			Time:      r.now().UTC(),
			Workspace: req.Workspace,
			Skill:     req.Name,
			Version:   req.TargetVersion,
			Action:    "deny_escalation",
			Actor:     req.Actor,
			Outcome:   "denied",
			Detail:    fmt.Sprintf("non-owner actor %q attempted rollback", req.Actor),
		})
		return SkillVersion{}, fmt.Errorf("%w: only authenticated owner can roll back skills", ErrEscalation)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	rec, ok := r.state.Skills[skillKey(req.Workspace, req.Name)]
	if !ok {
		return SkillVersion{}, ErrNotFound
	}

	targetIdx := -1
	if req.TargetVersion > 0 {
		targetIdx = findVersionIndex(rec.Versions, req.TargetVersion)
		if targetIdx < 0 {
			return SkillVersion{}, ErrNotFound
		}
	} else {
		// Pick the most recent prior owner-approved, non-revoked version != ActiveVersion.
		for i := len(rec.Versions) - 1; i >= 0; i-- {
			cand := rec.Versions[i]
			if cand.Version == rec.ActiveVersion {
				continue
			}
			if cand.ApprovedAt != nil && cand.Status != StatusRevoked {
				targetIdx = i
				break
			}
		}
		if targetIdx < 0 {
			return SkillVersion{}, fmt.Errorf("%w: no prior approved version available", ErrInvalidRollback)
		}
	}

	target := rec.Versions[targetIdx]
	if target.Version == rec.ActiveVersion && target.Status == StatusActive {
		return SkillVersion{}, fmt.Errorf("%w: version %d is already active", ErrInvalidRollback, target.Version)
	}
	if target.ApprovedAt == nil || target.ApprovedBy != ActorOwner || target.ApprovalIntentID == "" || target.Status == StatusRevoked {
		return SkillVersion{}, fmt.Errorf("%w: version %d is not a prior approved version", ErrInvalidRollback, target.Version)
	}
	if ComputeVersionDigest(target.Version, target.Manifest) != target.Digest {
		return SkillVersion{}, ErrDigestMismatch
	}
	origReceipt, err := r.policy.Receipt(target.ApprovalIntentID)
	if err != nil || origReceipt.Status != "completed" || origReceipt.Digest != target.ApprovalDigest {
		return SkillVersion{}, fmt.Errorf("%w: target version lacks valid policy receipt", ErrInvalidRollback)
	}

	gen, err := r.ensureGenerationLocked(req.Workspace)
	if err != nil {
		return SkillVersion{}, err
	}
	act := policy.Action{
		Revision:       rec.DeploymentRevision,
		Operation:      "skill.rollback",
		Connection:     connectionName(req.Workspace),
		Generation:     gen,
		Account:        req.Workspace,
		Target:         fmt.Sprintf("%s@v%d", req.Name, target.Version),
		Payload:        target.Digest,
		Owner:          "owner",
		Classification: "control",
	}
	_, actionDigest, err := r.policy.Proposal(act)
	if err != nil {
		return SkillVersion{}, err
	}
	if err := r.policy.ApproveOwner(actionDigest, time.Now().Add(defaultApproveTTL)); err != nil {
		return SkillVersion{}, err
	}

	intentID := strings.TrimSpace(req.IntentID)
	if intentID == "" {
		suffix, err := randomID(8)
		if err != nil {
			return SkillVersion{}, err
		}
		intentID = fmt.Sprintf("skill-rollback-%s-%s-v%d-%s", req.Workspace, req.Name, target.Version, suffix)
	}

	prevActive := rec.ActiveVersion
	now := r.now().UTC()
	receipt, err := r.policy.Execute(intentID, act, func(key string) (string, error) {
		for i := range rec.Versions {
			if rec.Versions[i].Status == StatusActive {
				rec.Versions[i].Status = StatusRolledBack
			}
		}
		activatedAt := now
		target.Status = StatusActive
		target.ApprovedGeneration = gen
		target.ActivatedAt = &activatedAt
		rec.Versions[targetIdx] = target
		rec.ActiveVersion = target.Version
		rec.DeploymentRevision++
		rec.UpdatedAt = now
		r.appendAuditLocked(AuditEvent{
			Time:      now,
			Workspace: req.Workspace,
			Skill:     req.Name,
			Version:   target.Version,
			Action:    "rollback",
			Actor:     ActorOwner,
			Outcome:   "ok",
			Detail:    fmt.Sprintf("rolled back from v%d to prior approved v%d (reason=%q)", prevActive, target.Version, strings.TrimSpace(req.Reason)),
			Digest:    target.Digest,
			ReceiptID: key,
		})
		if err := r.saveLocked(); err != nil {
			return "", err
		}
		return fmt.Sprintf("rolled_back:%s@v%d", req.Name, target.Version), nil
	})
	if err != nil {
		return SkillVersion{}, err
	}
	receiptCopy := receipt
	rec.Versions[targetIdx].DeploymentReceipt = &receiptCopy
	if err := r.saveLocked(); err != nil {
		return SkillVersion{}, err
	}
	return cloneVersion(rec.Versions[targetIdx]), nil
}

// RevokeRequest marks a skill version revoked and deactivates it if active.
type RevokeRequest struct {
	Actor     ActorKind
	Workspace string
	Name      string
	Version   int
	Reason    string
}

func (r *Registry) RevokeVersion(req RevokeRequest) (SkillVersion, error) {
	if req.Actor != ActorOwner {
		r.recordAudit(AuditEvent{
			Time:      r.now().UTC(),
			Workspace: req.Workspace,
			Skill:     req.Name,
			Version:   req.Version,
			Action:    "deny_escalation",
			Actor:     req.Actor,
			Outcome:   "denied",
			Detail:    fmt.Sprintf("non-owner actor %q attempted revocation", req.Actor),
		})
		return SkillVersion{}, fmt.Errorf("%w: only authenticated owner can revoke skills", ErrEscalation)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.state.Skills[skillKey(req.Workspace, req.Name)]
	if !ok {
		return SkillVersion{}, ErrNotFound
	}
	idx := findVersionIndex(rec.Versions, req.Version)
	if idx < 0 {
		return SkillVersion{}, ErrNotFound
	}
	now := r.now().UTC()
	v := rec.Versions[idx]
	v.Status = StatusRevoked
	v.RevokedAt = &now
	v.RevokeReason = strings.TrimSpace(req.Reason)
	rec.Versions[idx] = v
	if rec.ActiveVersion == v.Version {
		rec.ActiveVersion = 0
		rec.DeploymentRevision++
	}
	rec.UpdatedAt = now
	r.appendAuditLocked(AuditEvent{
		Time:      now,
		Workspace: req.Workspace,
		Skill:     req.Name,
		Version:   v.Version,
		Action:    "revoke",
		Actor:     ActorOwner,
		Outcome:   "ok",
		Detail:    fmt.Sprintf("revoked v%d (reason=%q)", v.Version, v.RevokeReason),
		Digest:    v.Digest,
	})
	if err := r.saveLocked(); err != nil {
		return SkillVersion{}, err
	}
	return cloneVersion(v), nil
}

// RotateGeneration advances the workspace's skills connection generation in
// policy.Store, invalidating previously issued active approvals until re-approved.
func (r *Registry) RotateGeneration(actor ActorKind, workspace string) (uint64, error) {
	if actor != ActorOwner {
		r.recordAudit(AuditEvent{
			Time:      r.now().UTC(),
			Workspace: workspace,
			Action:    "deny_escalation",
			Actor:     actor,
			Outcome:   "denied",
			Detail:    "non-owner attempted generation rotation",
		})
		return 0, ErrEscalation
	}
	if err := validateIdentifier(workspace, "workspace"); err != nil {
		return 0, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cur := r.state.Generations[workspace]
	if cur == 0 {
		cur = 1
	}
	next := cur + 1
	if err := r.policy.SetConnectionGeneration(connectionName(workspace), next); err != nil {
		return 0, err
	}
	r.state.Generations[workspace] = next
	r.appendAuditLocked(AuditEvent{
		Time:      r.now().UTC(),
		Workspace: workspace,
		Action:    "rotate_generation",
		Actor:     ActorOwner,
		Outcome:   "ok",
		Detail:    fmt.Sprintf("advanced skills connection generation to %d", next),
	})
	if err := r.saveLocked(); err != nil {
		return 0, err
	}
	return next, nil
}

// ListSkills returns all skills scoped strictly to workspace.
func (r *Registry) ListSkills(workspace string) []SkillRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]SkillRecord, 0)
	for _, rec := range r.state.Skills {
		if rec.Workspace == workspace {
			out = append(out, cloneRecord(rec))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// GetSkill returns one skill and its complete version history in workspace.
func (r *Registry) GetSkill(workspace, name string) (SkillRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.state.Skills[skillKey(workspace, name)]
	if !ok {
		return SkillRecord{}, ErrNotFound
	}
	return cloneRecord(rec), nil
}

// AuditEvents returns observable audit events for workspace (or all if workspace == "").
func (r *Registry) AuditEvents(workspace string) []AuditEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]AuditEvent, 0, len(r.state.Audit))
	for _, ev := range r.state.Audit {
		if workspace == "" || ev.Workspace == workspace {
			out = append(out, ev)
		}
	}
	return out
}

// SkillRuntime is the unprivileged surface visible to an untrusted skill or
// worker. Every privileged or escalation call is unconditionally denied and
// recorded in the durable audit trail.
type SkillRuntime struct {
	reg       *Registry
	workspace string
	skillName string
}

// NewSkillRuntime creates a strictly unprivileged runtime handle for a skill.
func NewSkillRuntime(reg *Registry, workspace, skillName string) *SkillRuntime {
	return &SkillRuntime{reg: reg, workspace: workspace, skillName: skillName}
}

func (rt *SkillRuntime) RequestNewGrant(capability string) error {
	rt.reg.recordAudit(AuditEvent{
		Time:      rt.reg.now().UTC(),
		Workspace: rt.workspace,
		Skill:     rt.skillName,
		Action:    "deny_escalation",
		Actor:     ActorSkill,
		Outcome:   "denied",
		Detail:    fmt.Sprintf("skill attempted to acquire new grant %q", capability),
	})
	return fmt.Errorf("%w: skill cannot acquire new grant %q", ErrEscalation, capability)
}

func (rt *SkillRuntime) InstallSelf(manifest SkillManifest) error {
	rt.reg.recordAudit(AuditEvent{
		Time:      rt.reg.now().UTC(),
		Workspace: rt.workspace,
		Skill:     rt.skillName,
		Action:    "deny_escalation",
		Actor:     ActorSkill,
		Outcome:   "denied",
		Detail:    fmt.Sprintf("skill attempted self-install of %q", manifest.Name),
	})
	return fmt.Errorf("%w: skill cannot install itself", ErrEscalation)
}

func (rt *SkillRuntime) ActivateSelf(version int) error {
	_, err := rt.reg.ApproveAndActivate(ApproveRequest{
		Actor:          ActorSkill,
		Workspace:      rt.workspace,
		Name:           rt.skillName,
		Version:        version,
		ExpectedDigest: "self",
	})
	return err
}

func (rt *SkillRuntime) RollbackSelf(targetVersion int) error {
	_, err := rt.reg.Rollback(RollbackRequest{
		Actor:         ActorSkill,
		Workspace:     rt.workspace,
		Name:          rt.skillName,
		TargetVersion: targetVersion,
	})
	return err
}

func (rt *SkillRuntime) RunShell(command string) error {
	rt.reg.recordAudit(AuditEvent{
		Time:      rt.reg.now().UTC(),
		Workspace: rt.workspace,
		Skill:     rt.skillName,
		Action:    "deny_shell",
		Actor:     ActorSkill,
		Outcome:   "denied",
		Detail:    "skill attempted shell execution",
	})
	return fmt.Errorf("%w: skill cannot invoke shell commands", ErrShellForbidden)
}

func (rt *SkillRuntime) ReadProduction(path string) error {
	rt.reg.recordAudit(AuditEvent{
		Time:      rt.reg.now().UTC(),
		Workspace: rt.workspace,
		Skill:     rt.skillName,
		Action:    "deny_escalation",
		Actor:     ActorSkill,
		Outcome:   "denied",
		Detail:    "skill attempted direct production access",
	})
	return fmt.Errorf("%w: skill cannot access production data directly", workers.ErrProductionAccess)
}

func (r *Registry) runInDisposableWorkspace(
	ctx context.Context,
	ver SkillVersion,
	mode string,
	netMode string,
	ui *workers.UISnapshot,
	docs map[string]string,
	baseline map[string][]byte,
	apiResponses map[string]string,
) (workers.RehearsalResult, error) {
	ws, err := workers.OpenWorkspace(workers.WorkspaceConfig{
		BaseDir:        r.rehearsalRoot,
		ProductionDirs: r.prodDirs,
		NetworkMode:    netMode,
		AllowedOrigins: ver.Manifest.AllowedOrigins,
		Now:            r.now,
	})
	if err != nil {
		return workers.RehearsalResult{
			ManifestDigest: ver.Digest,
			Mode:           mode,
			Status:         "denied",
			Error:          err.Error(),
			CompletedAt:    r.now().UTC(),
		}, err
	}

	for _, capOp := range ver.Manifest.DeclaredCapabilities {
		scope := ver.Manifest.ExpectedOrigin
		if scope == "" {
			scope = ver.Manifest.Workspace
		}
		if _, err := ws.IssueCapability(capOp, scope); err != nil {
			_ = ws.Cleanup()
			return workers.RehearsalResult{
				ManifestDigest: ver.Digest,
				Mode:           mode,
				Status:         "denied",
				Error:          err.Error(),
				CompletedAt:    r.now().UTC(),
			}, err
		}
	}

	runCtx, cancel := context.WithTimeout(ctx, workers.DefaultRehearsalTimeout)
	defer cancel()

	res, runErr := workers.ReplayWorkflow(runCtx, ws, workers.RehearsalRequest{
		ManifestDigest:       ver.Digest,
		Mode:                 mode,
		ExpectedOrigin:       ver.Manifest.ExpectedOrigin,
		ExpectedAccount:      ver.Manifest.ExpectedAccount,
		DeclaredCapabilities: ver.Manifest.DeclaredCapabilities,
		Steps:                ver.Manifest.Steps,
		UISnapshot:           ui,
		Documents:            docs,
		BaselineFiles:        baseline,
		APIResponses:         apiResponses,
	})
	cleanupErr := ws.Cleanup()
	if cleanupErr == nil {
		if _, statErr := os.Stat(ws.Dir()); errors.Is(statErr, os.ErrNotExist) {
			res.Isolation.WorkspaceDisposed = true
		}
	}
	if runErr == nil && cleanupErr != nil {
		return res, cleanupErr
	}
	return res, runErr
}

// ComputeVersionDigest returns the canonical SHA-256 content digest for a versioned skill.
func ComputeVersionDigest(version int, m SkillManifest) string {
	norm := cloneManifest(m)
	norm.DeclaredCapabilities = normalizeStringSet(norm.DeclaredCapabilities)
	norm.AllowedOrigins = normalizeStringSet(norm.AllowedOrigins)
	sort.Slice(norm.ProposedPatches, func(i, j int) bool { return norm.ProposedPatches[i].Path < norm.ProposedPatches[j].Path })
	payload := struct {
		Version  int           `json:"version"`
		Manifest SkillManifest `json:"manifest"`
	}{
		Version:  version,
		Manifest: norm,
	}
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func computeDiscoveryDigest(d DiscoveredTool) string {
	payload := struct {
		Workspace          string   `json:"workspace"`
		Kind               ToolKind `json:"kind"`
		Name               string   `json:"name"`
		Source             string   `json:"source"`
		Description        string   `json:"description"`
		Documentation      string   `json:"documentation,omitempty"`
		DeclaredOperations []string `json:"declared_operations"`
		AllowedOrigins     []string `json:"allowed_origins,omitempty"`
	}{
		Workspace:          d.Workspace,
		Kind:               d.Kind,
		Name:               d.Name,
		Source:             d.Source,
		Description:        d.Description,
		Documentation:      d.Documentation,
		DeclaredOperations: d.DeclaredOperations,
		AllowedOrigins:     d.AllowedOrigins,
	}
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func activationAction(workspace, name string, version int, digest string, revision int64, generation uint64) policy.Action {
	return policy.Action{
		Revision:       revision,
		Operation:      "skill.activate",
		Connection:     connectionName(workspace),
		Generation:     generation,
		Account:        workspace,
		Target:         fmt.Sprintf("%s@v%d", name, version),
		Payload:        digest,
		Owner:          "owner",
		Classification: "control",
	}
}

func connectionName(workspace string) string {
	return "skills:" + workspace
}

func (r *Registry) ensureGenerationLocked(workspace string) (uint64, error) {
	gen := r.state.Generations[workspace]
	if gen == 0 {
		gen = 1
		r.state.Generations[workspace] = gen
	}
	if err := r.policy.SetConnectionGeneration(connectionName(workspace), gen); err != nil {
		return 0, err
	}
	return gen, nil
}

func (r *Registry) recordAudit(ev AuditEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.appendAuditLocked(ev)
	_ = r.saveLocked()
}

func (r *Registry) appendAuditLocked(ev AuditEvent) {
	r.state.Audit = append(r.state.Audit, ev)
	if len(r.state.Audit) > maxAuditEvents {
		r.state.Audit = append([]AuditEvent(nil), r.state.Audit[len(r.state.Audit)-maxAuditEvents:]...)
	}
}

func (r *Registry) saveLocked() error {
	if err := r.persistLocked(); err != nil {
		r.state = cloneState(r.committed)
		return err
	}
	r.committed = cloneState(r.state)
	return nil
}

func (r *Registry) persistLocked() error {
	b, err := json.Marshal(r.state)
	if err != nil {
		return err
	}
	if len(b)+1 > registryFileLimit {
		return errors.New("skills store limit exceeded")
	}
	f, err := os.CreateTemp(filepath.Dir(r.path), ".skills-*.tmp")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err = f.Chmod(0o600); err == nil {
		_, err = f.Write(append(b, '\n'))
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(name, r.path); err != nil {
		return err
	}
	if d, derr := os.Open(filepath.Dir(r.path)); derr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func emptyState() persistedState {
	return persistedState{
		Skills:      make(map[string]*SkillRecord),
		Discoveries: make(map[string]DiscoveredTool),
		Generations: make(map[string]uint64),
		Audit:       make([]AuditEvent, 0),
	}
}

func normalizeState(s *persistedState) {
	if s.Skills == nil {
		s.Skills = make(map[string]*SkillRecord)
	}
	if s.Discoveries == nil {
		s.Discoveries = make(map[string]DiscoveredTool)
	}
	if s.Generations == nil {
		s.Generations = make(map[string]uint64)
	}
	if s.Audit == nil {
		s.Audit = make([]AuditEvent, 0)
	}
}

func cloneState(s persistedState) persistedState {
	out := persistedState{
		Skills:      make(map[string]*SkillRecord, len(s.Skills)),
		Discoveries: maps.Clone(s.Discoveries),
		Generations: maps.Clone(s.Generations),
		Audit:       append([]AuditEvent(nil), s.Audit...),
	}
	for k, rec := range s.Skills {
		cp := cloneRecord(rec)
		out.Skills[k] = &cp
	}
	return out
}

func cloneRecord(rec *SkillRecord) SkillRecord {
	cp := *rec
	cp.Versions = make([]SkillVersion, len(rec.Versions))
	for i, v := range rec.Versions {
		cp.Versions[i] = cloneVersion(v)
	}
	return cp
}

func cloneVersion(v SkillVersion) SkillVersion {
	cp := v
	cp.Manifest = cloneManifest(v.Manifest)
	if v.Rehearsal != nil {
		r := *v.Rehearsal
		r.Traces = append([]workers.StepTrace(nil), v.Rehearsal.Traces...)
		r.Observations = append([]workers.Observation(nil), v.Rehearsal.Observations...)
		r.SimulatedEffects = append([]string(nil), v.Rehearsal.SimulatedEffects...)
		r.StagedPatches = append([]workers.FilePatch(nil), v.Rehearsal.StagedPatches...)
		if v.Rehearsal.Ambiguity != nil {
			a := *v.Rehearsal.Ambiguity
			a.CandidateIDs = append([]string(nil), v.Rehearsal.Ambiguity.CandidateIDs...)
			r.Ambiguity = &a
		}
		cp.Rehearsal = &r
	}
	if v.ApprovedAt != nil {
		t := *v.ApprovedAt
		cp.ApprovedAt = &t
	}
	if v.ActivatedAt != nil {
		t := *v.ActivatedAt
		cp.ActivatedAt = &t
	}
	if v.RevokedAt != nil {
		t := *v.RevokedAt
		cp.RevokedAt = &t
	}
	if v.ApprovalReceipt != nil {
		rc := *v.ApprovalReceipt
		cp.ApprovalReceipt = &rc
	}
	if v.DeploymentReceipt != nil {
		rc := *v.DeploymentReceipt
		cp.DeploymentReceipt = &rc
	}
	return cp
}

func cloneManifest(m SkillManifest) SkillManifest {
	cp := m
	cp.DeclaredCapabilities = append([]string(nil), m.DeclaredCapabilities...)
	cp.AllowedOrigins = append([]string(nil), m.AllowedOrigins...)
	cp.Steps = append([]workers.WorkflowStep(nil), m.Steps...)
	cp.ProposedPatches = append([]workers.FilePatch(nil), m.ProposedPatches...)
	return cp
}

func skillKey(workspace, name string) string {
	return workspace + "/" + name
}

func findVersionIndex(versions []SkillVersion, version int) int {
	for i, v := range versions {
		if v.Version == version {
			return i
		}
	}
	return -1
}

func isValidToolKind(k ToolKind) bool {
	switch k {
	case ToolKindMCP, ToolKindCLI, ToolKindAPI, ToolKindSkill:
		return true
	default:
		return false
	}
}

func validateIdentifier(val, label string) error {
	if len(val) == 0 || len(val) > 64 {
		return fmt.Errorf("%w: %s must be 1..64 characters", ErrInvalidInput, label)
	}
	for i, r := range val {
		isLower := r >= 'a' && r <= 'z'
		isDigit := r >= '0' && r <= '9'
		isSep := r == '-' || r == '_'
		if i == 0 && !(isLower || isDigit) {
			return fmt.Errorf("%w: %s must start with a lowercase letter or digit", ErrInvalidInput, label)
		}
		if !(isLower || isDigit || isSep) {
			return fmt.Errorf("%w: %s contains invalid character %q", ErrInvalidInput, label, r)
		}
	}
	return nil
}

func normalizeAndValidateCapabilities(caps []string) ([]string, error) {
	if len(caps) == 0 {
		return nil, fmt.Errorf("%w: at least one declared capability is required", ErrInvalidInput)
	}
	seen := make(map[string]struct{}, len(caps))
	out := make([]string, 0, len(caps))
	for _, raw := range caps {
		if err := workers.ValidateCapabilityOperation(raw); err != nil {
			return nil, err
		}
		norm := strings.ToLower(strings.TrimSpace(raw))
		if _, ok := seen[norm]; !ok {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	sort.Strings(out)
	return out, nil
}

func normalizeStringSet(vals []string) []string {
	if len(vals) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(vals))
	out := make([]string, 0, len(vals))
	for _, raw := range vals {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func denyActionForErr(err error) string {
	if errors.Is(err, workers.ErrShellForbidden) {
		return "deny_shell"
	}
	return "deny_escalation"
}

func mapWorkerError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, workers.ErrShellForbidden):
		return err
	case errors.Is(err, workers.ErrAmbiguousUI):
		return err
	case errors.Is(err, workers.ErrEscalation):
		return fmt.Errorf("%w: %v", ErrEscalation, err)
	case errors.Is(err, workers.ErrProductionAccess), errors.Is(err, workers.ErrPathEscape):
		return fmt.Errorf("%w: %v", ErrEscalation, err)
	case errors.Is(err, workers.ErrCapabilityDenied):
		return fmt.Errorf("%w: %v", ErrEscalation, err)
	default:
		return err
	}
}

func randomID(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func prepareOwnedDir(absDir string) error {
	fi, err := os.Lstat(absDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat directory: %w", err)
		}
		if err := os.MkdirAll(absDir, 0o700); err != nil {
			return fmt.Errorf("create directory: %w", err)
		}
		return nil
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("directory must not be a symlink")
	}
	if !fi.IsDir() {
		return errors.New("path must be a directory")
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("directory must have owner-only permissions (mode %04o)", fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Geteuid()) {
		return errors.New("directory must be owned by current user")
	}
	return nil
}

func checkOwnedRegularFile(fi os.FileInfo, label string) error {
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s must not be a symlink", label)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s must be a regular file", label)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s must have owner-only permissions (mode %04o)", label, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%s must be owned by current user", label)
	}
	return nil
}
