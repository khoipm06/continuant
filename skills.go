package main

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/khoipm06/continuant/policy"
	"github.com/khoipm06/continuant/skills"
	"github.com/khoipm06/continuant/workers"
)

const (
	skillsMaxBody      = 128 * 1024
	skillsRehearsalEnv = "CONTINUANT_REHEARSAL_DIR"
)

type skillsHandler struct {
	reg *skills.Registry
}

// newSkillsHandler creates an isolated, durable owner-only skills API backed by
// policy.Store. Rehearsal workspaces are created outside dir.
//
// Mount in server.go behind coordAuthorizeBearer(r, s.ownerToken):
//
//	if p == "/api/skills" || strings.HasPrefix(p, "/api/skills/") {
//		if !coordAuthorizeBearer(r, s.ownerToken) {
//			coordWriteUnauthorized(w)
//			return
//		}
//		s.skills.ServeHTTP(w, r)
//		return
//	}
func newSkillsHandler(dir string, actions *policy.Store) (http.Handler, error) {
	return newSkillsHandlerWithOptions(dir, strings.TrimSpace(os.Getenv(skillsRehearsalEnv)), actions, time.Now)
}

func newSkillsHandlerWithOptions(dir, rehearsalRoot string, actions *policy.Store, now func() time.Time) (http.Handler, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("skills directory is required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve skills directory: %w", err)
	}
	if err := coordPrepareDataDir(abs); err != nil {
		return nil, err
	}
	reg, err := skills.Open(skills.Config{
		DataDir:        abs,
		RehearsalRoot:  rehearsalRoot,
		ProductionDirs: []string{abs},
		Policy:         actions,
		Now:            now,
	})
	if err != nil {
		return nil, err
	}
	return &skillsHandler{reg: reg}, nil
}

func (h *skillsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if p == "/api/skills" || p == "/api/skills/" {
		switch r.Method {
		case http.MethodGet:
			h.handleList(w, r)
		case http.MethodPost:
			h.handlePropose(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return
	}

	rest := strings.Trim(strings.TrimPrefix(p, "/api/skills/"), "/")
	if rest == "" {
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	parts := strings.Split(rest, "/")

	if len(parts) == 1 {
		switch parts[0] {
		case "discover":
			switch r.Method {
			case http.MethodGet:
				h.handleListDiscover(w, r)
			case http.MethodPost:
				h.handleRegisterDiscover(w, r)
			default:
				w.Header().Set("Allow", "GET, POST")
				coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			}
		case "audit":
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", "GET")
				coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			h.handleAudit(w, r)
		case "rotate-generation":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			h.handleRotateGeneration(w, r)
		default:
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", "GET")
				coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			h.handleGet(w, r, parts[0])
		}
		return
	}

	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	name, action := parts[0], parts[1]
	switch action {
	case "rehearse":
		h.handleRehearse(w, r, name)
	case "approve":
		h.handleApprove(w, r, name)
	case "execute":
		h.handleExecute(w, r, name)
	case "rollback":
		h.handleRollback(w, r, name)
	case "revoke":
		h.handleRevoke(w, r, name)
	default:
		coordWriteJSONError(w, http.StatusNotFound, "not found")
	}
}

func (h *skillsHandler) handleList(w http.ResponseWriter, r *http.Request) {
	ws := strings.TrimSpace(r.URL.Query().Get("workspace"))
	if ws == "" {
		coordWriteJSONError(w, http.StatusBadRequest, "workspace is required")
		return
	}
	coordWriteJSON(w, http.StatusOK, h.reg.ListSkills(ws))
}

func (h *skillsHandler) handleGet(w http.ResponseWriter, r *http.Request, name string) {
	ws := strings.TrimSpace(r.URL.Query().Get("workspace"))
	if ws == "" {
		coordWriteJSONError(w, http.StatusBadRequest, "workspace is required")
		return
	}
	rec, err := h.reg.GetSkill(ws, name)
	if err != nil {
		writeSkillsError(w, err)
		return
	}
	coordWriteJSON(w, http.StatusOK, rec)
}

func (h *skillsHandler) handleAudit(w http.ResponseWriter, r *http.Request) {
	ws := strings.TrimSpace(r.URL.Query().Get("workspace"))
	if ws == "" {
		coordWriteJSONError(w, http.StatusBadRequest, "workspace is required")
		return
	}
	coordWriteJSON(w, http.StatusOK, h.reg.AuditEvents(ws))
}

type discoverToolHTTPRequest struct {
	Workspace          string          `json:"workspace"`
	Kind               skills.ToolKind `json:"kind"`
	Name               string          `json:"name"`
	Source             string          `json:"source"`
	Description        string          `json:"description"`
	Documentation      string          `json:"documentation"`
	DeclaredOperations []string        `json:"declared_operations"`
	AllowedOrigins     []string        `json:"allowed_origins"`
	Actor              string          `json:"actor"`
}

func (h *skillsHandler) handleListDiscover(w http.ResponseWriter, r *http.Request) {
	ws := strings.TrimSpace(r.URL.Query().Get("workspace"))
	if ws == "" {
		coordWriteJSONError(w, http.StatusBadRequest, "workspace is required")
		return
	}
	coordWriteJSON(w, http.StatusOK, h.reg.ListDiscoveries(ws))
}

func (h *skillsHandler) handleRegisterDiscover(w http.ResponseWriter, r *http.Request) {
	var req discoverToolHTTPRequest
	if err := coordDecodeJSONBody(w, r, skillsMaxBody, &req); err != nil {
		coordWriteDecodeError(w, err)
		return
	}
	actor := skills.ActorKind(strings.TrimSpace(req.Actor))
	if actor == "" {
		actor = skills.ActorOwner
	}
	tool, err := h.reg.RegisterDiscovery(skills.DiscoverRequest{
		Workspace:          strings.TrimSpace(req.Workspace),
		Kind:               req.Kind,
		Name:               strings.TrimSpace(req.Name),
		Source:             req.Source,
		Description:        req.Description,
		Documentation:      req.Documentation,
		DeclaredOperations: req.DeclaredOperations,
		AllowedOrigins:     req.AllowedOrigins,
		Actor:              actor,
	})
	if err != nil {
		writeSkillsError(w, err)
		return
	}
	coordWriteJSON(w, http.StatusCreated, tool)
}

type proposeSkillHTTPRequest struct {
	Actor                string                 `json:"actor"`
	Status               skills.VersionStatus   `json:"status"`
	Name                 string                 `json:"name"`
	Workspace            string                 `json:"workspace"`
	Description          string                 `json:"description"`
	SourceKind           skills.ToolKind        `json:"source_kind"`
	SourceRef            string                 `json:"source_ref"`
	ExpectedOrigin       string                 `json:"expected_origin"`
	ExpectedAccount      string                 `json:"expected_account"`
	DeclaredCapabilities []string               `json:"declared_capabilities"`
	AllowedOrigins       []string               `json:"allowed_origins"`
	Steps                []workers.WorkflowStep `json:"steps"`
	ProposedPatches      []workers.FilePatch    `json:"proposed_patches"`
}

func (h *skillsHandler) handlePropose(w http.ResponseWriter, r *http.Request) {
	var req proposeSkillHTTPRequest
	if err := coordDecodeJSONBody(w, r, skillsMaxBody, &req); err != nil {
		coordWriteDecodeError(w, err)
		return
	}
	actor := skills.ActorKind(strings.TrimSpace(req.Actor))
	if actor == "" {
		actor = skills.ActorOwner
	}
	ver, err := h.reg.ProposeVersion(skills.ProposeRequest{
		Actor:       actor,
		ForceStatus: req.Status,
		Manifest: skills.SkillManifest{
			Name:                 strings.TrimSpace(req.Name),
			Workspace:            strings.TrimSpace(req.Workspace),
			Description:          req.Description,
			SourceKind:           req.SourceKind,
			SourceRef:            req.SourceRef,
			ExpectedOrigin:       req.ExpectedOrigin,
			ExpectedAccount:      req.ExpectedAccount,
			DeclaredCapabilities: req.DeclaredCapabilities,
			AllowedOrigins:       req.AllowedOrigins,
			Steps:                req.Steps,
			ProposedPatches:      req.ProposedPatches,
		},
	})
	if err != nil {
		writeSkillsError(w, err)
		return
	}
	coordWriteJSON(w, http.StatusCreated, ver)
}

type rehearseSkillHTTPRequest struct {
	Workspace     string              `json:"workspace"`
	Version       int                 `json:"version"`
	Actor         string              `json:"actor"`
	NetworkMode   string              `json:"network_mode"`
	UISnapshot    *workers.UISnapshot `json:"ui_snapshot"`
	Documents     map[string]string   `json:"documents"`
	BaselineFiles map[string]string   `json:"baseline_files"`
	APIResponses  map[string]string   `json:"api_responses"`
}

func (h *skillsHandler) handleRehearse(w http.ResponseWriter, r *http.Request, name string) {
	var req rehearseSkillHTTPRequest
	if err := coordDecodeJSONBody(w, r, skillsMaxBody, &req); err != nil {
		coordWriteDecodeError(w, err)
		return
	}
	actor := skills.ActorKind(strings.TrimSpace(req.Actor))
	if actor == "" {
		actor = skills.ActorOwner
	}
	baseline := convertStringMapToBytes(req.BaselineFiles)
	res, err := h.reg.RehearseVersion(r.Context(), skills.RehearseRequest{
		Workspace:     strings.TrimSpace(req.Workspace),
		Name:          name,
		Version:       req.Version,
		Actor:         actor,
		NetworkMode:   req.NetworkMode,
		UISnapshot:    req.UISnapshot,
		Documents:     req.Documents,
		BaselineFiles: baseline,
		APIResponses:  req.APIResponses,
	})
	if err != nil {
		writeSkillsResultError(w, err, res)
		return
	}
	coordWriteJSON(w, http.StatusOK, res)
}

type approveSkillHTTPRequest struct {
	Workspace           string   `json:"workspace"`
	Version             int      `json:"version"`
	ExpectedDigest      string   `json:"expected_digest"`
	GrantedCapabilities []string `json:"granted_capabilities"`
	IntentID            string   `json:"intent_id"`
	TTLSeconds          int      `json:"ttl_seconds"`
	Actor               string   `json:"actor"`
}

func (h *skillsHandler) handleApprove(w http.ResponseWriter, r *http.Request, name string) {
	var req approveSkillHTTPRequest
	if err := coordDecodeJSONBody(w, r, skillsMaxBody, &req); err != nil {
		coordWriteDecodeError(w, err)
		return
	}
	actor := skills.ActorKind(strings.TrimSpace(req.Actor))
	if actor == "" {
		actor = skills.ActorOwner
	}
	var ttl time.Duration
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	ver, err := h.reg.ApproveAndActivate(skills.ApproveRequest{
		Actor:               actor,
		Workspace:           strings.TrimSpace(req.Workspace),
		Name:                name,
		Version:             req.Version,
		ExpectedDigest:      strings.TrimSpace(req.ExpectedDigest),
		GrantedCapabilities: req.GrantedCapabilities,
		IntentID:            strings.TrimSpace(req.IntentID),
		TTL:                 ttl,
	})
	if err != nil {
		writeSkillsError(w, err)
		return
	}
	coordWriteJSON(w, http.StatusOK, ver)
}

type executeSkillHTTPRequest struct {
	Workspace             string              `json:"workspace"`
	Actor                 string              `json:"actor"`
	RequestedCapabilities []string            `json:"requested_capabilities"`
	NetworkMode           string              `json:"network_mode"`
	UISnapshot            *workers.UISnapshot `json:"ui_snapshot"`
	Documents             map[string]string   `json:"documents"`
	BaselineFiles         map[string]string   `json:"baseline_files"`
	APIResponses          map[string]string   `json:"api_responses"`
}

func (h *skillsHandler) handleExecute(w http.ResponseWriter, r *http.Request, name string) {
	var req executeSkillHTTPRequest
	if err := coordDecodeJSONBody(w, r, skillsMaxBody, &req); err != nil {
		coordWriteDecodeError(w, err)
		return
	}
	actor := skills.ActorKind(strings.TrimSpace(req.Actor))
	if actor == "" {
		actor = skills.ActorOwner
	}
	res, err := h.reg.ExecuteActive(r.Context(), skills.ExecuteRequest{
		Workspace:             strings.TrimSpace(req.Workspace),
		Name:                  name,
		Actor:                 actor,
		RequestedCapabilities: req.RequestedCapabilities,
		NetworkMode:           req.NetworkMode,
		UISnapshot:            req.UISnapshot,
		Documents:             req.Documents,
		BaselineFiles:         convertStringMapToBytes(req.BaselineFiles),
		APIResponses:          req.APIResponses,
	})
	if err != nil {
		writeSkillsResultError(w, err, res)
		return
	}
	coordWriteJSON(w, http.StatusOK, res)
}

type rollbackSkillHTTPRequest struct {
	Workspace     string `json:"workspace"`
	TargetVersion int    `json:"target_version"`
	Reason        string `json:"reason"`
	IntentID      string `json:"intent_id"`
	Actor         string `json:"actor"`
}

func (h *skillsHandler) handleRollback(w http.ResponseWriter, r *http.Request, name string) {
	var req rollbackSkillHTTPRequest
	if err := coordDecodeJSONBody(w, r, skillsMaxBody, &req); err != nil {
		coordWriteDecodeError(w, err)
		return
	}
	actor := skills.ActorKind(strings.TrimSpace(req.Actor))
	if actor == "" {
		actor = skills.ActorOwner
	}
	ver, err := h.reg.Rollback(skills.RollbackRequest{
		Actor:         actor,
		Workspace:     strings.TrimSpace(req.Workspace),
		Name:          name,
		TargetVersion: req.TargetVersion,
		Reason:        req.Reason,
		IntentID:      strings.TrimSpace(req.IntentID),
	})
	if err != nil {
		writeSkillsError(w, err)
		return
	}
	coordWriteJSON(w, http.StatusOK, ver)
}

type revokeSkillHTTPRequest struct {
	Workspace string `json:"workspace"`
	Version   int    `json:"version"`
	Reason    string `json:"reason"`
	Actor     string `json:"actor"`
}

func (h *skillsHandler) handleRevoke(w http.ResponseWriter, r *http.Request, name string) {
	var req revokeSkillHTTPRequest
	if err := coordDecodeJSONBody(w, r, skillsMaxBody, &req); err != nil {
		coordWriteDecodeError(w, err)
		return
	}
	actor := skills.ActorKind(strings.TrimSpace(req.Actor))
	if actor == "" {
		actor = skills.ActorOwner
	}
	ver, err := h.reg.RevokeVersion(skills.RevokeRequest{
		Actor:     actor,
		Workspace: strings.TrimSpace(req.Workspace),
		Name:      name,
		Version:   req.Version,
		Reason:    req.Reason,
	})
	if err != nil {
		writeSkillsError(w, err)
		return
	}
	coordWriteJSON(w, http.StatusOK, ver)
}

type rotateGenerationHTTPRequest struct {
	Workspace string `json:"workspace"`
	Actor     string `json:"actor"`
}

func (h *skillsHandler) handleRotateGeneration(w http.ResponseWriter, r *http.Request) {
	var req rotateGenerationHTTPRequest
	if err := coordDecodeJSONBody(w, r, skillsMaxBody, &req); err != nil {
		coordWriteDecodeError(w, err)
		return
	}
	actor := skills.ActorKind(strings.TrimSpace(req.Actor))
	if actor == "" {
		actor = skills.ActorOwner
	}
	ws := strings.TrimSpace(req.Workspace)
	gen, err := h.reg.RotateGeneration(actor, ws)
	if err != nil {
		writeSkillsError(w, err)
		return
	}
	coordWriteJSON(w, http.StatusOK, map[string]any{"workspace": ws, "generation": gen})
}

func convertStringMapToBytes(in map[string]string) map[string][]byte {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]byte, len(in))
	for k, v := range in {
		out[k] = []byte(v)
	}
	return out
}

func skillsHTTPStatus(err error) int {
	switch {
	case errors.Is(err, skills.ErrShellForbidden),
		errors.Is(err, workers.ErrShellForbidden),
		errors.Is(err, skills.ErrEscalation),
		errors.Is(err, workers.ErrEscalation),
		errors.Is(err, workers.ErrProductionAccess),
		errors.Is(err, workers.ErrPathEscape),
		errors.Is(err, workers.ErrCapabilityDenied),
		errors.Is(err, workers.ErrEgressDenied),
		errors.Is(err, skills.ErrDenied),
		errors.Is(err, policy.ErrDenied),
		errors.Is(err, skills.ErrApprovalRequired),
		errors.Is(err, policy.ErrApprovalRequired):
		return http.StatusForbidden
	case errors.Is(err, skills.ErrAmbiguousUI),
		errors.Is(err, workers.ErrAmbiguousUI),
		errors.Is(err, skills.ErrRehearsalRequired),
		errors.Is(err, skills.ErrDigestMismatch),
		errors.Is(err, skills.ErrInvalidRollback),
		errors.Is(err, skills.ErrNotActive),
		errors.Is(err, policy.ErrStale),
		errors.Is(err, policy.ErrUnknownOutcome):
		return http.StatusConflict
	case errors.Is(err, skills.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, skills.ErrInvalidInput),
		errors.Is(err, workers.ErrInvalidWorkflow),
		errors.Is(err, workers.ErrBudgetExceeded):
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}

func writeSkillsError(w http.ResponseWriter, err error) {
	status := skillsHTTPStatus(err)
	if status == http.StatusInternalServerError {
		coordWriteJSONError(w, status, "internal server error")
		return
	}
	coordWriteJSONError(w, status, err.Error())
}

func writeSkillsResultError(w http.ResponseWriter, err error, res workers.RehearsalResult) {
	status := skillsHTTPStatus(err)
	msg := err.Error()
	if status == http.StatusInternalServerError {
		msg = "internal server error"
	}
	if res.Status != "" {
		coordWriteJSON(w, status, map[string]any{
			"error":  msg,
			"result": res,
		})
		return
	}
	coordWriteJSONError(w, status, msg)
}
