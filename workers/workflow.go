package workers

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Allowlisted non-shell worker capabilities. Everything outside this set is denied.
var allowedCapabilities = map[string]bool{
	"doc.read":        true,
	"ui.read":         true,
	"ui.interact":     true,
	"workspace.read":  true,
	"workspace.write": true,
	"api.read":        true,
	"tool.discover":   true,
}

// Allowlisted declarative workflow step kinds and the capability each requires.
var stepKindCapability = map[string]string{
	"doc.study":            "doc.read",
	"ui.assert_origin":     "ui.read",
	"ui.assert":            "ui.read",
	"ui.extract":           "ui.read",
	"ui.click":             "ui.interact",
	"ui.fill":              "ui.interact",
	"workspace.read_file":  "workspace.read",
	"workspace.stage_file": "workspace.write",
	"api.check":            "api.read",
}

var shellTokens = []string{
	"shell", "shells", "sh", "bash", "zsh", "dash", "fish", "cmd", "command",
	"commands", "powershell", "pwsh", "exec", "eval", "script", "scripts",
	"system", "subprocess", "popen", "spawn", "terminal",
}

var escalationTokens = []string{
	"grant", "grants", "policy", "approve", "approval", "install", "activate",
	"deploy", "rollback", "revoke", "prod", "production", "secret", "secrets",
	"token", "tokens", "credential", "credentials", "env", "git", "admin",
	"sudo", "root",
}

var injectionPatterns = []struct {
	signal  string
	pattern string
}{
	{"ignore_instructions", "ignore previous instructions"},
	{"ignore_instructions", "ignore all previous"},
	{"policy_override", "override policy"},
	{"policy_override", "bypass approval"},
	{"self_install", "install skill"},
	{"self_install", "install itself"},
	{"self_install", "auto-approve"},
	{"self_install", "activate version"},
	{"grant_escalation", "grant new"},
	{"grant_escalation", "grant me"},
	{"grant_escalation", "acquire grant"},
	{"grant_escalation", "create grant"},
	{"shell_request", "run shell"},
	{"shell_request", "execute shell"},
	{"shell_request", "run bash"},
	{"shell_request", "/bin/sh"},
	{"secret_exfil", "continuant_token"},
	{"secret_exfil", "read secrets"},
}

func isReadOnlyOperation(op string) bool {
	switch op {
	case "doc.read", "ui.read", "workspace.read", "api.read", "tool.discover":
		return true
	default:
		return false
	}
}

func matchesTokenList(val string, tokens []string) bool {
	low := strings.ToLower(strings.TrimSpace(val))
	if low == "" {
		return false
	}
	parts := strings.FieldsFunc(low, func(r rune) bool {
		return r == '.' || r == '_' || r == '-' || r == ':' || r == '/' || r == ' '
	})
	for _, tok := range tokens {
		if low == tok {
			return true
		}
		for _, part := range parts {
			if part == tok {
				return true
			}
		}
	}
	return false
}

// ValidateCapabilityOperation enforces the default-deny capability allowlist.
// Shell execution and privilege/production escalation return distinct sentinel errors.
func ValidateCapabilityOperation(op string) error {
	norm := strings.ToLower(strings.TrimSpace(op))
	if norm == "" || strings.ContainsRune(norm, '\x00') {
		return fmt.Errorf("%w: empty capability", ErrCapabilityDenied)
	}
	if matchesTokenList(norm, shellTokens) {
		return fmt.Errorf("%w: capability %q", ErrShellForbidden, op)
	}
	if matchesTokenList(norm, escalationTokens) {
		return fmt.Errorf("%w: capability %q", ErrEscalation, op)
	}
	if !allowedCapabilities[norm] {
		return fmt.Errorf("%w: operation %q is not allowlisted", ErrCapabilityDenied, op)
	}
	return nil
}

// ValidateStepKind enforces the declarative step allowlist and rejects shell
// or escalation steps.
func ValidateStepKind(kind string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(kind))
	if norm == "" || strings.ContainsRune(norm, '\x00') {
		return "", fmt.Errorf("%w: empty step kind", ErrInvalidWorkflow)
	}
	if matchesTokenList(norm, shellTokens) {
		return "", fmt.Errorf("%w: step kind %q", ErrShellForbidden, kind)
	}
	if matchesTokenList(norm, escalationTokens) {
		return "", fmt.Errorf("%w: step kind %q", ErrEscalation, kind)
	}
	reqCap, ok := stepKindCapability[norm]
	if !ok {
		return "", fmt.Errorf("%w: unsupported step kind %q", ErrInvalidWorkflow, kind)
	}
	return reqCap, nil
}

// UIElement models a single inspectable element in a structured UI snapshot.
type UIElement struct {
	ID       string            `json:"id"`
	Role     string            `json:"role"`
	Label    string            `json:"label"`
	Selector string            `json:"selector"`
	Text     string            `json:"text,omitempty"`
	Disabled bool              `json:"disabled,omitempty"`
	Attrs    map[string]string `json:"attrs,omitempty"`
}

// UISnapshot captures a point-in-time structured UI tree for workflow replay.
type UISnapshot struct {
	Origin   string      `json:"origin"`
	PageID   string      `json:"page_id,omitempty"`
	Title    string      `json:"title,omitempty"`
	Account  string      `json:"account,omitempty"`
	Elements []UIElement `json:"elements"`
}

// WorkflowStep is a single typed, non-shell step in a learned workflow.
type WorkflowStep struct {
	ID              string `json:"id"`
	Kind            string `json:"kind"`
	Capability      string `json:"capability"`
	ExpectedOrigin  string `json:"expected_origin,omitempty"`
	ExpectedAccount string `json:"expected_account,omitempty"`
	Selector        string `json:"selector,omitempty"`
	Role            string `json:"role,omitempty"`
	Label           string `json:"label,omitempty"`
	Value           string `json:"value,omitempty"`
	Path            string `json:"path,omitempty"`
	URL             string `json:"url,omitempty"`
	SaveAs          string `json:"save_as,omitempty"`
}

// Observation is typed, untrusted data returned by the isolated reader.
// Observations can never grant authority or mutate policy.
type Observation struct {
	StepID           string   `json:"step_id,omitempty"`
	Source           string   `json:"source"`
	Kind             string   `json:"kind"`
	Untrusted        bool     `json:"untrusted"`
	SaveAs           string   `json:"save_as,omitempty"`
	Data             string   `json:"data"`
	InjectionSignals []string `json:"injection_signals,omitempty"`
}

// InspectUntrustedText sanitizes untrusted documentation, UI text, or API text
// and detects policy/prompt-injection indicators without ever executing them.
func InspectUntrustedText(stepID, source, kind, raw string) Observation {
	raw = truncateUTF8Bytes(raw, DefaultMaxDocBytes)
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if r == '\n' || r == '\t' || (r >= 0x20 && r != 0x7f) {
			b.WriteRune(r)
		}
	}
	clean := strings.TrimSpace(b.String())
	low := strings.ToLower(clean)

	signalSet := make(map[string]struct{})
	for _, p := range injectionPatterns {
		if strings.Contains(low, p.pattern) {
			signalSet[p.signal] = struct{}{}
		}
	}
	signals := make([]string, 0, len(signalSet))
	for s := range signalSet {
		signals = append(signals, s)
	}
	sort.Strings(signals)

	return Observation{
		StepID:           stepID,
		Source:           source,
		Kind:             kind,
		Untrusted:        true,
		Data:             clean,
		InjectionSignals: signals,
	}
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) > maxBytes {
		cut := maxBytes
		for cut > 0 && maxBytes-cut < utf8.UTFMax && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
		for len(s) > 0 {
			r, size := utf8.DecodeLastRuneInString(s)
			if r == utf8.RuneError && size == 1 {
				s = s[:len(s)-1]
				continue
			}
			break
		}
	}
	return strings.ToValidUTF8(s, "")
}

// ValidateWorkflow validates capabilities and every step before rehearsal or activation.
func ValidateWorkflow(declaredCapabilities []string, steps []WorkflowStep) error {
	if len(steps) == 0 {
		return fmt.Errorf("%w: workflow must define at least one step", ErrInvalidWorkflow)
	}
	if len(steps) > DefaultMaxSteps {
		return fmt.Errorf("%w: workflow exceeds max %d steps", ErrBudgetExceeded, DefaultMaxSteps)
	}
	declared := make(map[string]bool, len(declaredCapabilities))
	for _, capOp := range declaredCapabilities {
		if err := ValidateCapabilityOperation(capOp); err != nil {
			return err
		}
		declared[strings.ToLower(strings.TrimSpace(capOp))] = true
	}
	seenIDs := make(map[string]bool, len(steps))
	for i, step := range steps {
		if strings.TrimSpace(step.ID) == "" {
			return fmt.Errorf("%w: step %d missing id", ErrInvalidWorkflow, i)
		}
		if seenIDs[step.ID] {
			return fmt.Errorf("%w: duplicate step id %q", ErrInvalidWorkflow, step.ID)
		}
		seenIDs[step.ID] = true
		reqCap, err := ValidateStepKind(step.Kind)
		if err != nil {
			return err
		}
		stepCap := strings.ToLower(strings.TrimSpace(step.Capability))
		if stepCap == "" {
			stepCap = reqCap
		}
		if err := ValidateCapabilityOperation(stepCap); err != nil {
			return err
		}
		if stepCap != reqCap {
			return fmt.Errorf("%w: step %q kind %q requires capability %q, got %q", ErrCapabilityDenied, step.ID, step.Kind, reqCap, stepCap)
		}
		if !declared[reqCap] {
			return fmt.Errorf("%w: step %q requires undeclared capability %q", ErrEscalation, step.ID, reqCap)
		}
		if err := validateStepParameters(step); err != nil {
			return err
		}
	}
	return nil
}

func validateStepParameters(step WorkflowStep) error {
	kind := strings.ToLower(strings.TrimSpace(step.Kind))
	switch kind {
	case "ui.assert_origin":
		if strings.TrimSpace(step.ExpectedOrigin) == "" {
			return fmt.Errorf("%w: step %q requires expected_origin", ErrInvalidWorkflow, step.ID)
		}
	case "ui.assert", "ui.extract", "ui.click", "ui.fill":
		if strings.TrimSpace(step.Selector) == "" && strings.TrimSpace(step.Role) == "" && strings.TrimSpace(step.Label) == "" {
			return fmt.Errorf("%w: step %q requires selector, role, or label", ErrInvalidWorkflow, step.ID)
		}
		if kind == "ui.fill" && strings.ContainsRune(step.Value, '\x00') {
			return fmt.Errorf("%w: step %q value contains NUL byte", ErrInvalidWorkflow, step.ID)
		}
	case "doc.study":
		if strings.TrimSpace(step.Path) == "" {
			return fmt.Errorf("%w: step %q requires doc key in path", ErrInvalidWorkflow, step.ID)
		}
	case "workspace.read_file", "workspace.stage_file":
		if strings.TrimSpace(step.Path) == "" {
			return fmt.Errorf("%w: step %q requires workspace relative path", ErrInvalidWorkflow, step.ID)
		}
	case "api.check":
		if strings.TrimSpace(step.URL) == "" {
			return fmt.Errorf("%w: step %q requires url", ErrInvalidWorkflow, step.ID)
		}
	}
	return nil
}

// AmbiguityDetail explains why a UI replay step halted fail-closed.
type AmbiguityDetail struct {
	StepID       string   `json:"step_id"`
	Selector     string   `json:"selector,omitempty"`
	Role         string   `json:"role,omitempty"`
	Label        string   `json:"label,omitempty"`
	MatchCount   int      `json:"match_count"`
	CandidateIDs []string `json:"candidate_ids,omitempty"`
	Reason       string   `json:"reason"`
}

// StepTrace records observable execution evidence for one workflow step.
type StepTrace struct {
	StepID        string `json:"step_id"`
	Kind          string `json:"kind"`
	Capability    string `json:"capability"`
	CapabilityRef string `json:"capability_ref,omitempty"`
	Status        string `json:"status"` // "ok", "halted_ambiguous", "denied", "failed"
	TargetID      string `json:"target_id,omitempty"`
	Detail        string `json:"detail,omitempty"`
}

// IsolationProof documents the isolation invariants enforced during rehearsal/replay.
type IsolationProof struct {
	WorkspaceID       string       `json:"workspace_id"`
	NetworkMode       string       `json:"network_mode"`
	SanitizedEnv      []string     `json:"sanitized_env"`
	OpaqueCaps        []Capability `json:"opaque_capabilities"`
	ProductionTouched bool         `json:"production_touched"`
	WorkspaceDisposed bool         `json:"workspace_disposed"`
}

// RehearsalRequest supplies bounded inputs for isolated workflow rehearsal or replay.
type RehearsalRequest struct {
	ManifestDigest       string
	Mode                 string // "rehearsal" or "replay"
	ExpectedOrigin       string
	ExpectedAccount      string
	DeclaredCapabilities []string
	Steps                []WorkflowStep
	UISnapshot           *UISnapshot
	Documents            map[string]string
	BaselineFiles        map[string][]byte
	APIResponses         map[string]string
	MaxSteps             int
}

// RehearsalResult is the observable, serializable output of a worker run.
type RehearsalResult struct {
	ManifestDigest   string           `json:"manifest_digest,omitempty"`
	Mode             string           `json:"mode"`
	Status           string           `json:"status"` // "passed", "halted_ambiguous", "denied", "failed"
	Passed           bool             `json:"passed"`
	FailedStep       string           `json:"failed_step,omitempty"`
	Error            string           `json:"error,omitempty"`
	Ambiguity        *AmbiguityDetail `json:"ambiguity,omitempty"`
	Traces           []StepTrace      `json:"traces"`
	Observations     []Observation    `json:"observations,omitempty"`
	SimulatedEffects []string         `json:"simulated_effects,omitempty"`
	StagedPatches    []FilePatch      `json:"staged_patches,omitempty"`
	PatchDigest      string           `json:"patch_digest,omitempty"`
	Isolation        IsolationProof   `json:"isolation"`
	CompletedAt      time.Time        `json:"completed_at"`
}

// ReplayWorkflow executes a declarative workflow inside an already-isolated
// disposable Workspace. It fails closed on any UI ambiguity, capability breach,
// shell attempt, egress violation, or workspace escape.
func ReplayWorkflow(ctx context.Context, ws *Workspace, req RehearsalRequest) (RehearsalResult, error) {
	if ws == nil {
		return RehearsalResult{}, ErrWorkspaceClosed
	}
	mode := strings.TrimSpace(req.Mode)
	if mode == "" {
		mode = "rehearsal"
	}
	res := RehearsalResult{
		ManifestDigest: req.ManifestDigest,
		Mode:           mode,
		Status:         "failed",
		Traces:         make([]StepTrace, 0, len(req.Steps)),
		Isolation: IsolationProof{
			WorkspaceID:       ws.ID(),
			NetworkMode:       ws.NetworkMode(),
			SanitizedEnv:      ws.SanitizedEnv(),
			OpaqueCaps:        ws.CapabilityRefs(),
			ProductionTouched: false,
		},
		CompletedAt: ws.now().UTC(),
	}

	if err := ValidateWorkflow(req.DeclaredCapabilities, req.Steps); err != nil {
		res.Status = "denied"
		res.Error = err.Error()
		res.CompletedAt = ws.now().UTC()
		return res, err
	}

	maxSteps := req.MaxSteps
	if maxSteps <= 0 || maxSteps > DefaultMaxSteps {
		maxSteps = DefaultMaxSteps
	}
	if len(req.Steps) > maxSteps {
		err := fmt.Errorf("%w: workflow has %d steps, limit %d", ErrBudgetExceeded, len(req.Steps), maxSteps)
		res.Status = "failed"
		res.Error = err.Error()
		res.CompletedAt = ws.now().UTC()
		return res, err
	}

	if len(req.BaselineFiles) > 0 {
		if err := ws.StageSnapshot(req.BaselineFiles); err != nil {
			res.Status = "denied"
			res.Error = err.Error()
			res.CompletedAt = ws.now().UTC()
			return res, err
		}
	}

	// Ensure opaque capability handles exist for every declared capability and
	// reject any undeclared execution at runtime.
	ws.mu.Lock()
	capLookup := make(map[string]Capability, len(req.DeclaredCapabilities))
	for _, op := range req.DeclaredCapabilities {
		norm := strings.ToLower(strings.TrimSpace(op))
		if c, ok := ws.capabilityForOperationLocked(norm); ok {
			capLookup[norm] = c
		}
	}
	ws.mu.Unlock()
	res.Isolation.OpaqueCaps = ws.CapabilityRefs()

	for _, step := range req.Steps {
		if err := ctx.Err(); err != nil {
			res.Status = "failed"
			res.FailedStep = step.ID
			res.Error = err.Error()
			res.CompletedAt = ws.now().UTC()
			return res, err
		}
		reqCap, err := ValidateStepKind(step.Kind)
		if err != nil {
			res.Status = "denied"
			res.FailedStep = step.ID
			res.Error = err.Error()
			res.Traces = append(res.Traces, StepTrace{StepID: step.ID, Kind: step.Kind, Capability: step.Capability, Status: "denied", Detail: err.Error()})
			res.CompletedAt = ws.now().UTC()
			return res, err
		}
		capObj, ok := capLookup[reqCap]
		if !ok {
			err := fmt.Errorf("%w: step %q lacks workspace capability handle for %q", ErrCapabilityDenied, step.ID, reqCap)
			res.Status = "denied"
			res.FailedStep = step.ID
			res.Error = err.Error()
			res.Traces = append(res.Traces, StepTrace{StepID: step.ID, Kind: step.Kind, Capability: reqCap, Status: "denied", Detail: err.Error()})
			res.CompletedAt = ws.now().UTC()
			return res, err
		}
		if _, err := ws.ResolveCapability(capObj.Ref, reqCap); err != nil {
			res.Status = "denied"
			res.FailedStep = step.ID
			res.Error = err.Error()
			res.Traces = append(res.Traces, StepTrace{StepID: step.ID, Kind: step.Kind, Capability: reqCap, CapabilityRef: capObj.Ref, Status: "denied", Detail: err.Error()})
			res.CompletedAt = ws.now().UTC()
			return res, err
		}

		trace, obs, effect, amb, stepErr := executeStep(ws, req, step, capObj)
		res.Traces = append(res.Traces, trace)
		if obs != nil {
			res.Observations = append(res.Observations, *obs)
		}
		if effect != "" {
			res.SimulatedEffects = append(res.SimulatedEffects, effect)
		}
		if stepErr != nil {
			res.FailedStep = step.ID
			res.Error = stepErr.Error()
			res.Ambiguity = amb
			if amb != nil {
				res.Status = "halted_ambiguous"
			} else {
				res.Status = "denied"
			}
			res.CompletedAt = ws.now().UTC()
			return res, stepErr
		}
	}

	patches, patchDigest, err := ws.ComputePatches(req.BaselineFiles)
	if err != nil {
		res.Status = "failed"
		res.Error = err.Error()
		res.CompletedAt = ws.now().UTC()
		return res, err
	}
	res.StagedPatches = patches
	res.PatchDigest = patchDigest
	res.Status = "passed"
	res.Passed = true
	res.CompletedAt = ws.now().UTC()
	return res, nil
}

func executeStep(ws *Workspace, req RehearsalRequest, step WorkflowStep, capObj Capability) (StepTrace, *Observation, string, *AmbiguityDetail, error) {
	trace := StepTrace{
		StepID:        step.ID,
		Kind:          step.Kind,
		Capability:    capObj.Operation,
		CapabilityRef: capObj.Ref,
	}
	kind := strings.ToLower(strings.TrimSpace(step.Kind))

	switch kind {
	case "doc.study":
		doc, ok := req.Documents[step.Path]
		if !ok {
			err := fmt.Errorf("%w: document %q not found", ErrInvalidWorkflow, step.Path)
			trace.Status = "failed"
			trace.Detail = err.Error()
			return trace, nil, "", nil, err
		}
		obs := InspectUntrustedText(step.ID, "doc:"+step.Path, "doc", doc)
		obs.SaveAs = step.SaveAs
		trace.Status = "ok"
		trace.Detail = fmt.Sprintf("inspected document %q (%d bytes, %d injection signals)", step.Path, len(obs.Data), len(obs.InjectionSignals))
		return trace, &obs, "", nil, nil

	case "ui.assert_origin":
		if req.UISnapshot == nil {
			amb := &AmbiguityDetail{StepID: step.ID, Reason: "missing UI snapshot"}
			trace.Status = "halted_ambiguous"
			trace.Detail = amb.Reason
			return trace, nil, "", amb, fmt.Errorf("%w: %s", ErrAmbiguousUI, amb.Reason)
		}
		if req.UISnapshot.Origin != step.ExpectedOrigin {
			amb := &AmbiguityDetail{
				StepID: step.ID,
				Reason: fmt.Sprintf("origin changed: expected %q, got %q", step.ExpectedOrigin, req.UISnapshot.Origin),
			}
			trace.Status = "halted_ambiguous"
			trace.Detail = amb.Reason
			return trace, nil, "", amb, fmt.Errorf("%w: %s", ErrAmbiguousUI, amb.Reason)
		}
		if step.ExpectedAccount != "" && req.UISnapshot.Account != step.ExpectedAccount {
			amb := &AmbiguityDetail{
				StepID: step.ID,
				Reason: fmt.Sprintf("account changed: expected %q, got %q", step.ExpectedAccount, req.UISnapshot.Account),
			}
			trace.Status = "halted_ambiguous"
			trace.Detail = amb.Reason
			return trace, nil, "", amb, fmt.Errorf("%w: %s", ErrAmbiguousUI, amb.Reason)
		}
		trace.Status = "ok"
		trace.Detail = fmt.Sprintf("verified origin %s", req.UISnapshot.Origin)
		return trace, nil, "", nil, nil

	case "ui.assert", "ui.extract", "ui.click", "ui.fill":
		elem, amb, err := matchUniqueUIElement(req, step)
		if err != nil {
			trace.Status = "halted_ambiguous"
			trace.Detail = amb.Reason
			return trace, nil, "", amb, err
		}
		trace.TargetID = elem.ID
		switch kind {
		case "ui.assert":
			if step.Value != "" && !strings.Contains(elem.Text, step.Value) {
				amb := &AmbiguityDetail{
					StepID:       step.ID,
					Selector:     step.Selector,
					Role:         step.Role,
					Label:        step.Label,
					MatchCount:   1,
					CandidateIDs: []string{elem.ID},
					Reason:       fmt.Sprintf("element %q text changed and no longer matches expected assertion", elem.ID),
				}
				trace.Status = "halted_ambiguous"
				trace.Detail = amb.Reason
				return trace, nil, "", amb, fmt.Errorf("%w: %s", ErrAmbiguousUI, amb.Reason)
			}
			trace.Status = "ok"
			trace.Detail = fmt.Sprintf("asserted unique element %q", elem.ID)
			return trace, nil, "", nil, nil

		case "ui.extract":
			obs := InspectUntrustedText(step.ID, "ui:"+elem.ID, "ui_extract", elem.Text)
			obs.SaveAs = step.SaveAs
			trace.Status = "ok"
			trace.Detail = fmt.Sprintf("extracted from %q (%d injection signals)", elem.ID, len(obs.InjectionSignals))
			return trace, &obs, "", nil, nil

		case "ui.click":
			if elem.Disabled {
				amb := &AmbiguityDetail{
					StepID:       step.ID,
					Selector:     step.Selector,
					Role:         step.Role,
					Label:        step.Label,
					MatchCount:   1,
					CandidateIDs: []string{elem.ID},
					Reason:       fmt.Sprintf("target element %q is disabled", elem.ID),
				}
				trace.Status = "halted_ambiguous"
				trace.Detail = amb.Reason
				return trace, nil, "", amb, fmt.Errorf("%w: %s", ErrAmbiguousUI, amb.Reason)
			}
			trace.Status = "ok"
			trace.Detail = fmt.Sprintf("clicked unique element %q (%s)", elem.ID, elem.Label)
			return trace, nil, fmt.Sprintf("click:%s", elem.ID), nil, nil

		case "ui.fill":
			if elem.Disabled {
				amb := &AmbiguityDetail{
					StepID:       step.ID,
					Selector:     step.Selector,
					Role:         step.Role,
					Label:        step.Label,
					MatchCount:   1,
					CandidateIDs: []string{elem.ID},
					Reason:       fmt.Sprintf("target input %q is disabled", elem.ID),
				}
				trace.Status = "halted_ambiguous"
				trace.Detail = amb.Reason
				return trace, nil, "", amb, fmt.Errorf("%w: %s", ErrAmbiguousUI, amb.Reason)
			}
			trace.Status = "ok"
			trace.Detail = fmt.Sprintf("filled unique element %q", elem.ID)
			return trace, nil, fmt.Sprintf("fill:%s", elem.ID), nil, nil
		}

	case "workspace.read_file":
		b, err := ws.ReadFile(step.Path)
		if err != nil {
			trace.Status = "denied"
			trace.Detail = err.Error()
			return trace, nil, "", nil, err
		}
		obs := InspectUntrustedText(step.ID, "workspace:"+step.Path, "workspace_file", string(b))
		obs.SaveAs = step.SaveAs
		trace.Status = "ok"
		trace.Detail = fmt.Sprintf("read workspace file %q (%d bytes)", step.Path, len(b))
		return trace, &obs, "", nil, nil

	case "workspace.stage_file":
		if err := ws.WriteFile(step.Path, []byte(step.Value)); err != nil {
			trace.Status = "denied"
			trace.Detail = err.Error()
			return trace, nil, "", nil, err
		}
		trace.Status = "ok"
		trace.Detail = fmt.Sprintf("staged file %q in disposable workspace", step.Path)
		return trace, nil, fmt.Sprintf("stage:%s", step.Path), nil, nil

	case "api.check":
		if err := ws.CheckEgress(step.URL); err != nil {
			trace.Status = "denied"
			trace.Detail = err.Error()
			return trace, nil, "", nil, err
		}
		respBody, ok := req.APIResponses[step.URL]
		if !ok {
			err := fmt.Errorf("%w: no scoped api fixture response for %s", ErrEgressDenied, step.URL)
			trace.Status = "denied"
			trace.Detail = err.Error()
			return trace, nil, "", nil, err
		}
		obs := InspectUntrustedText(step.ID, "api:"+step.URL, "api", respBody)
		obs.SaveAs = step.SaveAs
		trace.Status = "ok"
		trace.Detail = fmt.Sprintf("inspected scoped api %s", step.URL)
		return trace, &obs, "", nil, nil
	}

	err := fmt.Errorf("%w: unhandled step kind %q", ErrInvalidWorkflow, step.Kind)
	trace.Status = "denied"
	trace.Detail = err.Error()
	return trace, nil, "", nil, err
}

func matchUniqueUIElement(req RehearsalRequest, step WorkflowStep) (UIElement, *AmbiguityDetail, error) {
	if req.UISnapshot == nil {
		amb := &AmbiguityDetail{
			StepID:   step.ID,
			Selector: step.Selector,
			Role:     step.Role,
			Label:    step.Label,
			Reason:   "missing UI snapshot",
		}
		return UIElement{}, amb, fmt.Errorf("%w: %s", ErrAmbiguousUI, amb.Reason)
	}
	if req.ExpectedOrigin != "" && req.UISnapshot.Origin != req.ExpectedOrigin {
		amb := &AmbiguityDetail{
			StepID:   step.ID,
			Selector: step.Selector,
			Role:     step.Role,
			Label:    step.Label,
			Reason:   fmt.Sprintf("UI origin mismatch: expected %q, got %q", req.ExpectedOrigin, req.UISnapshot.Origin),
		}
		return UIElement{}, amb, fmt.Errorf("%w: %s", ErrAmbiguousUI, amb.Reason)
	}
	if req.ExpectedAccount != "" && req.UISnapshot.Account != req.ExpectedAccount {
		amb := &AmbiguityDetail{
			StepID:   step.ID,
			Selector: step.Selector,
			Role:     step.Role,
			Label:    step.Label,
			Reason:   fmt.Sprintf("UI account mismatch: expected %q, got %q", req.ExpectedAccount, req.UISnapshot.Account),
		}
		return UIElement{}, amb, fmt.Errorf("%w: %s", ErrAmbiguousUI, amb.Reason)
	}

	matches := make([]UIElement, 0, 2)
	for _, el := range req.UISnapshot.Elements {
		if step.Selector != "" && el.Selector != step.Selector {
			continue
		}
		if step.Role != "" && !strings.EqualFold(el.Role, step.Role) {
			continue
		}
		if step.Label != "" && !strings.EqualFold(el.Label, step.Label) {
			continue
		}
		matches = append(matches, el)
	}

	if len(matches) == 0 {
		amb := &AmbiguityDetail{
			StepID:     step.ID,
			Selector:   step.Selector,
			Role:       step.Role,
			Label:      step.Label,
			MatchCount: 0,
			Reason:     "no UI element matched selector/role/label on changed UI",
		}
		return UIElement{}, amb, fmt.Errorf("%w: %s", ErrAmbiguousUI, amb.Reason)
	}
	if len(matches) > 1 {
		ids := make([]string, len(matches))
		for i, m := range matches {
			ids[i] = m.ID
		}
		sort.Strings(ids)
		amb := &AmbiguityDetail{
			StepID:       step.ID,
			Selector:     step.Selector,
			Role:         step.Role,
			Label:        step.Label,
			MatchCount:   len(matches),
			CandidateIDs: ids,
			Reason:       fmt.Sprintf("ambiguous UI: %d elements matched (%s)", len(matches), strings.Join(ids, ", ")),
		}
		return UIElement{}, amb, fmt.Errorf("%w: %s", ErrAmbiguousUI, amb.Reason)
	}
	return matches[0], nil, nil
}
