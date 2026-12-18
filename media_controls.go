package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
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

	"github.com/khoipm06/continuant/policy"
)

const (
	controlsStoreFileLimit   = 4 << 20
	controlsMaxBodyBytes     = 64 * 1024
	controlsMaxActivityItems = 200
	controlsMaxPasskeys      = 16
	controlsMaxTargets       = 64
	controlsMaxChallenges    = 64
	controlsChallengeTTL     = 2 * time.Minute
	controlsAssertionTTL     = 5 * time.Minute
)

type controlTarget struct {
	ID              string    `json:"id"`
	ConnectionID    string    `json:"connection_id"`
	ProviderAccount string    `json:"provider_account"`
	Generation      uint64    `json:"generation"`
	Label           string    `json:"label"`
	Kind            string    `json:"kind"`   // browser | device | console | push
	Status          string    `json:"status"` // active | stopped | replaced | revoked
	UpdatedAt       time.Time `json:"updated_at"`
}

type controlTakeoverState struct {
	Active       bool      `json:"active"`
	Mode         string    `json:"mode"` // handback | observe | takeover
	TargetID     string    `json:"target_id,omitempty"`
	TargetLabel  string    `json:"target_label,omitempty"`
	ConnectionID string    `json:"connection_id,omitempty"`
	Account      string    `json:"provider_account,omitempty"`
	Generation   uint64    `json:"generation,omitempty"`
	Reason       string    `json:"reason,omitempty"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type controlActivityEvent struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"`
	Summary string    `json:"summary"`
	At      time.Time `json:"at"`
}

type passkeyRecord struct {
	ID         string     `json:"id"`
	Label      string     `json:"label"`
	RPID       string     `json:"rp_id"`
	PubKeyX    string     `json:"pub_x"` // base64url 32 bytes
	PubKeyY    string     `json:"pub_y"` // base64url 32 bytes
	SignCount  uint32     `json:"sign_count"`
	Revoked    bool       `json:"revoked,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

type passkeyView struct {
	ID         string     `json:"id"`
	Label      string     `json:"label"`
	RPID       string     `json:"rp_id"`
	SignCount  uint32     `json:"sign_count"`
	Revoked    bool       `json:"revoked,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

type webauthnChallenge struct {
	Challenge string
	Kind      string // register | assert
	Purpose   string
	RPID      string
	Origin    string
	ExpiresAt time.Time
}

type verifiedAssertion struct {
	ID        string
	PasskeyID string
	Purpose   string
	ExpiresAt time.Time
	Used      bool
}

type controlsDiskState struct {
	EmergencyStopped   bool                   `json:"emergency_stopped"`
	EmergencyStoppedAt *time.Time             `json:"emergency_stopped_at,omitempty"`
	Generations        map[string]uint64      `json:"generations"`
	Targets            []controlTarget        `json:"targets"`
	Passkeys           []passkeyRecord        `json:"passkeys"`
	Activity           []controlActivityEvent `json:"activity"`
}

type controlsReceiptView struct {
	IntentID    string    `json:"intent_id"`
	Digest      string    `json:"digest"`
	Status      string    `json:"status"`
	DisplayText string    `json:"display_text"`
	Outcome     string    `json:"outcome,omitempty"`
	Updated     time.Time `json:"updated"`
}

type controlsStateResponse struct {
	EmergencyStopped   bool                   `json:"emergency_stopped"`
	EmergencyStoppedAt *time.Time             `json:"emergency_stopped_at,omitempty"`
	RemoteInputEnabled bool                   `json:"remote_input_enabled"`
	PasskeyRequired    bool                   `json:"passkey_required"`
	Takeover           controlTakeoverState   `json:"takeover"`
	Targets            []controlTarget        `json:"targets"`
	Passkeys           []passkeyView          `json:"passkeys"`
	Receipts           []controlsReceiptView  `json:"receipts"`
	Activity           []controlActivityEvent `json:"activity"`
}

type controlsManager struct {
	mu                  sync.Mutex
	path                string
	now                 func() time.Time
	actions             *policy.Store
	passkeysMgr         *ownerPasskeyManager
	requireUV           bool
	trustProxyHeaders   bool
	allowedOrigins      map[string]struct{}
	onStopMedia         func() int
	onStopAll           func() error
	onRevokeConn        func(connectionID string) error
	onTakeoverStart     func(target controlTarget)
	onTakeoverHandback  func(reason string)
	onReplaceConnection func(connectionID, account, label string, generation uint64)

	emergencyStopped   bool
	emergencyStoppedAt *time.Time
	takeover           controlTakeoverState // Always starts in handback/inactive on startup!
	generations        map[string]uint64
	targets            map[string]controlTarget
	passkeys           map[string]passkeyRecord
	activity           []controlActivityEvent
	challenges         map[string]webauthnChallenge
	assertions         map[string]verifiedAssertion
}

func newControlsManager(dir string, cfg MediaMountConfig, actions *policy.Store, onStopMedia func() int) (*controlsManager, error) {
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	allowed := make(map[string]struct{}, len(cfg.AllowedOrigins))
	for _, raw := range cfg.AllowedOrigins {
		if norm := normalizeOrigin(raw); norm != "" {
			allowed[norm] = struct{}{}
		}
	}
	m := &controlsManager{
		path:                filepath.Join(dir, "controls.json"),
		now:                 nowFn,
		actions:             actions,
		passkeysMgr:         cfg.Passkeys,
		requireUV:           cfg.RequirePasskeyUV,
		trustProxyHeaders:   cfg.TrustProxyHeaders,
		allowedOrigins:      allowed,
		onStopMedia:         onStopMedia,
		onStopAll:           cfg.OnStopAll,
		onRevokeConn:        cfg.OnRevokeSession,
		onTakeoverStart:     cfg.OnTakeoverStart,
		onTakeoverHandback:  cfg.OnTakeoverHandback,
		onReplaceConnection: cfg.OnReplaceConnection,
		takeover: controlTakeoverState{
			Active:    false,
			Mode:      "handback",
			UpdatedAt: nowFn().UTC(),
		},
		generations: make(map[string]uint64),
		targets:     make(map[string]controlTarget),
		passkeys:    make(map[string]passkeyRecord),
		challenges:  make(map[string]webauthnChallenge),
		assertions:  make(map[string]verifiedAssertion),
	}
	if err := m.load(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *controlsManager) load() error {
	fi, err := os.Lstat(m.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat controls store: %w", err)
	}
	if err := mediaCheckOwnedRegularFile(fi, "controls store"); err != nil {
		return err
	}
	f, err := os.OpenFile(m.path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open controls store: %w", err)
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	if err := mediaCheckOwnedRegularFile(opened, "controls store"); err != nil {
		return err
	}
	var disk controlsDiskState
	dec := json.NewDecoder(io.LimitReader(f, controlsStoreFileLimit+1))
	if err := dec.Decode(&disk); err != nil {
		return fmt.Errorf("decode controls store: %w", err)
	}
	if opened.Size() > controlsStoreFileLimit || dec.Decode(new(any)) != io.EOF {
		return errors.New("invalid controls store size or trailing data")
	}
	m.emergencyStopped = disk.EmergencyStopped
	m.emergencyStoppedAt = disk.EmergencyStoppedAt
	for k, v := range disk.Generations {
		m.generations[k] = v
	}
	for _, t := range disk.Targets {
		if t.ID != "" {
			m.targets[t.ID] = t
		}
	}
	for _, p := range disk.Passkeys {
		if p.ID != "" {
			m.passkeys[p.ID] = p
		}
	}
	m.activity = disk.Activity
	// Safety invariant: remote input / takeover is NEVER automatically active after restart.
	m.takeover = controlTakeoverState{
		Active:    false,
		Mode:      "handback",
		UpdatedAt: m.now().UTC(),
	}
	return nil
}

func (m *controlsManager) persistLocked() error {
	targets := make([]controlTarget, 0, len(m.targets))
	for _, t := range m.targets {
		targets = append(targets, t)
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].ID < targets[j].ID })

	passkeys := make([]passkeyRecord, 0, len(m.passkeys))
	for _, p := range m.passkeys {
		passkeys = append(passkeys, p)
	}
	sort.Slice(passkeys, func(i, j int) bool { return passkeys[i].CreatedAt.Before(passkeys[j].CreatedAt) })

	if len(m.activity) > controlsMaxActivityItems {
		m.activity = m.activity[len(m.activity)-controlsMaxActivityItems:]
	}
	disk := controlsDiskState{
		EmergencyStopped:   m.emergencyStopped,
		EmergencyStoppedAt: m.emergencyStoppedAt,
		Generations:        m.generations,
		Targets:            targets,
		Passkeys:           passkeys,
		Activity:           m.activity,
	}
	b, err := json.Marshal(disk)
	if err != nil {
		return err
	}
	if len(b)+1 > controlsStoreFileLimit {
		return errors.New("controls store full")
	}
	return mediaAtomicWriteFile(m.path, append(b, '\n'))
}

func (m *controlsManager) recordActivity(kind, summary string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.appendActivityLocked(kind, summary)
	_ = m.persistLocked()
}

func (m *controlsManager) appendActivityLocked(kind, summary string) {
	id, err := mediaRandomID(8)
	if err != nil {
		id = fmt.Sprintf("evt-%d", m.now().UnixNano())
	}
	m.activity = append(m.activity, controlActivityEvent{
		ID:      id,
		Kind:    kind,
		Summary: truncateUTF8(strings.TrimSpace(summary), 240),
		At:      m.now().UTC(),
	})
	if len(m.activity) > controlsMaxActivityItems {
		m.activity = m.activity[len(m.activity)-controlsMaxActivityItems:]
	}
}

func (m *controlsManager) hasActivePasskeysLocked() bool {
	if m.passkeysMgr != nil {
		return m.passkeysMgr.ActiveCount() > 0
	}
	for _, p := range m.passkeys {
		if !p.Revoked {
			return true
		}
	}
	return false
}

func (m *controlsManager) purgeAssertionsForPasskey(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for aid, a := range m.assertions {
		if a.PasskeyID == id {
			delete(m.assertions, aid)
		}
	}
}

// requireStepUpIfPasskeysRegistered verifies a fresh passkey assertion when passkeys exist.
func (m *controlsManager) requireStepUpIfPasskeysRegistered(assertionID, expectedPurpose string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.hasActivePasskeysLocked() {
		return nil
	}
	return m.consumeAssertionLocked(assertionID, expectedPurpose)
}

func (m *controlsManager) consumeAssertionLocked(assertionID, expectedPurpose string) error {
	now := m.now().UTC()
	for id, a := range m.assertions {
		if !a.ExpiresAt.After(now) || a.Used {
			delete(m.assertions, id)
		}
	}
	assertionID = strings.TrimSpace(assertionID)
	if assertionID == "" {
		return errors.New("passkey verification required for this control")
	}
	a, ok := m.assertions[assertionID]
	if !ok || a.Used || !a.ExpiresAt.After(now) {
		return errors.New("passkey verification missing or expired")
	}
	if expectedPurpose != "" && a.Purpose != expectedPurpose {
		return errors.New("passkey verification does not match requested control")
	}
	if m.passkeysMgr != nil {
		if !m.passkeysMgr.IsCredentialActive(a.PasskeyID) {
			return errors.New("passkey was revoked")
		}
	} else {
		pk, ok := m.passkeys[a.PasskeyID]
		if !ok || pk.Revoked {
			return errors.New("passkey was revoked")
		}
	}
	a.Used = true
	m.assertions[assertionID] = a
	return nil
}

func (m *controlsManager) stateViewLocked() controlsStateResponse {
	targets := make([]controlTarget, 0, len(m.targets))
	for _, t := range m.targets {
		targets = append(targets, t)
	}
	sort.Slice(targets, func(i, j int) bool {
		if targets[i].Status != targets[j].Status {
			return targets[i].Status < targets[j].Status
		}
		return targets[i].ID < targets[j].ID
	})

	var pks []passkeyView
	if m.passkeysMgr != nil {
		pks = m.passkeysMgr.ListPasskeyViews()
	} else {
		pks = make([]passkeyView, 0, len(m.passkeys))
		for _, p := range m.passkeys {
			pks = append(pks, passkeyView{
				ID:         p.ID,
				Label:      p.Label,
				RPID:       p.RPID,
				SignCount:  p.SignCount,
				Revoked:    p.Revoked,
				CreatedAt:  p.CreatedAt,
				LastUsedAt: p.LastUsedAt,
			})
		}
		sort.Slice(pks, func(i, j int) bool { return pks[i].CreatedAt.Before(pks[j].CreatedAt) })
	}

	var receipts []controlsReceiptView
	if m.actions != nil {
		snap := m.actions.Snapshot()
		receipts = make([]controlsReceiptView, 0, len(snap))
		for _, r := range snap {
			display := r.Status
			if r.Status == "pending" {
				display = "Delivery unconfirmed"
			}
			receipts = append(receipts, controlsReceiptView{
				IntentID:    r.IntentID,
				Digest:      r.Digest,
				Status:      r.Status,
				DisplayText: display,
				Outcome:     r.Outcome,
				Updated:     r.Updated,
			})
		}
	} else {
		receipts = []controlsReceiptView{}
	}

	act := make([]controlActivityEvent, len(m.activity))
	for i := range m.activity {
		act[len(m.activity)-1-i] = m.activity[i] // newest first
	}

	return controlsStateResponse{
		EmergencyStopped:   m.emergencyStopped,
		EmergencyStoppedAt: m.emergencyStoppedAt,
		RemoteInputEnabled: m.takeover.Active && m.takeover.Mode == "takeover",
		PasskeyRequired:    m.hasActivePasskeysLocked(),
		Takeover:           m.takeover,
		Targets:            targets,
		Passkeys:           pks,
		Receipts:           receipts,
		Activity:           act,
	}
}

func (m *controlsManager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/api/controls/state":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			mediaWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		m.mu.Lock()
		view := m.stateViewLocked()
		m.mu.Unlock()
		mediaWriteJSON(w, http.StatusOK, view)

	case p == "/api/controls/stop":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			mediaWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		m.handleEmergencyStop(w, r)

	case p == "/api/controls/takeover":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			mediaWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		m.handleTakeover(w, r)

	case p == "/api/controls/connections/register":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			mediaWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		m.handleRegisterConnection(w, r)

	case strings.HasPrefix(p, "/api/controls/connections/"):
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			mediaWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		parts := strings.Split(strings.Trim(strings.TrimPrefix(p, "/api/controls/connections/"), "/"), "/")
		if len(parts) != 2 || parts[0] == "" {
			mediaWriteJSONError(w, http.StatusNotFound, "not found")
			return
		}
		switch parts[1] {
		case "replace":
			m.handleReplaceConnection(w, r, parts[0])
		case "revoke":
			m.handleRevokeConnection(w, parts[0])
		default:
			mediaWriteJSONError(w, http.StatusNotFound, "not found")
		}

	case p == "/api/controls/reconcile":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			mediaWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		m.handleReconcileReceipt(w, r)

	case p == "/api/controls/passkeys":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			mediaWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		m.mu.Lock()
		view := m.stateViewLocked().Passkeys
		m.mu.Unlock()
		mediaWriteJSON(w, http.StatusOK, view)

	case p == "/api/controls/passkeys/register/options":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			mediaWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		m.handlePasskeyRegisterOptions(w, r)

	case p == "/api/controls/passkeys/register/verify":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			mediaWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		m.handlePasskeyRegisterVerify(w, r)

	case p == "/api/controls/passkeys/assert/options":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			mediaWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		m.handlePasskeyAssertOptions(w, r)

	case p == "/api/controls/passkeys/assert/verify":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			mediaWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		m.handlePasskeyAssertVerify(w, r)

	case strings.HasPrefix(p, "/api/controls/passkeys/"):
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			mediaWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		parts := strings.Split(strings.Trim(strings.TrimPrefix(p, "/api/controls/passkeys/"), "/"), "/")
		if len(parts) == 2 && parts[0] != "" && parts[1] == "revoke" {
			m.handlePasskeyRevoke(w, parts[0])
			return
		}
		mediaWriteJSONError(w, http.StatusNotFound, "not found")

	default:
		mediaWriteJSONError(w, http.StatusNotFound, "not found")
	}
}

func (m *controlsManager) handleEmergencyStop(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength > 0 {
		_ = mediaDecodeJSONBody(w, r, controlsMaxBodyBytes, &req)
	}
	stoppedSessions := 0
	if m.onStopMedia != nil {
		stoppedSessions = m.onStopMedia()
	}
	var hookErr error
	if m.onStopAll != nil {
		hookErr = m.onStopAll()
	}

	m.mu.Lock()
	now := m.now().UTC()
	m.emergencyStopped = true
	m.emergencyStoppedAt = &now
	m.takeover = controlTakeoverState{
		Active:    false,
		Mode:      "handback",
		Reason:    sanitizeLabel(req.Reason, "Owner emergency stop", 120),
		UpdatedAt: now,
	}
	m.appendActivityLocked("emergency_stop", fmt.Sprintf("Emergency stop triggered (%d media session(s) halted, takeover handed back)", stoppedSessions))
	_ = m.persistLocked()
	view := m.stateViewLocked()
	m.mu.Unlock()

	if hookErr != nil {
		mediaWriteJSON(w, http.StatusOK, map[string]any{
			"state":            view,
			"stopped_sessions": stoppedSessions,
			"warning":          hookErr.Error(),
		})
		return
	}
	mediaWriteJSON(w, http.StatusOK, view)
}

type takeoverRequest struct {
	Action       string `json:"action"` // handback | select_target | start | clear_stop
	TargetID     string `json:"target_id"`
	ConnectionID string `json:"connection_id"`
	Generation   uint64 `json:"generation"`
	Confirm      bool   `json:"confirm"`
	Reason       string `json:"reason"`
	AssertionID  string `json:"assertion_id"`
}

func (m *controlsManager) handleTakeover(w http.ResponseWriter, r *http.Request) {
	var req takeoverRequest
	if err := mediaDecodeJSONBody(w, r, controlsMaxBodyBytes, &req); err != nil {
		mediaWriteDecodeError(w, err)
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	m.mu.Lock()
	now := m.now().UTC()

	switch action {
	case "handback":
		reason := sanitizeLabel(req.Reason, "Owner handback", 120)
		m.takeover = controlTakeoverState{
			Active:       false,
			Mode:         "handback",
			TargetID:     m.takeover.TargetID,
			TargetLabel:  m.takeover.TargetLabel,
			ConnectionID: m.takeover.ConnectionID,
			Account:      m.takeover.Account,
			Generation:   m.takeover.Generation,
			Reason:       reason,
			UpdatedAt:    now,
		}
		m.appendActivityLocked("takeover_handback", "Control handed back; remote input stopped")
		_ = m.persistLocked()
		view := m.stateViewLocked()
		hook := m.onTakeoverHandback
		m.mu.Unlock()
		if hook != nil {
			hook(reason)
		}
		mediaWriteJSON(w, http.StatusOK, view)
		return

	case "clear_stop":
		m.emergencyStopped = false
		m.emergencyStoppedAt = nil
		m.appendActivityLocked("stop_cleared", "Emergency stop cleared by owner")
		_ = m.persistLocked()
		view := m.stateViewLocked()
		m.mu.Unlock()
		mediaWriteJSON(w, http.StatusOK, view)
		return

	case "select_target":
		target, ok := m.targets[strings.TrimSpace(req.TargetID)]
		if !ok {
			m.mu.Unlock()
			mediaWriteJSONError(w, http.StatusNotFound, "target not found")
			return
		}
		if target.Status != "active" {
			m.mu.Unlock()
			mediaWriteJSONError(w, http.StatusConflict, "target is no longer active ("+target.Status+"); select a current target")
			return
		}
		curGen := m.generations[target.ConnectionID]
		if curGen != 0 && target.Generation != curGen {
			m.mu.Unlock()
			mediaWriteJSONError(w, http.StatusConflict, "target generation is stale; reselect replacement target")
			return
		}
		if req.Generation != 0 && req.Generation != target.Generation {
			m.mu.Unlock()
			mediaWriteJSONError(w, http.StatusConflict, "requested generation does not match active target")
			return
		}
		m.emergencyStopped = false
		m.emergencyStoppedAt = nil
		m.takeover = controlTakeoverState{
			Active:       false,
			Mode:         "observe",
			TargetID:     target.ID,
			TargetLabel:  target.Label,
			ConnectionID: target.ConnectionID,
			Account:      target.ProviderAccount,
			Generation:   target.Generation,
			Reason:       "Target selected (observe only)",
			UpdatedAt:    now,
		}
		m.appendActivityLocked("target_selected", fmt.Sprintf("Selected target %s (%s gen %d) in observe mode", target.Label, target.ConnectionID, target.Generation))
		_ = m.persistLocked()
		view := m.stateViewLocked()
		m.mu.Unlock()
		mediaWriteJSON(w, http.StatusOK, view)
		return

	case "start":
		if !req.Confirm {
			m.mu.Unlock()
			mediaWriteJSONError(w, http.StatusBadRequest, "explicit confirmation is required to start live takeover")
			return
		}
		if m.emergencyStopped {
			m.mu.Unlock()
			mediaWriteJSONError(w, http.StatusConflict, "emergency stop is active; select a target first")
			return
		}
		targetID := strings.TrimSpace(req.TargetID)
		if targetID == "" {
			targetID = m.takeover.TargetID
		}
		target, ok := m.targets[targetID]
		if !ok {
			m.mu.Unlock()
			mediaWriteJSONError(w, http.StatusBadRequest, "select a valid target before starting takeover")
			return
		}
		if target.Status != "active" {
			m.mu.Unlock()
			mediaWriteJSONError(w, http.StatusConflict, "target stopped or replaced; fresh target selection required")
			return
		}
		curGen := m.generations[target.ConnectionID]
		if curGen != 0 && target.Generation != curGen {
			m.mu.Unlock()
			mediaWriteJSONError(w, http.StatusConflict, "connection generation changed; fresh selection required")
			return
		}
		if req.Generation != 0 && req.Generation != target.Generation {
			m.mu.Unlock()
			mediaWriteJSONError(w, http.StatusConflict, "stale target generation")
			return
		}
		if m.hasActivePasskeysLocked() {
			if err := m.consumeAssertionLocked(req.AssertionID, "takeover"); err != nil {
				m.mu.Unlock()
				mediaWriteJSONError(w, http.StatusForbidden, err.Error())
				return
			}
		}
		m.takeover = controlTakeoverState{
			Active:       true,
			Mode:         "takeover",
			TargetID:     target.ID,
			TargetLabel:  target.Label,
			ConnectionID: target.ConnectionID,
			Account:      target.ProviderAccount,
			Generation:   target.Generation,
			Reason:       sanitizeLabel(req.Reason, "Owner live takeover", 120),
			UpdatedAt:    now,
		}
		m.appendActivityLocked("takeover_started", fmt.Sprintf("Live takeover started for %s (%s gen %d)", target.Label, target.ConnectionID, target.Generation))
		_ = m.persistLocked()
		view := m.stateViewLocked()
		hook := m.onTakeoverStart
		m.mu.Unlock()
		if hook != nil {
			hook(target)
		}
		mediaWriteJSON(w, http.StatusOK, view)
		return

	default:
		m.mu.Unlock()
		mediaWriteJSONError(w, http.StatusBadRequest, "action must be handback, select_target, start, or clear_stop")
	}
}

type registerConnectionRequest struct {
	ID              string `json:"id"`
	ConnectionID    string `json:"connection_id"`
	ProviderAccount string `json:"provider_account"`
	Label           string `json:"label"`
	Kind            string `json:"kind"`
}

func (m *controlsManager) handleRegisterConnection(w http.ResponseWriter, r *http.Request) {
	var req registerConnectionRequest
	if err := mediaDecodeJSONBody(w, r, controlsMaxBodyBytes, &req); err != nil {
		mediaWriteDecodeError(w, err)
		return
	}
	connID := strings.TrimSpace(req.ConnectionID)
	account := strings.TrimSpace(req.ProviderAccount)
	if connID == "" || account == "" {
		mediaWriteJSONError(w, http.StatusBadRequest, "connection_id and provider_account are required")
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	switch kind {
	case "browser", "device", "console", "push":
	default:
		kind = "console"
	}
	label := sanitizeLabel(req.Label, connID, 80)

	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.targets) >= controlsMaxTargets {
		mediaWriteJSONError(w, http.StatusTooManyRequests, "target limit reached")
		return
	}
	now := m.now().UTC()
	gen := m.generations[connID]
	replaced := false
	if gen == 0 {
		gen = 1
	} else {
		// If an active target already exists on this connection with a different provider account,
		// advance generation and halt any active takeover immediately.
		for id, existing := range m.targets {
			if existing.ConnectionID == connID && existing.Status == "active" && existing.ProviderAccount != account {
				existing.Status = "replaced"
				existing.UpdatedAt = now
				m.targets[id] = existing
				replaced = true
			}
		}
		if replaced {
			gen++
			if m.takeover.ConnectionID == connID {
				m.takeover.Active = false
				m.takeover.Mode = "handback"
				m.takeover.Reason = "Stopped: connection account replaced; reselection required"
				m.takeover.UpdatedAt = now
			}
		}
	}
	m.generations[connID] = gen
	if m.actions != nil {
		if replaced {
			if _, b, err := m.actions.ReplaceConnection(connID, account, label, "", ""); err == nil && b.Generation > gen {
				gen = b.Generation
				m.generations[connID] = gen
			}
		} else {
			if b, err := m.actions.BindConnection(connID, account, label, "", ""); err == nil && b.Generation > gen {
				gen = b.Generation
				m.generations[connID] = gen
			}
		}
	}
	id := strings.TrimSpace(req.ID)
	if id == "" || replaced {
		var err error
		id, err = mediaRandomID(8)
		if err != nil {
			mediaWriteJSONError(w, http.StatusInternalServerError, "could not create target id")
			return
		}
	}
	target := controlTarget{
		ID:              id,
		ConnectionID:    connID,
		ProviderAccount: account,
		Generation:      gen,
		Label:           label,
		Kind:            kind,
		Status:          "active",
		UpdatedAt:       now,
	}
	m.targets[id] = target
	if replaced {
		m.appendActivityLocked("connection_replaced", fmt.Sprintf("Connection %s replaced (gen %d); active control halted and reselection required", connID, gen))
	} else {
		m.appendActivityLocked("connection_registered", fmt.Sprintf("Registered target %s (%s gen %d)", label, connID, gen))
	}
	if err := m.persistLocked(); err != nil {
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not persist connection")
		return
	}
	mediaWriteJSON(w, http.StatusCreated, target)
}

func (m *controlsManager) handleReplaceConnection(w http.ResponseWriter, r *http.Request, connID string) {
	var req struct {
		ProviderAccount string `json:"provider_account"`
		Label           string `json:"label"`
	}
	if err := mediaDecodeJSONBody(w, r, controlsMaxBodyBytes, &req); err != nil {
		mediaWriteDecodeError(w, err)
		return
	}
	account := strings.TrimSpace(req.ProviderAccount)
	if account == "" {
		mediaWriteJSONError(w, http.StatusBadRequest, "provider_account is required")
		return
	}
	m.mu.Lock()
	now := m.now().UTC()
	curGen := m.generations[connID]
	if curGen == 0 {
		m.mu.Unlock()
		mediaWriteJSONError(w, http.StatusNotFound, "connection not found")
		return
	}
	kind := "console"
	label := sanitizeLabel(req.Label, connID, 80)
	for id, t := range m.targets {
		if t.ConnectionID == connID && t.Status == "active" {
			kind = t.Kind
			if req.Label == "" {
				label = t.Label
			}
			t.Status = "replaced"
			t.UpdatedAt = now
			m.targets[id] = t
		}
	}
	nextGen := curGen + 1
	m.generations[connID] = nextGen
	if m.actions != nil {
		if _, b, err := m.actions.ReplaceConnection(connID, account, label, "", ""); err == nil && b.Generation > nextGen {
			nextGen = b.Generation
			m.generations[connID] = nextGen
		}
	}
	if m.takeover.ConnectionID == connID {
		m.takeover.Active = false
		m.takeover.Mode = "handback"
		m.takeover.Reason = "Stopped: connection account replaced; fresh selection required"
		m.takeover.UpdatedAt = now
	}
	newID, err := mediaRandomID(8)
	if err != nil {
		m.mu.Unlock()
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not create replacement target id")
		return
	}
	replacement := controlTarget{
		ID:              newID,
		ConnectionID:    connID,
		ProviderAccount: account,
		Generation:      nextGen,
		Label:           label,
		Kind:            kind,
		Status:          "active",
		UpdatedAt:       now,
	}
	m.targets[newID] = replacement
	m.appendActivityLocked("connection_replaced", fmt.Sprintf("Connection %s replaced -> gen %d; halted takeover and invalidated prior generation", connID, nextGen))
	if err := m.persistLocked(); err != nil {
		m.mu.Unlock()
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not persist connection replacement")
		return
	}
	view := m.stateViewLocked()
	hook := m.onReplaceConnection
	m.mu.Unlock()
	if hook != nil {
		hook(connID, account, label, nextGen)
	}
	mediaWriteJSON(w, http.StatusOK, map[string]any{
		"replacement": replacement,
		"state":       view,
	})
}

func (m *controlsManager) handleRevokeConnection(w http.ResponseWriter, connID string) {
	m.mu.Lock()
	now := m.now().UTC()
	found := false
	for id, t := range m.targets {
		if t.ConnectionID == connID || t.ID == connID {
			t.Status = "revoked"
			t.UpdatedAt = now
			m.targets[id] = t
			connID = t.ConnectionID
			found = true
		}
	}
	if !found {
		m.mu.Unlock()
		mediaWriteJSONError(w, http.StatusNotFound, "connection not found")
		return
	}
	m.generations[connID] = m.generations[connID] + 1
	if m.actions != nil {
		if b, err := m.actions.RevokeConnection(connID); err == nil && b.Generation > m.generations[connID] {
			m.generations[connID] = b.Generation
		}
	}
	if m.takeover.ConnectionID == connID {
		m.takeover.Active = false
		m.takeover.Mode = "handback"
		m.takeover.Reason = "Stopped: connection revoked"
		m.takeover.UpdatedAt = now
	}
	m.appendActivityLocked("connection_revoked", fmt.Sprintf("Revoked connection %s (now gen %d)", connID, m.generations[connID]))
	_ = m.persistLocked()
	view := m.stateViewLocked()
	hook := m.onRevokeConn
	m.mu.Unlock()

	if hook != nil {
		_ = hook(connID)
	}
	mediaWriteJSON(w, http.StatusOK, view)
}

func (m *controlsManager) recordExternalEmergencyStop(reason string, stoppedSessions int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now().UTC()
	m.emergencyStopped = true
	m.emergencyStoppedAt = &now
	m.takeover = controlTakeoverState{
		Active:    false,
		Mode:      "handback",
		Reason:    sanitizeLabel(reason, "Owner emergency stop", 120),
		UpdatedAt: now,
	}
	m.appendActivityLocked("emergency_stop", fmt.Sprintf("Emergency stop triggered (%d media session(s) halted, takeover handed back)", stoppedSessions))
	_ = m.persistLocked()
}

func (m *controlsManager) syncConnectionRevoked(connID string, generation uint64) {
	connID = strings.TrimSpace(connID)
	if connID == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now().UTC()
	changed := false
	for id, t := range m.targets {
		if t.ConnectionID == connID && t.Status != "revoked" {
			t.Status = "revoked"
			t.UpdatedAt = now
			m.targets[id] = t
			changed = true
		}
	}
	if generation > m.generations[connID] {
		m.generations[connID] = generation
		changed = true
	}
	if m.takeover.ConnectionID == connID && (m.takeover.Active || m.takeover.Mode != "handback") {
		m.takeover.Active = false
		m.takeover.Mode = "handback"
		m.takeover.Reason = "Stopped: connection revoked"
		m.takeover.UpdatedAt = now
		changed = true
	}
	if changed {
		m.appendActivityLocked("connection_revoked", fmt.Sprintf("Synced revocation for connection %s (gen %d)", connID, m.generations[connID]))
		_ = m.persistLocked()
	}
}

func (m *controlsManager) syncConnectionReplaced(connID, account, label string, generation uint64) {
	connID = strings.TrimSpace(connID)
	if connID == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now().UTC()
	changed := false
	for id, t := range m.targets {
		if t.ConnectionID == connID && t.Status == "active" {
			t.Status = "replaced"
			t.UpdatedAt = now
			m.targets[id] = t
			changed = true
		}
	}
	if generation > m.generations[connID] {
		m.generations[connID] = generation
		changed = true
	}
	if m.takeover.ConnectionID == connID && (m.takeover.Active || m.takeover.Mode != "handback") {
		m.takeover.Active = false
		m.takeover.Mode = "handback"
		m.takeover.Reason = "Stopped: connection account replaced; fresh selection required"
		m.takeover.UpdatedAt = now
		changed = true
	}
	if changed {
		detail := fmt.Sprintf("Synced replacement for connection %s (gen %d)", connID, m.generations[connID])
		if strings.TrimSpace(account) != "" {
			detail += fmt.Sprintf(" account %s", sanitizeLabel(account, "", 64))
		}
		if strings.TrimSpace(label) != "" {
			detail += fmt.Sprintf(" (%s)", sanitizeLabel(label, "", 64))
		}
		m.appendActivityLocked("connection_replaced", detail)
		_ = m.persistLocked()
	}
}

func (m *controlsManager) handleReconcileReceipt(w http.ResponseWriter, r *http.Request) {
	if m.actions == nil {
		mediaWriteJSONError(w, http.StatusNotFound, "policy receipt store unavailable")
		return
	}
	var req struct {
		IntentID string `json:"intent_id"`
		Outcome  string `json:"outcome"`
		Evidence string `json:"evidence"`
	}
	if err := mediaDecodeJSONBody(w, r, controlsMaxBodyBytes, &req); err != nil {
		mediaWriteDecodeError(w, err)
		return
	}
	intentID := strings.TrimSpace(req.IntentID)
	outcome := strings.TrimSpace(req.Outcome)
	evidence := strings.TrimSpace(req.Evidence)
	if intentID == "" || outcome == "" {
		mediaWriteJSONError(w, http.StatusBadRequest, "intent_id and outcome are required")
		return
	}
	if evidence == "" {
		mediaWriteJSONError(w, http.StatusConflict, "provider evidence is required to reconcile Delivery unconfirmed")
		return
	}
	rec, err := m.actions.ReconcileOwner(intentID, outcome, []byte(evidence))
	if err != nil {
		switch {
		case errors.Is(err, policy.ErrNotFound):
			mediaWriteJSONError(w, http.StatusNotFound, "receipt not found")
		case errors.Is(err, policy.ErrUnknownOutcome):
			mediaWriteJSONError(w, http.StatusConflict, err.Error())
		default:
			mediaWriteJSONError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	m.recordActivity("receipt_reconciled", fmt.Sprintf("Reconciled intent %s from provider evidence (%s)", intentID, outcome))
	mediaWriteJSON(w, http.StatusOK, rec)
}

// --- WebAuthn / Passkey (Go stdlib ES256 P-256 + minimal bounded RFC 8949 CBOR) ---

func normalizeOrigin(raw string) string {
	clean, err := pkCanonicalOrigin(raw)
	if err != nil {
		return ""
	}
	return clean
}

func (m *controlsManager) resolveOriginAndRPID(r *http.Request) (string, string, error) {
	reqOriginHeader := strings.TrimSpace(r.Header.Get("Origin"))
	reqHost := strings.TrimSpace(r.Host)
	origin := normalizeOrigin(reqOriginHeader)
	if reqOriginHeader != "" && origin == "" {
		return "", "", errors.New("invalid WebAuthn origin")
	}
	if origin == "" && reqHost != "" {
		scheme := "http"
		if pkRequestIsHTTPS(r, m.trustProxyHeaders) {
			scheme = "https"
		}
		origin = normalizeOrigin(scheme + "://" + reqHost)
	}
	if origin == "" {
		return "", "", errors.New("could not determine WebAuthn origin")
	}
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		return "", "", errors.New("invalid WebAuthn origin")
	}
	rpID := strings.ToLower(u.Hostname())
	if len(m.allowedOrigins) > 0 {
		if _, ok := m.allowedOrigins[origin]; !ok {
			return "", "", errors.New("origin is not in allowed WebAuthn origins")
		}
	} else {
		if u.Scheme != "https" && !pkIsLoopbackHost(rpID) {
			return "", "", errors.New("WebAuthn requires https for non-loopback origins")
		}
		if reqHost == "" {
			return "", "", errors.New("WebAuthn origin host mismatch")
		}
		wantHostPort, err := pkCanonicalHostPort(u.Scheme, reqHost)
		if err != nil {
			return "", "", errors.New("WebAuthn origin host mismatch")
		}
		gotHostPort, err := pkCanonicalHostPort(u.Scheme, u.Host)
		if err != nil || gotHostPort != wantHostPort {
			return "", "", errors.New("WebAuthn origin host mismatch")
		}
	}
	if ip := net.ParseIP(rpID); ip != nil && !ip.IsLoopback() {
		return "", "", errors.New("WebAuthn requires a domain name or loopback host")
	}
	return origin, rpID, nil
}

func writeControlsPKError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errPKNotFound), errors.Is(err, errPKNoActivePasskey):
		mediaWriteJSONError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, errPKDuplicate):
		mediaWriteJSONError(w, http.StatusConflict, err.Error())
	case errors.Is(err, errPKLimit):
		mediaWriteJSONError(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, errPKChallenge), errors.Is(err, errPKOrigin), errors.Is(err, errPKRPID), errors.Is(err, errPKSignature), errors.Is(err, errPKSignCount):
		mediaWriteJSONError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, errPKInvalid):
		mediaWriteJSONError(w, http.StatusBadRequest, err.Error())
	default:
		mediaWriteJSONError(w, http.StatusInternalServerError, err.Error())
	}
}

func (m *controlsManager) pruneChallengesLocked(now time.Time) {
	for ch, rec := range m.challenges {
		if !rec.ExpiresAt.After(now) {
			delete(m.challenges, ch)
		}
	}
	if len(m.challenges) >= controlsMaxChallenges {
		// Evict oldest entries if cap reached.
		keys := make([]string, 0, len(m.challenges))
		for k := range m.challenges {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return m.challenges[keys[i]].ExpiresAt.Before(m.challenges[keys[j]].ExpiresAt)
		})
		for i := 0; i < len(keys)/2; i++ {
			delete(m.challenges, keys[i])
		}
	}
}

func (m *controlsManager) handlePasskeyRegisterOptions(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Label string `json:"label"`
	}
	if r.ContentLength > 0 {
		if err := mediaDecodeJSONBody(w, r, controlsMaxBodyBytes, &req); err != nil {
			mediaWriteDecodeError(w, err)
			return
		}
	}
	if m.passkeysMgr != nil {
		opts, err := m.passkeysMgr.BeginRegistration(r, req.Label)
		if err != nil {
			writeControlsPKError(w, err)
			return
		}
		mediaWriteJSON(w, http.StatusOK, opts)
		return
	}
	origin, rpID, err := m.resolveOriginAndRPID(r)
	if err != nil {
		mediaWriteJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	chHex, err := mediaRandomID(32)
	if err != nil {
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not create challenge")
		return
	}
	challengeB64 := base64.RawURLEncoding.EncodeToString([]byte(chHex[:32]))

	m.mu.Lock()
	now := m.now().UTC()
	m.pruneChallengesLocked(now)
	m.challenges[challengeB64] = webauthnChallenge{
		Challenge: challengeB64,
		Kind:      "register",
		RPID:      rpID,
		Origin:    origin,
		ExpiresAt: now.Add(controlsChallengeTTL),
	}
	exclude := make([]map[string]string, 0, len(m.passkeys))
	for _, p := range m.passkeys {
		if !p.Revoked {
			exclude = append(exclude, map[string]string{"type": "public-key", "id": p.ID})
		}
	}
	m.mu.Unlock()

	uv := "preferred"
	if m.requireUV {
		uv = "required"
	}
	mediaWriteJSON(w, http.StatusOK, map[string]any{
		"challenge": challengeB64,
		"rp": map[string]string{
			"name": "Continuant",
			"id":   rpID,
		},
		"user": map[string]string{
			"id":          base64.RawURLEncoding.EncodeToString([]byte("continuant-owner")),
			"name":        "owner",
			"displayName": "Continuant Owner",
		},
		"pubKeyCredParams": []map[string]any{
			{"type": "public-key", "alg": -7}, // ES256 (ECDSA P-256 + SHA-256)
		},
		"timeout": 120000,
		"authenticatorSelection": map[string]any{
			"residentKey":      "preferred",
			"userVerification": uv,
		},
		"attestation":        "none",
		"excludeCredentials": exclude,
	})
}

type passkeyRegisterVerifyRequest struct {
	ID                string `json:"id"`
	Label             string `json:"label"`
	ClientDataJSON    string `json:"client_data_json"`
	AttestationObject string `json:"attestation_object"`
	AuthenticatorData string `json:"authenticator_data"`
	PublicKeySPKI     string `json:"public_key_spki"`
}

func (m *controlsManager) handlePasskeyRegisterVerify(w http.ResponseWriter, r *http.Request) {
	var req passkeyRegisterVerifyRequest
	if err := mediaDecodeJSONBody(w, r, controlsMaxBodyBytes, &req); err != nil {
		mediaWriteDecodeError(w, err)
		return
	}
	if m.passkeysMgr != nil {
		view, err := m.passkeysMgr.FinishRegistration(r, pkRegisterFinishRequest{
			ID:                req.ID,
			Label:             req.Label,
			ClientDataJSON:    req.ClientDataJSON,
			AttestationObject: req.AttestationObject,
			AuthenticatorData: req.AuthenticatorData,
			PublicKey:         req.PublicKeySPKI,
		})
		if err != nil {
			writeControlsPKError(w, err)
			return
		}
		createdAt, _ := time.Parse(time.RFC3339, view.CreatedAt)
		m.recordActivity("passkey_registered", fmt.Sprintf("Registered passkey %q", view.Label))
		mediaWriteJSON(w, http.StatusCreated, passkeyView{
			ID:        view.ID,
			Label:     view.Label,
			RPID:      view.RPID,
			SignCount: view.SignCount,
			CreatedAt: createdAt,
		})
		return
	}
	reqOrigin, _, err := m.resolveOriginAndRPID(r)
	if err != nil {
		mediaWriteJSONError(w, http.StatusForbidden, err.Error())
		return
	}
	clientDataBytes, err := decodeBase64URLFlexible(req.ClientDataJSON)
	if err != nil {
		mediaWriteJSONError(w, http.StatusBadRequest, "invalid client_data_json")
		return
	}
	var clientData struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}
	if err := json.Unmarshal(clientDataBytes, &clientData); err != nil {
		mediaWriteJSONError(w, http.StatusBadRequest, "malformed clientDataJSON")
		return
	}
	if clientData.Type != "webauthn.create" {
		mediaWriteJSONError(w, http.StatusBadRequest, "unexpected clientDataJSON type")
		return
	}
	if clientData.CrossOrigin {
		mediaWriteJSONError(w, http.StatusForbidden, "cross-origin passkey registration rejected")
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now().UTC()
	ch, ok := m.challenges[clientData.Challenge]
	delete(m.challenges, clientData.Challenge) // single-use
	if !ok || ch.Kind != "register" || !ch.ExpiresAt.After(now) {
		mediaWriteJSONError(w, http.StatusForbidden, "registration challenge invalid or expired")
		return
	}
	if normalizeOrigin(clientData.Origin) != ch.Origin || reqOrigin != ch.Origin {
		mediaWriteJSONError(w, http.StatusForbidden, "WebAuthn origin mismatch")
		return
	}
	activeCount := 0
	for _, p := range m.passkeys {
		if !p.Revoked {
			activeCount++
		}
	}
	if activeCount >= controlsMaxPasskeys {
		mediaWriteJSONError(w, http.StatusTooManyRequests, "passkey limit reached")
		return
	}

	var credID string
	var credIDBytes []byte
	var pubX, pubY []byte
	var signCount uint32

	if strings.TrimSpace(req.AttestationObject) != "" {
		attBytes, err := decodeBase64URLFlexible(req.AttestationObject)
		if err != nil {
			mediaWriteJSONError(w, http.StatusBadRequest, "invalid attestation_object")
			return
		}
		var errParse error
		credID, pubX, pubY, signCount, errParse = parseWebAuthnAttestationES256(attBytes, ch.RPID, m.requireUV)
		if errParse != nil {
			mediaWriteJSONError(w, http.StatusBadRequest, errParse.Error())
			return
		}
		credIDBytes, _ = decodeBase64URLFlexible(credID)
	} else if strings.TrimSpace(req.PublicKeySPKI) != "" && strings.TrimSpace(req.AuthenticatorData) != "" {
		authData, err := decodeBase64URLFlexible(req.AuthenticatorData)
		if err != nil {
			mediaWriteJSONError(w, http.StatusBadRequest, "invalid authenticator_data")
			return
		}
		sc, err := verifyWebAuthnAuthDataHeader(authData, ch.RPID, m.requireUV)
		if err != nil {
			mediaWriteJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		spkiBytes, err := decodeBase64URLFlexible(req.PublicKeySPKI)
		if err != nil {
			mediaWriteJSONError(w, http.StatusBadRequest, "invalid public_key_spki")
			return
		}
		parsedPub, err := x509.ParsePKIXPublicKey(spkiBytes)
		if err != nil {
			mediaWriteJSONError(w, http.StatusBadRequest, "unsupported public key format")
			return
		}
		ecPub, ok := parsedPub.(*ecdsa.PublicKey)
		if !ok || ecPub.Curve != elliptic.P256() {
			mediaWriteJSONError(w, http.StatusBadRequest, "passkey must use ES256 (P-256)")
			return
		}
		cid, err := decodeBase64URLFlexible(req.ID)
		if err != nil || len(cid) == 0 || len(cid) > 1023 {
			mediaWriteJSONError(w, http.StatusBadRequest, "credential id is required")
			return
		}
		credIDBytes = cid
		credID = base64.RawURLEncoding.EncodeToString(cid)
		pubX = make([]byte, 32)
		pubY = make([]byte, 32)
		ecPub.X.FillBytes(pubX)
		ecPub.Y.FillBytes(pubY)
		signCount = sc
	} else {
		mediaWriteJSONError(w, http.StatusBadRequest, "attestation_object (or authenticator_data + public_key_spki) is required")
		return
	}

	if strings.TrimSpace(req.ID) != "" {
		reqIDBytes, err := decodeBase64URLFlexible(req.ID)
		if err != nil || subtle.ConstantTimeCompare(reqIDBytes, credIDBytes) != 1 {
			mediaWriteJSONError(w, http.StatusBadRequest, "credential id mismatch")
			return
		}
	}
	if _, exists := m.passkeys[credID]; exists {
		mediaWriteJSONError(w, http.StatusConflict, "passkey already registered")
		return
	}

	// Verify point lies on P-256.
	uncompressed := make([]byte, 65)
	uncompressed[0] = 0x04
	copy(uncompressed[1:33], pubX)
	copy(uncompressed[33:65], pubY)
	if _, err := ecdh.P256().NewPublicKey(uncompressed); err != nil {
		mediaWriteJSONError(w, http.StatusBadRequest, "invalid P-256 public key point")
		return
	}

	label := sanitizeLabel(req.Label, "Owner passkey", 64)
	rec := passkeyRecord{
		ID:        credID,
		Label:     label,
		RPID:      ch.RPID,
		PubKeyX:   base64.RawURLEncoding.EncodeToString(pubX),
		PubKeyY:   base64.RawURLEncoding.EncodeToString(pubY),
		SignCount: signCount,
		CreatedAt: now,
	}

	m.passkeys[credID] = rec
	m.appendActivityLocked("passkey_registered", fmt.Sprintf("Registered ES256 passkey %q", label))
	if err := m.persistLocked(); err != nil {
		delete(m.passkeys, credID)
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not persist passkey")
		return
	}

	mediaWriteJSON(w, http.StatusCreated, passkeyView{
		ID:        rec.ID,
		Label:     rec.Label,
		RPID:      rec.RPID,
		SignCount: rec.SignCount,
		CreatedAt: rec.CreatedAt,
	})
}

func (m *controlsManager) handlePasskeyAssertOptions(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Purpose string `json:"purpose"`
	}
	if r.ContentLength > 0 {
		if err := mediaDecodeJSONBody(w, r, controlsMaxBodyBytes, &req); err != nil {
			mediaWriteDecodeError(w, err)
			return
		}
	}
	purpose := sanitizeLabel(req.Purpose, "verify", 32)
	if m.passkeysMgr != nil {
		opts, err := m.passkeysMgr.BeginAssertion(r, purpose)
		if err != nil {
			writeControlsPKError(w, err)
			return
		}
		mediaWriteJSON(w, http.StatusOK, opts)
		return
	}
	origin, rpID, err := m.resolveOriginAndRPID(r)
	if err != nil {
		mediaWriteJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	chHex, err := mediaRandomID(32)
	if err != nil {
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not create challenge")
		return
	}
	challengeB64 := base64.RawURLEncoding.EncodeToString([]byte(chHex[:32]))

	m.mu.Lock()
	now := m.now().UTC()
	m.pruneChallengesLocked(now)
	allow := make([]map[string]string, 0, len(m.passkeys))
	for _, p := range m.passkeys {
		if !p.Revoked && p.RPID == rpID {
			allow = append(allow, map[string]string{"type": "public-key", "id": p.ID})
		}
	}
	if len(allow) == 0 {
		m.mu.Unlock()
		mediaWriteJSONError(w, http.StatusNotFound, "no active passkey registered for this origin")
		return
	}
	m.challenges[challengeB64] = webauthnChallenge{
		Challenge: challengeB64,
		Kind:      "assert",
		Purpose:   purpose,
		RPID:      rpID,
		Origin:    origin,
		ExpiresAt: now.Add(controlsChallengeTTL),
	}
	m.mu.Unlock()

	uv := "preferred"
	if m.requireUV {
		uv = "required"
	}
	mediaWriteJSON(w, http.StatusOK, map[string]any{
		"challenge":        challengeB64,
		"rpId":             rpID,
		"timeout":          120000,
		"userVerification": uv,
		"allowCredentials": allow,
	})
}

type passkeyAssertVerifyRequest struct {
	ID                string `json:"id"`
	ClientDataJSON    string `json:"client_data_json"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
}

func (m *controlsManager) handlePasskeyAssertVerify(w http.ResponseWriter, r *http.Request) {
	var req passkeyAssertVerifyRequest
	if err := mediaDecodeJSONBody(w, r, controlsMaxBodyBytes, &req); err != nil {
		mediaWriteDecodeError(w, err)
		return
	}
	if m.passkeysMgr != nil {
		credID, label, purpose, err := m.passkeysMgr.FinishAssertion(r, pkLoginFinishRequest{
			ID:                req.ID,
			ClientDataJSON:    req.ClientDataJSON,
			AuthenticatorData: req.AuthenticatorData,
			Signature:         req.Signature,
		})
		if err != nil {
			writeControlsPKError(w, err)
			return
		}
		assertionID, err := mediaRandomID(16)
		if err != nil {
			mediaWriteJSONError(w, http.StatusInternalServerError, "could not create assertion id")
			return
		}
		m.mu.Lock()
		now := m.now().UTC()
		exp := now.Add(controlsAssertionTTL)
		m.assertions[assertionID] = verifiedAssertion{
			ID:        assertionID,
			PasskeyID: credID,
			Purpose:   purpose,
			ExpiresAt: exp,
		}
		m.appendActivityLocked("passkey_verified", fmt.Sprintf("Verified passkey %q for %s", label, purpose))
		_ = m.persistLocked()
		m.mu.Unlock()

		mediaWriteJSON(w, http.StatusOK, map[string]any{
			"verified":     true,
			"assertion_id": assertionID,
			"passkey_id":   credID,
			"purpose":      purpose,
			"expires_at":   exp,
		})
		return
	}
	reqOrigin, _, err := m.resolveOriginAndRPID(r)
	if err != nil {
		mediaWriteJSONError(w, http.StatusForbidden, err.Error())
		return
	}
	clientDataBytes, err := decodeBase64URLFlexible(req.ClientDataJSON)
	if err != nil {
		mediaWriteJSONError(w, http.StatusBadRequest, "invalid client_data_json")
		return
	}
	authData, err := decodeBase64URLFlexible(req.AuthenticatorData)
	if err != nil {
		mediaWriteJSONError(w, http.StatusBadRequest, "invalid authenticator_data")
		return
	}
	sigBytes, err := decodeBase64URLFlexible(req.Signature)
	if err != nil {
		mediaWriteJSONError(w, http.StatusBadRequest, "invalid signature")
		return
	}
	var clientData struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}
	if err := json.Unmarshal(clientDataBytes, &clientData); err != nil {
		mediaWriteJSONError(w, http.StatusBadRequest, "malformed clientDataJSON")
		return
	}
	if clientData.Type != "webauthn.get" {
		mediaWriteJSONError(w, http.StatusBadRequest, "unexpected clientDataJSON type")
		return
	}
	if clientData.CrossOrigin {
		mediaWriteJSONError(w, http.StatusForbidden, "cross-origin passkey assertion rejected")
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now().UTC()
	ch, ok := m.challenges[clientData.Challenge]
	delete(m.challenges, clientData.Challenge) // single-use
	if !ok || ch.Kind != "assert" || !ch.ExpiresAt.After(now) {
		mediaWriteJSONError(w, http.StatusForbidden, "assertion challenge invalid or expired")
		return
	}
	if normalizeOrigin(clientData.Origin) != ch.Origin || reqOrigin != ch.Origin {
		mediaWriteJSONError(w, http.StatusForbidden, "WebAuthn origin mismatch")
		return
	}
	pk, ok := m.passkeys[strings.TrimSpace(req.ID)]
	if !ok || pk.Revoked {
		mediaWriteJSONError(w, http.StatusForbidden, "passkey unknown or revoked")
		return
	}
	if pk.RPID != ch.RPID {
		mediaWriteJSONError(w, http.StatusForbidden, "passkey RP ID mismatch")
		return
	}
	signCount, err := verifyWebAuthnAuthDataHeader(authData, ch.RPID, m.requireUV)
	if err != nil {
		mediaWriteJSONError(w, http.StatusForbidden, err.Error())
		return
	}
	if (pk.SignCount > 0 || signCount > 0) && signCount <= pk.SignCount {
		mediaWriteJSONError(w, http.StatusForbidden, "passkey sign counter did not advance")
		return
	}
	pubX, errX := decodeBase64URLFlexible(pk.PubKeyX)
	pubY, errY := decodeBase64URLFlexible(pk.PubKeyY)
	if errX != nil || errY != nil || len(pubX) != 32 || len(pubY) != 32 {
		mediaWriteJSONError(w, http.StatusInternalServerError, "stored passkey corrupted")
		return
	}
	pubKey := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(pubX),
		Y:     new(big.Int).SetBytes(pubY),
	}
	clientHash := sha256.Sum256(clientDataBytes)
	signedPayload := make([]byte, len(authData)+len(clientHash))
	copy(signedPayload, authData)
	copy(signedPayload[len(authData):], clientHash[:])
	digest := sha256.Sum256(signedPayload)
	if !ecdsa.VerifyASN1(pubKey, digest[:], sigBytes) {
		mediaWriteJSONError(w, http.StatusForbidden, "passkey signature verification failed")
		return
	}

	pk.SignCount = signCount
	pk.LastUsedAt = &now
	m.passkeys[pk.ID] = pk

	assertionID, err := mediaRandomID(16)
	if err != nil {
		mediaWriteJSONError(w, http.StatusInternalServerError, "could not create assertion id")
		return
	}
	exp := now.Add(controlsAssertionTTL)
	m.assertions[assertionID] = verifiedAssertion{
		ID:        assertionID,
		PasskeyID: pk.ID,
		Purpose:   ch.Purpose,
		ExpiresAt: exp,
	}
	m.appendActivityLocked("passkey_verified", fmt.Sprintf("Verified passkey %q for %s", pk.Label, ch.Purpose))
	_ = m.persistLocked()

	mediaWriteJSON(w, http.StatusOK, map[string]any{
		"verified":     true,
		"assertion_id": assertionID,
		"passkey_id":   pk.ID,
		"purpose":      ch.Purpose,
		"expires_at":   exp,
	})
}

func (m *controlsManager) handlePasskeyRevoke(w http.ResponseWriter, id string) {
	if m.passkeysMgr != nil {
		if err := m.passkeysMgr.RevokeCredential(id); err != nil {
			writeControlsPKError(w, err)
			return
		}
		m.mu.Lock()
		for aid, a := range m.assertions {
			if a.PasskeyID == id {
				delete(m.assertions, aid)
			}
		}
		m.appendActivityLocked("passkey_revoked", fmt.Sprintf("Revoked passkey %s", sanitizeLabel(id, id, 32)))
		_ = m.persistLocked()
		m.mu.Unlock()
		mediaWriteJSON(w, http.StatusOK, map[string]any{"revoked": true, "id": id})
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	pk, ok := m.passkeys[id]
	if !ok {
		mediaWriteJSONError(w, http.StatusNotFound, "passkey not found")
		return
	}
	pk.Revoked = true
	m.passkeys[id] = pk
	for aid, a := range m.assertions {
		if a.PasskeyID == id {
			delete(m.assertions, aid)
		}
	}
	m.appendActivityLocked("passkey_revoked", fmt.Sprintf("Revoked passkey %q", pk.Label))
	_ = m.persistLocked()
	mediaWriteJSON(w, http.StatusOK, map[string]any{"revoked": true, "id": id})
}

func verifyWebAuthnAuthDataHeader(authData []byte, rpID string, requireUV bool) (uint32, error) {
	if len(authData) < 37 {
		return 0, errors.New("authenticatorData too short")
	}
	wantHash := sha256.Sum256([]byte(rpID))
	if subtle.ConstantTimeCompare(authData[:32], wantHash[:]) != 1 {
		return 0, errors.New("authenticatorData rpIdHash mismatch")
	}
	flags := authData[32]
	if flags&0x01 == 0 {
		return 0, errors.New("user presence flag not set")
	}
	if requireUV && flags&0x04 == 0 {
		return 0, errors.New("user verification flag not set")
	}
	signCount := binary.BigEndian.Uint32(authData[33:37])
	return signCount, nil
}

func parseWebAuthnAttestationES256(attObj []byte, rpID string, requireUV bool) (string, []byte, []byte, uint32, error) {
	val, nextOff, err := cborDecodeValue(attObj, 0, 0)
	if err != nil {
		return "", nil, nil, 0, fmt.Errorf("decode attestationObject CBOR: %w", err)
	}
	if nextOff != len(attObj) {
		return "", nil, nil, 0, errors.New("trailing bytes in attestationObject CBOR")
	}
	top, ok := val.(map[any]any)
	if !ok {
		return "", nil, nil, 0, errors.New("attestationObject must be a CBOR map")
	}
	authData, ok := top["authData"].([]byte)
	if !ok {
		return "", nil, nil, 0, errors.New("attestationObject missing authData")
	}
	signCount, err := verifyWebAuthnAuthDataHeader(authData, rpID, requireUV)
	if err != nil {
		return "", nil, nil, 0, err
	}
	if authData[32]&0x40 == 0 {
		return "", nil, nil, 0, errors.New("attested credential data flag not set")
	}
	// authData: rpIdHash(32) + flags(1) + signCount(4) + aaguid(16) + credIdLen(2) + credId + cosePubKey
	if len(authData) < 55 {
		return "", nil, nil, 0, errors.New("attested credential data truncated")
	}
	credLen := int(binary.BigEndian.Uint16(authData[53:55]))
	if credLen == 0 || credLen > 1024 || len(authData) < 55+credLen {
		return "", nil, nil, 0, errors.New("invalid credential id length")
	}
	credIDBytes := authData[55 : 55+credLen]
	coseRaw := authData[55+credLen:]
	coseVal, coseEnd, err := cborDecodeValue(coseRaw, 0, 0)
	if err != nil {
		return "", nil, nil, 0, fmt.Errorf("decode COSE public key: %w", err)
	}
	if authData[32]&0x80 != 0 {
		_, extEnd, err := cborDecodeValue(coseRaw, coseEnd, 0)
		if err != nil {
			return "", nil, nil, 0, fmt.Errorf("decode authenticatorData extensions: %w", err)
		}
		coseEnd = extEnd
	}
	if coseEnd != len(coseRaw) {
		return "", nil, nil, 0, errors.New("trailing bytes in COSE public key CBOR")
	}
	coseMap, ok := coseVal.(map[any]any)
	if !ok {
		return "", nil, nil, 0, errors.New("COSE key must be a map")
	}
	if kty, _ := cborInt(coseMap[int64(1)]); kty != 2 {
		return "", nil, nil, 0, errors.New("unsupported COSE key type (require EC2)")
	}
	if alg, _ := cborInt(coseMap[int64(3)]); alg != -7 {
		return "", nil, nil, 0, errors.New("unsupported COSE algorithm (require ES256 / -7)")
	}
	if crv, _ := cborInt(coseMap[int64(-1)]); crv != 1 {
		return "", nil, nil, 0, errors.New("unsupported COSE curve (require P-256)")
	}
	xBytes, okX := coseMap[int64(-2)].([]byte)
	yBytes, okY := coseMap[int64(-3)].([]byte)
	if !okX || !okY || len(xBytes) != 32 || len(yBytes) != 32 {
		return "", nil, nil, 0, errors.New("invalid COSE P-256 coordinates")
	}
	return base64.RawURLEncoding.EncodeToString(credIDBytes), xBytes, yBytes, signCount, nil
}

func cborInt(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case uint64:
		if n > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	default:
		return 0, false
	}
}

// Minimal bounded RFC 8949 CBOR decoder for WebAuthn attestationObject and COSE keys.
func cborDecodeValue(data []byte, off, depth int) (any, int, error) {
	if depth > 8 {
		return nil, 0, errors.New("CBOR nesting too deep")
	}
	if off >= len(data) {
		return nil, 0, errors.New("unexpected end of CBOR data")
	}
	head := data[off]
	major := head >> 5
	ai := head & 0x1f
	off++

	readUint := func() (uint64, error) {
		switch {
		case ai < 24:
			return uint64(ai), nil
		case ai == 24:
			if off+1 > len(data) {
				return 0, errors.New("truncated CBOR uint8")
			}
			v := uint64(data[off])
			off++
			return v, nil
		case ai == 25:
			if off+2 > len(data) {
				return 0, errors.New("truncated CBOR uint16")
			}
			v := uint64(binary.BigEndian.Uint16(data[off : off+2]))
			off += 2
			return v, nil
		case ai == 26:
			if off+4 > len(data) {
				return 0, errors.New("truncated CBOR uint32")
			}
			v := uint64(binary.BigEndian.Uint32(data[off : off+4]))
			off += 4
			return v, nil
		case ai == 27:
			if off+8 > len(data) {
				return 0, errors.New("truncated CBOR uint64")
			}
			v := binary.BigEndian.Uint64(data[off : off+8])
			off += 8
			return v, nil
		default:
			return 0, errors.New("unsupported CBOR additional info")
		}
	}

	switch major {
	case 0: // unsigned int
		v, err := readUint()
		if err != nil {
			return nil, 0, err
		}
		if v > math.MaxInt64 {
			return nil, 0, errors.New("CBOR unsigned integer overflows int64")
		}
		return int64(v), off, nil
	case 1: // negative int: -1 - v
		v, err := readUint()
		if err != nil {
			return nil, 0, err
		}
		if v > math.MaxInt64 {
			return nil, 0, errors.New("CBOR negative integer overflows int64")
		}
		return -1 - int64(v), off, nil
	case 2: // byte string
		n, err := readUint()
		if err != nil || n > 65536 || off+int(n) > len(data) {
			return nil, 0, errors.New("invalid CBOR byte string length")
		}
		out := make([]byte, n)
		copy(out, data[off:off+int(n)])
		return out, off + int(n), nil
	case 3: // text string
		n, err := readUint()
		if err != nil || n > 65536 || off+int(n) > len(data) {
			return nil, 0, errors.New("invalid CBOR text string length")
		}
		s := string(data[off : off+int(n)])
		return s, off + int(n), nil
	case 4: // array
		n, err := readUint()
		if err != nil || n > 128 {
			return nil, 0, errors.New("invalid CBOR array length")
		}
		arr := make([]any, 0, n)
		for i := uint64(0); i < n; i++ {
			elem, next, err := cborDecodeValue(data, off, depth+1)
			if err != nil {
				return nil, 0, err
			}
			arr = append(arr, elem)
			off = next
		}
		return arr, off, nil
	case 5: // map
		n, err := readUint()
		if err != nil || n > 128 {
			return nil, 0, errors.New("invalid CBOR map length")
		}
		m := make(map[any]any, n)
		for i := uint64(0); i < n; i++ {
			k, next, err := cborDecodeValue(data, off, depth+1)
			if err != nil {
				return nil, 0, err
			}
			v, next2, err := cborDecodeValue(data, next, depth+1)
			if err != nil {
				return nil, 0, err
			}
			// Only use comparable keys (string, int64) in Go maps.
			switch kt := k.(type) {
			case string, int64:
				m[kt] = v
			default:
				return nil, 0, errors.New("unsupported CBOR map key type")
			}
			off = next2
		}
		return m, off, nil
	case 6: // tag (skip tag number, decode tagged value)
		if _, err := readUint(); err != nil {
			return nil, 0, err
		}
		return cborDecodeValue(data, off, depth+1)
	case 7: // simple / bool / null
		switch ai {
		case 20:
			return false, off, nil
		case 21:
			return true, off, nil
		case 22, 23:
			return nil, off, nil
		default:
			return nil, 0, errors.New("unsupported CBOR simple value")
		}
	default:
		return nil, 0, errors.New("unknown CBOR major type")
	}
}
