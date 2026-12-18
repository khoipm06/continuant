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
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/khoipm06/continuant/policy"
)

const (
	// ProfileServerIsolated is the default isolated server-side browser/desktop profile.
	ProfileServerIsolated = "server_isolated"
	// ProfileClientGranted is an explicitly granted client-side profile attached per task.
	ProfileClientGranted = "client_granted"

	ownerControlDefaultHeartbeatTTL = 15 * time.Second
	ownerControlMaxHeartbeatTTL     = 2 * time.Minute
	maxActivityEvents               = 256
	maxDesktopTextInputBytes        = 512
	maxDesktopCoord                 = 32768
)

var (
	ErrOwnerControlsUnauthorized = errors.New("owner controls not authorized")
	ErrOwnerStopped              = errors.New("stopped by owner")
	ErrControlLoss               = errors.New("owner control lost")
	ErrTargetReplaced            = errors.New("target account or connection replaced; fresh selection and grant required")
	ErrTargetSwitchBlocked       = errors.New("silent target switch blocked")
	ErrHandbackRequired          = errors.New("owner handback required")
	ErrSessionRevoked            = errors.New("session revoked")
	ErrSessionNotFound           = errors.New("session not found")
	ErrDesktopDisconnected       = errors.New("desktop target disconnected")
	ErrDesktopInputBlocked       = errors.New("desktop input blocked")
	ErrBrowserWriteRejected      = errors.New("writes are rejected on general browsing workers")
	ErrWorkflowLayoutChanged     = errors.New("workflow layout changed or ambiguous; failing closed")

	desktopSecretTextRe = regexp.MustCompile(`(?i)(?:-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|\bbearer\s+[A-Za-z0-9._~+/=-]{6,}|\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})|(?:api[_-]?key|password|passwd|secret|token|authorization)\s*[:=]\s*\S+)`)
)

// HandbackReason classifies why automated control stopped and handed back to the owner.
type HandbackReason string

const (
	HandbackNone            HandbackReason = ""
	HandbackLogin           HandbackReason = "login"
	HandbackMFA             HandbackReason = "mfa"
	HandbackCAPTCHA         HandbackReason = "captcha"
	HandbackAntiBot         HandbackReason = "anti_bot"
	HandbackLockScreen      HandbackReason = "lock_screen"
	HandbackPrivilegePrompt HandbackReason = "privilege_prompt"
	HandbackTargetReplaced  HandbackReason = "target_replaced"
	HandbackControlLoss     HandbackReason = "control_loss"
	HandbackOwnerStop       HandbackReason = "owner_stop"
)

// ActivityEvent represents a sanitized, bounded live activity record for the owner Activity view.
type ActivityEvent struct {
	ID             string         `json:"id"`
	Timestamp      time.Time      `json:"timestamp"`
	Subsystem      string         `json:"subsystem"`
	SessionID      string         `json:"session_id,omitempty"`
	Profile        string         `json:"profile,omitempty"`
	ConnectionID   string         `json:"connection_id,omitempty"`
	AccountID      string         `json:"account_id,omitempty"`
	Generation     uint64         `json:"generation,omitempty"`
	Target         string         `json:"target,omitempty"`
	Operation      string         `json:"operation"`
	State          string         `json:"state"`
	Detail         string         `json:"detail,omitempty"`
	HandbackReason HandbackReason `json:"handback_reason,omitempty"`
	StoppedTarget  string         `json:"stopped_target,omitempty"`
}

// OwnerControlAuthConfig supplies authenticated T025 owner control readiness parameters.
type OwnerControlAuthConfig struct {
	OwnerID         string        `json:"owner_id"`
	ControlID       string        `json:"control_id"`
	ActivityVisible bool          `json:"activity_visible"`
	StopArmed       bool          `json:"stop_armed"`
	HandbackReady   bool          `json:"handback_ready"`
	SelectedTarget  string        `json:"selected_target,omitempty"`
	HeartbeatTTL    time.Duration `json:"heartbeat_ttl,omitempty"`
}

// OwnerControlState snapshots the live state of owner control authorization.
type OwnerControlState struct {
	Authorized      bool          `json:"authorized"`
	ActivityVisible bool          `json:"activity_visible"`
	StopArmed       bool          `json:"stop_armed"`
	HandbackReady   bool          `json:"handback_ready"`
	ControlID       string        `json:"control_id,omitempty"`
	OwnerID         string        `json:"owner_id,omitempty"`
	Generation      uint64        `json:"generation"`
	SelectedTarget  string        `json:"selected_target,omitempty"`
	LastHeartbeat   time.Time     `json:"last_heartbeat,omitempty"`
	HeartbeatTTL    time.Duration `json:"heartbeat_ttl,omitempty"`
	Stopped         bool          `json:"stopped"`
	ControlLost     bool          `json:"control_lost"`
	StopReason      string        `json:"stop_reason,omitempty"`
}

// OwnerControlGate is the fail-closed authority checked before remote input,
// client attachment, client navigation, or ambient context collection.
type OwnerControlGate interface {
	Check(now time.Time) error
	CheckTarget(now time.Time, targetID string) error
	State() OwnerControlState
	SubscribeStop(fn func(reason string)) func()
	RecordActivity(ev ActivityEvent)
}

// OwnerControlHub implements OwnerControlGate and coordinates Stop, Control Loss,
// Target Selection, and Activity recording for T025 integration.
type OwnerControlHub struct {
	mu       sync.Mutex
	now      func() time.Time
	state    OwnerControlState
	nextSub  uint64
	subs     map[uint64]func(reason string)
	activity []ActivityEvent
}

// NewOwnerControlHub creates a new OwnerControlHub in a fail-closed unauthorized state.
func NewOwnerControlHub(now func() time.Time) *OwnerControlHub {
	if now == nil {
		now = time.Now
	}
	return &OwnerControlHub{
		now:  now,
		subs: make(map[uint64]func(reason string)),
	}
}

// Authorize activates owner controls once authenticated Activity, Stop, and Handback are ready.
func (h *OwnerControlHub) Authorize(cfg OwnerControlAuthConfig) (OwnerControlState, error) {
	ownerID := strings.TrimSpace(cfg.OwnerID)
	controlID := strings.TrimSpace(cfg.ControlID)
	if ownerID == "" || controlID == "" {
		return OwnerControlState{}, fmt.Errorf("%w: owner_id and control_id are required", ErrOwnerControlsUnauthorized)
	}
	if !cfg.ActivityVisible || !cfg.StopArmed || !cfg.HandbackReady {
		return OwnerControlState{}, fmt.Errorf("%w: activity, stop, and handback controls must all be ready", ErrOwnerControlsUnauthorized)
	}
	ttl := cfg.HeartbeatTTL
	if ttl <= 0 {
		ttl = ownerControlDefaultHeartbeatTTL
	}
	if ttl > ownerControlMaxHeartbeatTTL {
		ttl = ownerControlMaxHeartbeatTTL
	}

	h.mu.Lock()
	now := h.now().UTC()
	h.state = OwnerControlState{
		Authorized:      true,
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
		ControlID:       controlID,
		OwnerID:         ownerID,
		Generation:      h.state.Generation + 1,
		SelectedTarget:  strings.TrimSpace(cfg.SelectedTarget),
		LastHeartbeat:   now,
		HeartbeatTTL:    ttl,
		Stopped:         false,
		ControlLost:     false,
		StopReason:      "",
	}
	st := h.state
	h.recordActivityLocked(ActivityEvent{
		Timestamp:  now,
		Subsystem:  "control",
		Generation: st.Generation,
		Target:     st.SelectedTarget,
		Operation:  "authorize_controls",
		State:      "authorized",
		Detail:     "owner controls authorized",
	})
	h.mu.Unlock()
	return st, nil
}

// Heartbeat refreshes the active owner control liveness lease.
func (h *OwnerControlHub) Heartbeat(controlID string) error {
	h.mu.Lock()
	if !h.state.Authorized || h.state.Stopped || h.state.ControlLost {
		h.mu.Unlock()
		return ErrOwnerControlsUnauthorized
	}
	if strings.TrimSpace(controlID) == "" || h.state.ControlID != strings.TrimSpace(controlID) {
		h.mu.Unlock()
		return ErrOwnerControlsUnauthorized
	}
	now := h.now().UTC()
	if !h.state.LastHeartbeat.IsZero() && now.Sub(h.state.LastHeartbeat) > h.state.HeartbeatTTL {
		subs := h.transitionStopLocked(false, true, "owner heartbeat expired")
		h.mu.Unlock()
		invokeStopCallbacks(subs, "owner heartbeat expired")
		return ErrControlLoss
	}
	h.state.LastHeartbeat = now
	h.mu.Unlock()
	return nil
}

// SelectTarget binds the owner's explicit target selection (also used after target replacement).
func (h *OwnerControlHub) SelectTarget(controlID, targetID string) error {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return errors.New("target_id is required")
	}
	h.mu.Lock()
	if !h.state.Authorized || h.state.Stopped || h.state.ControlLost {
		h.mu.Unlock()
		return ErrOwnerControlsUnauthorized
	}
	if strings.TrimSpace(controlID) == "" || h.state.ControlID != strings.TrimSpace(controlID) {
		h.mu.Unlock()
		return ErrOwnerControlsUnauthorized
	}
	now := h.now().UTC()
	if !h.state.LastHeartbeat.IsZero() && now.Sub(h.state.LastHeartbeat) > h.state.HeartbeatTTL {
		subs := h.transitionStopLocked(false, true, "owner heartbeat expired")
		h.mu.Unlock()
		invokeStopCallbacks(subs, "owner heartbeat expired")
		return ErrControlLoss
	}
	h.state.SelectedTarget = targetID
	h.state.LastHeartbeat = now
	h.recordActivityLocked(ActivityEvent{
		Timestamp:  now,
		Subsystem:  "control",
		Generation: h.state.Generation,
		Target:     targetID,
		Operation:  "select_target",
		State:      "selected",
		Detail:     "owner explicitly selected target",
	})
	h.mu.Unlock()
	return nil
}

// ClearTargetSelection clears any active target selection (e.g. after replacement).
func (h *OwnerControlHub) ClearTargetSelection(reason string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	prev := h.state.SelectedTarget
	h.state.SelectedTarget = ""
	if prev != "" {
		h.recordActivityLocked(ActivityEvent{
			Timestamp:     h.now().UTC(),
			Subsystem:     "control",
			Generation:    h.state.Generation,
			Operation:     "clear_target",
			State:         "reselection_required",
			Detail:        sanitizeActivityText(reason),
			StoppedTarget: prev,
		})
	}
}

// Stop triggers an immediate owner stop across all subscribed sessions.
func (h *OwnerControlHub) Stop(reason string) {
	reason = sanitizeActivityText(reason)
	if reason == "" {
		reason = "owner requested stop"
	}
	h.mu.Lock()
	subs := h.transitionStopLocked(true, false, reason)
	h.mu.Unlock()
	invokeStopCallbacks(subs, reason)
}

// TriggerControlLoss immediately revokes active control when owner connectivity drops.
func (h *OwnerControlHub) TriggerControlLoss(reason string) {
	reason = sanitizeActivityText(reason)
	if reason == "" {
		reason = "owner control connection lost"
	}
	h.mu.Lock()
	subs := h.transitionStopLocked(false, true, reason)
	h.mu.Unlock()
	invokeStopCallbacks(subs, reason)
}

// Revoke revokes owner control authorization and halts all active sessions.
func (h *OwnerControlHub) Revoke(reason string) {
	reason = sanitizeActivityText(reason)
	if reason == "" {
		reason = "owner controls revoked"
	}
	h.mu.Lock()
	subs := h.transitionStopLocked(true, false, reason)
	h.mu.Unlock()
	invokeStopCallbacks(subs, reason)
}

func (h *OwnerControlHub) transitionStopLocked(stopped, controlLost bool, reason string) []func(string) {
	now := h.now().UTC()
	prevTarget := h.state.SelectedTarget
	h.state.Authorized = false
	h.state.Stopped = stopped
	h.state.ControlLost = controlLost
	h.state.StopReason = reason
	h.state.SelectedTarget = ""
	h.state.Generation++

	stateLabel := "stopped"
	hbReason := HandbackOwnerStop
	if controlLost {
		stateLabel = "control_lost"
		hbReason = HandbackControlLoss
	}
	h.recordActivityLocked(ActivityEvent{
		Timestamp:      now,
		Subsystem:      "control",
		Generation:     h.state.Generation,
		Operation:      stateLabel,
		State:          stateLabel,
		Detail:         reason,
		HandbackReason: hbReason,
		StoppedTarget:  prevTarget,
	})

	subs := make([]func(string), 0, len(h.subs))
	for _, fn := range h.subs {
		subs = append(subs, fn)
	}
	return subs
}

func invokeStopCallbacks(subs []func(string), reason string) {
	for _, fn := range subs {
		if fn != nil {
			fn(reason)
		}
	}
}

// Check verifies that owner controls are currently authorized, armed, and alive.
func (h *OwnerControlHub) Check(now time.Time) error {
	if h == nil {
		return ErrOwnerControlsUnauthorized
	}
	if now.IsZero() {
		now = h.now()
	}
	now = now.UTC()

	h.mu.Lock()
	if h.state.Stopped {
		h.mu.Unlock()
		return ErrOwnerStopped
	}
	if h.state.ControlLost {
		h.mu.Unlock()
		return ErrControlLoss
	}
	if !h.state.Authorized || !h.state.ActivityVisible || !h.state.StopArmed || !h.state.HandbackReady {
		h.mu.Unlock()
		return ErrOwnerControlsUnauthorized
	}
	if !h.state.LastHeartbeat.IsZero() && h.state.HeartbeatTTL > 0 && now.Sub(h.state.LastHeartbeat) > h.state.HeartbeatTTL {
		subs := h.transitionStopLocked(false, true, "owner control heartbeat expired")
		h.mu.Unlock()
		// Dispatch stop callbacks asynchronously from Check so read-path callers never
		// risk synchronous lock re-entry into subscriber mutexes.
		if len(subs) > 0 {
			go invokeStopCallbacks(subs, "owner control heartbeat expired")
		}
		return ErrControlLoss
	}
	h.mu.Unlock()
	return nil
}

// CheckTarget verifies active owner controls AND that targetID matches explicit owner target selection.
func (h *OwnerControlHub) CheckTarget(now time.Time, targetID string) error {
	if err := h.Check(now); err != nil {
		return err
	}
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return fmt.Errorf("%w: empty target", ErrTargetSwitchBlocked)
	}
	h.mu.Lock()
	selected := h.state.SelectedTarget
	h.mu.Unlock()
	if selected == "" || selected != targetID {
		return fmt.Errorf("%w: target %q is not selected by owner", ErrTargetSwitchBlocked, targetID)
	}
	return nil
}

// State returns a snapshot of the current owner control state.
func (h *OwnerControlHub) State() OwnerControlState {
	if h == nil {
		return OwnerControlState{}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.state
}

// SubscribeStop registers a callback invoked immediately on owner Stop, Control Loss, or Revoke.
func (h *OwnerControlHub) SubscribeStop(fn func(reason string)) func() {
	if h == nil || fn == nil {
		return func() {}
	}
	h.mu.Lock()
	h.nextSub++
	id := h.nextSub
	h.subs[id] = fn
	h.mu.Unlock()
	return func() {
		h.mu.Lock()
		delete(h.subs, id)
		h.mu.Unlock()
	}
}

// RecordActivity appends a sanitized event to the bounded live activity log.
func (h *OwnerControlHub) RecordActivity(ev ActivityEvent) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.recordActivityLocked(ev)
}

func (h *OwnerControlHub) recordActivityLocked(ev ActivityEvent) {
	if ev.ID == "" {
		ev.ID = newOpaqueID("act")
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = h.now().UTC()
	}
	ev.Detail = sanitizeActivityText(ev.Detail)
	ev.Target = sanitizeActivityText(ev.Target)
	ev.StoppedTarget = sanitizeActivityText(ev.StoppedTarget)
	if len(h.activity) >= maxActivityEvents {
		copy(h.activity, h.activity[1:])
		h.activity[len(h.activity)-1] = ev
		return
	}
	h.activity = append(h.activity, ev)
}

// Activity returns a copy of recorded live activity events.
func (h *OwnerControlHub) Activity() []ActivityEvent {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]ActivityEvent, len(h.activity))
	copy(out, h.activity)
	return out
}

func sanitizeActivityText(raw string) string {
	s := desktopSecretTextRe.ReplaceAllString(raw, "[REDACTED]")
	s = strings.Map(func(r rune) rune {
		if r == '\t' || r == ' ' {
			return ' '
		}
		if unicode.IsControl(r) || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 256 {
		s = desktopTruncateUTF8(s, 256)
	}
	return s
}

func desktopTruncateUTF8(s string, maxBytes int) string {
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

func newOpaqueID(prefix string) string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
	}
	return prefix + "-" + hex.EncodeToString(b[:])
}

// DesktopInputKind identifies a typed remote desktop input event.
type DesktopInputKind string

const (
	DesktopInputMouseMove   DesktopInputKind = "mouse_move"
	DesktopInputMouseDown   DesktopInputKind = "mouse_down"
	DesktopInputMouseUp     DesktopInputKind = "mouse_up"
	DesktopInputMouseClick  DesktopInputKind = "mouse_click"
	DesktopInputMouseScroll DesktopInputKind = "mouse_scroll"
	DesktopInputKeyDown     DesktopInputKind = "key_down"
	DesktopInputKeyUp       DesktopInputKind = "key_up"
	DesktopInputKeyType     DesktopInputKind = "key_type"
)

// DesktopInputEvent describes one bounded remote input event.
type DesktopInputEvent struct {
	Kind   DesktopInputKind `json:"kind"`
	X      int              `json:"x,omitempty"`
	Y      int              `json:"y,omitempty"`
	Button string           `json:"button,omitempty"`
	DeltaX int              `json:"delta_x,omitempty"`
	DeltaY int              `json:"delta_y,omitempty"`
	Key    string           `json:"key,omitempty"`
	Text   string           `json:"text,omitempty"`
}

// DesktopSnapshot captures read-only target metadata for live Activity and handback checks.
type DesktopSnapshot struct {
	TargetID    string         `json:"target_id"`
	DisplayName string         `json:"display_name"`
	AppName     string         `json:"app_name,omitempty"`
	WindowTitle string         `json:"window_title,omitempty"`
	Locked      bool           `json:"locked,omitempty"`
	AuthPrompt  bool           `json:"auth_prompt,omitempty"`
	PromptKind  HandbackReason `json:"prompt_kind,omitempty"`
	ObservedAt  time.Time      `json:"observed_at,omitempty"`
}

// DesktopDriver abstracts an isolated server office desktop or explicitly granted client desktop.
type DesktopDriver interface {
	Profile() string
	Connected() bool
	SendInput(ctx context.Context, ev DesktopInputEvent) error
	ReleaseAllInputs(ctx context.Context) error
	Inspect(ctx context.Context) (DesktopSnapshot, error)
	Close() error
}

// IsolatedOfficeDesktopDriver is the default isolated server-side office desktop driver.
// It keeps a disposable 0700 workspace directory, stores zero owner credentials,
// and supports deterministic input tracking and immediate release on stop/disconnect.
type IsolatedOfficeDesktopDriver struct {
	mu           sync.Mutex
	profile      string
	targetID     string
	displayName  string
	workspaceDir string
	connected    bool
	closed       bool
	snapshot     DesktopSnapshot
	heldButtons  map[string]bool
	heldKeys     map[string]bool
	events       []DesktopInputEvent
	releaseCount int
	sendHook     func(ctx context.Context, ev DesktopInputEvent) error
}

// NewIsolatedOfficeDesktopDriver allocates a fresh disposable isolated server desktop.
func NewIsolatedOfficeDesktopDriver(targetID, displayName string) (*IsolatedOfficeDesktopDriver, error) {
	if strings.TrimSpace(targetID) == "" {
		targetID = newOpaqueID("office")
	}
	if strings.TrimSpace(displayName) == "" {
		displayName = "Isolated Office Desktop"
	}
	dir, err := os.MkdirTemp("", "continuant-office-*")
	if err != nil {
		return nil, fmt.Errorf("create isolated desktop workspace: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("chmod isolated desktop workspace: %w", err)
	}
	return &IsolatedOfficeDesktopDriver{
		profile:      ProfileServerIsolated,
		targetID:     targetID,
		displayName:  displayName,
		workspaceDir: dir,
		connected:    true,
		snapshot: DesktopSnapshot{
			TargetID:    targetID,
			DisplayName: displayName,
			AppName:     "office-sandbox",
		},
		heldButtons: make(map[string]bool),
		heldKeys:    make(map[string]bool),
	}, nil
}

func newClientDesktopTargetDriver(targetID, displayName string) *IsolatedOfficeDesktopDriver {
	if strings.TrimSpace(targetID) == "" {
		targetID = newOpaqueID("client-desk")
	}
	if strings.TrimSpace(displayName) == "" {
		displayName = "Client Desktop"
	}
	return &IsolatedOfficeDesktopDriver{
		profile:     ProfileClientGranted,
		targetID:    targetID,
		displayName: displayName,
		connected:   true,
		snapshot: DesktopSnapshot{
			TargetID:    targetID,
			DisplayName: displayName,
			AppName:     "client-desktop",
			WindowTitle: displayName,
		},
		heldButtons: make(map[string]bool),
		heldKeys:    make(map[string]bool),
	}
}

func (d *IsolatedOfficeDesktopDriver) Profile() string { return d.profile }

func (d *IsolatedOfficeDesktopDriver) WorkspaceDir() string { return d.workspaceDir }

func (d *IsolatedOfficeDesktopDriver) Connected() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.connected && !d.closed
}

func (d *IsolatedOfficeDesktopDriver) SetConnected(connected bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.connected = connected
}

func (d *IsolatedOfficeDesktopDriver) SetSnapshot(snap DesktopSnapshot) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if snap.TargetID == "" {
		snap.TargetID = d.targetID
	}
	if snap.DisplayName == "" {
		snap.DisplayName = d.displayName
	}
	d.snapshot = snap
}

func (d *IsolatedOfficeDesktopDriver) SendInput(ctx context.Context, ev DesktopInputEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.mu.Lock()
	if d.closed || !d.connected {
		d.mu.Unlock()
		return ErrDesktopDisconnected
	}
	hook := d.sendHook
	d.mu.Unlock()

	if hook != nil {
		if err := hook(ctx, ev); err != nil {
			return err
		}
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || !d.connected {
		return ErrDesktopDisconnected
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	switch ev.Kind {
	case DesktopInputMouseDown:
		d.heldButtons[ev.Button] = true
	case DesktopInputMouseUp:
		delete(d.heldButtons, ev.Button)
	case DesktopInputKeyDown:
		d.heldKeys[ev.Key] = true
	case DesktopInputKeyUp:
		delete(d.heldKeys, ev.Key)
	}
	d.events = append(d.events, ev)
	return nil
}

func (d *IsolatedOfficeDesktopDriver) ReleaseAllInputs(_ context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.releaseCount++
	clear(d.heldButtons)
	clear(d.heldKeys)
	return nil
}

func (d *IsolatedOfficeDesktopDriver) Inspect(ctx context.Context) (DesktopSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return DesktopSnapshot{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || !d.connected {
		return DesktopSnapshot{}, ErrDesktopDisconnected
	}
	snap := d.snapshot
	snap.ObservedAt = time.Now().UTC()
	return snap, nil
}

func (d *IsolatedOfficeDesktopDriver) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	d.connected = false
	clear(d.heldButtons)
	clear(d.heldKeys)
	dir := d.workspaceDir
	d.mu.Unlock()
	if dir != "" {
		return os.RemoveAll(dir)
	}
	return nil
}

func (d *IsolatedOfficeDesktopDriver) Events() []DesktopInputEvent {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]DesktopInputEvent, len(d.events))
	copy(out, d.events)
	return out
}

func (d *IsolatedOfficeDesktopDriver) HeldState() (buttons int, keys int, releases int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.heldButtons), len(d.heldKeys), d.releaseCount
}

// DesktopTargetRegistration defines an immutable desktop target bound to a connection generation.
type DesktopTargetRegistration struct {
	ConnectionID string
	Profile      string
	AccountID    string
	DisplayName  string
	TargetID     string
	Driver       DesktopDriver
}

// DesktopGrantRequest requests an explicit owner grant for client desktop attachment/control.
type DesktopGrantRequest struct {
	GrantID      string `json:"grant_id"`
	ConnectionID string `json:"connection_id"`
	AccountID    string `json:"account_id"`
	TargetID     string `json:"target_id"`
	Revision     int64  `json:"revision"`
	Owner        string `json:"owner,omitempty"`
}

// DesktopSessionRequest requests a desktop session (defaults to ProfileServerIsolated).
type DesktopSessionRequest struct {
	Profile             string `json:"profile,omitempty"`
	ConnectionID        string `json:"connection_id,omitempty"`
	AccountID           string `json:"account_id,omitempty"`
	TargetID            string `json:"target_id,omitempty"`
	Revision            int64  `json:"revision,omitempty"`
	ExplicitTaskRequest bool   `json:"explicit_task_request,omitempty"`
	AllowInput          bool   `json:"allow_input,omitempty"`
}

// DesktopSessionState represents the lifecycle state of a desktop session.
type DesktopSessionState string

const (
	DesktopStateActive         DesktopSessionState = "active"
	DesktopStateStopped        DesktopSessionState = "stopped"
	DesktopStateDisconnected   DesktopSessionState = "disconnected"
	DesktopStateControlLost    DesktopSessionState = "control_lost"
	DesktopStateRevoked        DesktopSessionState = "revoked"
	DesktopStateTargetReplaced DesktopSessionState = "target_replaced"
	DesktopStateHandback       DesktopSessionState = "handback"
)

// DesktopSessionView is an immutable snapshot of a desktop session for Activity and callers.
type DesktopSessionView struct {
	ID                  string              `json:"id"`
	Profile             string              `json:"profile"`
	ConnectionID        string              `json:"connection_id"`
	AccountID           string              `json:"account_id"`
	DisplayName         string              `json:"display_name"`
	TargetID            string              `json:"target_id"`
	Generation          uint64              `json:"generation"`
	Revision            int64               `json:"revision"`
	AllowInput          bool                `json:"allow_input"`
	State               DesktopSessionState `json:"state"`
	StopReason          string              `json:"stop_reason,omitempty"`
	HandbackReason      HandbackReason      `json:"handback_reason,omitempty"`
	StoppedTarget       string              `json:"stopped_target,omitempty"`
	RequiresReselection bool                `json:"requires_reselection,omitempty"`
	InputCount          int                 `json:"input_count"`
	CreatedAt           time.Time           `json:"created_at"`
	UpdatedAt           time.Time           `json:"updated_at"`
}

type desktopTarget struct {
	connectionID string
	profile      string
	accountID    string
	displayName  string
	targetID     string
	generation   uint64
	driver       DesktopDriver
}

type desktopSession struct {
	view    DesktopSessionView
	driver  DesktopDriver
	action  policy.Action
	ctx     context.Context
	cancel  context.CancelFunc
	unsub   func()
	inputMu sync.Mutex
}

type haltedDesktop struct {
	driver DesktopDriver
	unsub  func()
}

// DesktopSessionManager coordinates isolated server office desktops and explicitly granted
// client desktop remote control with immediate stop, control loss, and non-switching guarantees.
type DesktopSessionManager struct {
	mu          sync.Mutex
	actions     *policy.Store
	gate        OwnerControlGate
	now         func() time.Time
	targets     map[string]*desktopTarget
	sessions    map[string]*desktopSession
	defaultConn string
	activity    []ActivityEvent
}

// NewDesktopSessionManager constructs a DesktopSessionManager.
// If gate is nil, all remote input and client desktop operations fail closed.
func NewDesktopSessionManager(actions *policy.Store, gate OwnerControlGate, now func() time.Time) *DesktopSessionManager {
	if now == nil {
		now = time.Now
	}
	return &DesktopSessionManager{
		actions:  actions,
		gate:     gate,
		now:      now,
		targets:  make(map[string]*desktopTarget),
		sessions: make(map[string]*desktopSession),
	}
}

// RegisterTarget registers a desktop target and advances its immutable connection generation.
func (m *DesktopSessionManager) RegisterTarget(reg DesktopTargetRegistration) (uint64, error) {
	connID := strings.TrimSpace(reg.ConnectionID)
	accountID := strings.TrimSpace(reg.AccountID)
	targetID := strings.TrimSpace(reg.TargetID)
	profile := strings.TrimSpace(reg.Profile)
	if profile == "" {
		profile = ProfileServerIsolated
	}
	if profile != ProfileServerIsolated && profile != ProfileClientGranted {
		return 0, fmt.Errorf("unsupported desktop profile %q", profile)
	}
	if connID == "" || accountID == "" || targetID == "" || reg.Driver == nil {
		return 0, errors.New("connection_id, account_id, target_id, and driver are required")
	}
	if reg.Driver.Profile() != profile {
		return 0, fmt.Errorf("%w: driver profile %q does not match registration profile %q", ErrTargetSwitchBlocked, reg.Driver.Profile(), profile)
	}

	m.mu.Lock()
	var nextGen uint64 = 1
	if existing, ok := m.targets[connID]; ok {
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
	t := &desktopTarget{
		connectionID: connID,
		profile:      profile,
		accountID:    accountID,
		displayName:  strings.TrimSpace(reg.DisplayName),
		targetID:     targetID,
		generation:   nextGen,
		driver:       reg.Driver,
	}
	m.targets[connID] = t
	if profile == ProfileServerIsolated && m.defaultConn == "" {
		m.defaultConn = connID
	}
	m.recordActivityLocked(ActivityEvent{
		Subsystem:    "desktop",
		Profile:      profile,
		ConnectionID: connID,
		AccountID:    accountID,
		Generation:   nextGen,
		Target:       targetID,
		Operation:    "register_target",
		State:        "registered",
		Detail:       t.displayName,
	})
	m.mu.Unlock()
	return nextGen, nil
}

// ReplaceTarget replaces the underlying account/target for a connection (even with the same display name),
// halting all active sessions immediately, releasing inputs, and requiring fresh selection and grant.
func (m *DesktopSessionManager) ReplaceTarget(connectionID, newAccountID, displayName, newTargetID string, newDriver DesktopDriver) (uint64, error) {
	connID := strings.TrimSpace(connectionID)
	newAccountID = strings.TrimSpace(newAccountID)
	newTargetID = strings.TrimSpace(newTargetID)
	if connID == "" || newAccountID == "" || newTargetID == "" || newDriver == nil {
		return 0, errors.New("connection_id, new_account_id, new_target_id, and driver are required")
	}

	m.mu.Lock()
	old, ok := m.targets[connID]
	if !ok {
		m.mu.Unlock()
		return 0, ErrSessionNotFound
	}
	if newDriver.Profile() != old.profile {
		m.mu.Unlock()
		return 0, fmt.Errorf("%w: replacement driver profile %q != %q", ErrTargetSwitchBlocked, newDriver.Profile(), old.profile)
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
	stoppedSessions := m.haltByConnectionLocked(connID, DesktopStateTargetReplaced, HandbackTargetReplaced, "connection account or target replaced; fresh selection and grant required", true)
	m.targets[connID] = &desktopTarget{
		connectionID: connID,
		profile:      old.profile,
		accountID:    newAccountID,
		displayName:  strings.TrimSpace(displayName),
		targetID:     newTargetID,
		generation:   nextGen,
		driver:       newDriver,
	}
	m.recordActivityLocked(ActivityEvent{
		Subsystem:      "desktop",
		Profile:        old.profile,
		ConnectionID:   connID,
		AccountID:      newAccountID,
		Generation:     nextGen,
		Target:         newTargetID,
		Operation:      "replace_target",
		State:          string(DesktopStateTargetReplaced),
		Detail:         "account or target replaced; reselection required",
		HandbackReason: HandbackTargetReplaced,
		StoppedTarget:  old.targetID,
	})
	m.mu.Unlock()

	if hub, ok := m.gate.(*OwnerControlHub); ok {
		hub.ClearTargetSelection("desktop target replaced; owner reselection required")
	}
	releaseSessionsAsyncSafe(stoppedSessions)
	return nextGen, nil
}

// GrantClientDesktop records an explicit, generation-bound owner grant for client desktop attachment.
func (m *DesktopSessionManager) GrantClientDesktop(req DesktopGrantRequest) (policy.Action, error) {
	if m.gate == nil {
		return policy.Action{}, ErrOwnerControlsUnauthorized
	}
	if err := m.gate.CheckTarget(m.now(), req.TargetID); err != nil {
		return policy.Action{}, err
	}
	if m.actions == nil {
		return policy.Action{}, errors.New("policy store is required for client desktop grants")
	}
	if strings.TrimSpace(req.GrantID) == "" {
		return policy.Action{}, errors.New("grant_id is required")
	}

	m.mu.Lock()
	t, ok := m.targets[strings.TrimSpace(req.ConnectionID)]
	if !ok {
		m.mu.Unlock()
		return policy.Action{}, ErrSessionNotFound
	}
	if t.profile != ProfileClientGranted {
		m.mu.Unlock()
		return policy.Action{}, fmt.Errorf("%w: target %q is not a client desktop", ErrTargetSwitchBlocked, t.connectionID)
	}
	if t.accountID != strings.TrimSpace(req.AccountID) || t.targetID != strings.TrimSpace(req.TargetID) {
		m.mu.Unlock()
		return policy.Action{}, ErrTargetReplaced
	}
	connID := t.connectionID
	accountID := t.accountID
	generation := t.generation
	targetID := t.targetID
	owner := strings.TrimSpace(req.Owner)
	if owner == "" {
		owner = m.gate.State().OwnerID
	}
	if owner == "" {
		owner = "owner"
	}
	m.mu.Unlock()

	action := m.buildClientAction(connID, accountID, generation, targetID, req.Revision, owner)

	if err := m.actions.GrantOwner(req.GrantID, action); err != nil {
		return policy.Action{}, err
	}
	m.recordActivity(ActivityEvent{
		Subsystem:    "desktop",
		Profile:      ProfileClientGranted,
		ConnectionID: action.Connection,
		AccountID:    action.Account,
		Generation:   action.Generation,
		Target:       action.Target,
		Operation:    "grant_client_desktop",
		State:        "granted",
		Detail:       "explicit client desktop grant recorded",
	})
	return action, nil
}

func (m *DesktopSessionManager) buildClientAction(connID, accountID string, generation uint64, targetID string, revision int64, owner string) policy.Action {
	device := ""
	origin := ""
	if m.actions != nil && connID != "" {
		if binding, ok := m.actions.Connection(connID); ok && !binding.Revoked && binding.Account == accountID && binding.Generation == generation {
			device = binding.Device
			origin = binding.Origin
		}
	}
	return policy.Action{
		Revision:       revision,
		Operation:      "desktop_control",
		Connection:     connID,
		Account:        accountID,
		Generation:     generation,
		Device:         device,
		Origin:         origin,
		Target:         targetID,
		Payload:        ProfileClientGranted,
		Classification: "private_client_desktop",
		Owner:          owner,
	}
}

// RevokeGrant revokes a client desktop grant and immediately halts any active sessions using it.
func (m *DesktopSessionManager) RevokeGrant(grantID, reason string) error {
	if m.actions == nil {
		return errors.New("policy store is required")
	}
	if err := m.actions.RevokeOwner(grantID); err != nil {
		return err
	}
	reason = sanitizeActivityText(reason)
	if reason == "" {
		reason = "desktop grant revoked"
	}
	m.mu.Lock()
	var halted []haltedDesktop
	for _, s := range m.sessions {
		if s.view.State != DesktopStateActive || s.view.Profile != ProfileClientGranted {
			continue
		}
		dec, _, err := m.actions.Proposal(s.action)
		if err != nil || dec != policy.Authorized {
			if h, ok := m.haltSessionLocked(s, DesktopStateRevoked, HandbackOwnerStop, reason, false); ok {
				halted = append(halted, h)
			}
		}
	}
	m.mu.Unlock()
	releaseSessionsAsyncSafe(halted)
	return nil
}

// OpenSession opens either an isolated server office desktop (default) or an explicitly granted client desktop.
// Remote input fails closed unless OwnerControlGate is authorized.
func (m *DesktopSessionManager) OpenSession(ctx context.Context, req DesktopSessionRequest) (DesktopSessionView, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return DesktopSessionView{}, err
	}

	profile := strings.TrimSpace(req.Profile)
	if profile == "" {
		profile = ProfileServerIsolated
	}
	if profile != ProfileServerIsolated && profile != ProfileClientGranted {
		return DesktopSessionView{}, fmt.Errorf("unsupported desktop profile %q", profile)
	}

	// T025 fail-closed gate: remote input and ANY client desktop attachment require authorized owner controls.
	if req.AllowInput || profile == ProfileClientGranted {
		if m.gate == nil {
			return DesktopSessionView{}, ErrOwnerControlsUnauthorized
		}
		if err := m.gate.Check(m.now()); err != nil {
			return DesktopSessionView{}, err
		}
	}

	m.mu.Lock()
	connID := strings.TrimSpace(req.ConnectionID)
	if connID == "" && profile == ProfileServerIsolated {
		connID = m.defaultConn
	}
	t, ok := m.targets[connID]
	if !ok {
		m.mu.Unlock()
		return DesktopSessionView{}, fmt.Errorf("%w: no target for connection %q", ErrSessionNotFound, connID)
	}
	// Never silently switch between isolated server desktop and real client desktop!
	if t.profile != profile {
		m.mu.Unlock()
		return DesktopSessionView{}, fmt.Errorf("%w: requested profile %q but target %q is %q", ErrTargetSwitchBlocked, profile, connID, t.profile)
	}
	if req.AccountID != "" && t.accountID != strings.TrimSpace(req.AccountID) {
		m.mu.Unlock()
		return DesktopSessionView{}, ErrTargetReplaced
	}
	if req.TargetID != "" && t.targetID != strings.TrimSpace(req.TargetID) {
		m.mu.Unlock()
		return DesktopSessionView{}, ErrTargetReplaced
	}
	targetCopy := *t
	m.mu.Unlock()

	var action policy.Action
	if profile == ProfileClientGranted {
		if !req.ExplicitTaskRequest {
			return DesktopSessionView{}, fmt.Errorf("%w: real client desktop requires explicit task request", ErrDesktopInputBlocked)
		}
		if err := m.gate.CheckTarget(m.now(), targetCopy.targetID); err != nil {
			return DesktopSessionView{}, err
		}
		if m.actions == nil {
			return DesktopSessionView{}, ErrOwnerControlsUnauthorized
		}
		owner := m.gate.State().OwnerID
		if owner == "" {
			owner = "owner"
		}
		action = m.buildClientAction(
			targetCopy.connectionID,
			targetCopy.accountID,
			targetCopy.generation,
			targetCopy.targetID,
			req.Revision,
			owner,
		)
		decision, _, err := m.actions.Proposal(action)
		if err != nil {
			return DesktopSessionView{}, err
		}
		if decision != policy.Authorized {
			return DesktopSessionView{}, policy.ErrApprovalRequired
		}
	}

	if !targetCopy.driver.Connected() {
		return DesktopSessionView{}, ErrDesktopDisconnected
	}

	snap, err := targetCopy.driver.Inspect(ctx)
	if err != nil {
		return DesktopSessionView{}, err
	}
	if snap.TargetID != "" && snap.TargetID != targetCopy.targetID {
		return DesktopSessionView{}, ErrTargetSwitchBlocked
	}
	if hbReason, needHB := detectDesktopHandback(snap); needHB {
		m.recordActivity(ActivityEvent{
			Subsystem:      "desktop",
			Profile:        profile,
			ConnectionID:   targetCopy.connectionID,
			AccountID:      targetCopy.accountID,
			Generation:     targetCopy.generation,
			Target:         targetCopy.targetID,
			Operation:      "open_session",
			State:          string(DesktopStateHandback),
			Detail:         "auth/lock/captcha prompt detected; handing back to owner",
			HandbackReason: hbReason,
			StoppedTarget:  targetCopy.targetID,
		})
		return DesktopSessionView{}, fmt.Errorf("%w: %s", ErrHandbackRequired, hbReason)
	}

	now := m.now().UTC()
	sessCtx, cancel := context.WithCancel(context.Background())
	sessID := newOpaqueID("desk")
	s := &desktopSession{
		view: DesktopSessionView{
			ID:           sessID,
			Profile:      profile,
			ConnectionID: targetCopy.connectionID,
			AccountID:    targetCopy.accountID,
			DisplayName:  targetCopy.displayName,
			TargetID:     targetCopy.targetID,
			Generation:   targetCopy.generation,
			Revision:     req.Revision,
			AllowInput:   req.AllowInput,
			State:        DesktopStateActive,
			CreatedAt:    now,
			UpdatedAt:    now,
		},
		driver: targetCopy.driver,
		action: action,
		ctx:    sessCtx,
		cancel: cancel,
	}

	if req.AllowInput || profile == ProfileClientGranted {
		if m.gate == nil {
			cancel()
			return DesktopSessionView{}, ErrOwnerControlsUnauthorized
		}
		if profile == ProfileClientGranted {
			if err := m.gate.CheckTarget(m.now(), targetCopy.targetID); err != nil {
				cancel()
				return DesktopSessionView{}, err
			}
		} else {
			if err := m.gate.Check(m.now()); err != nil {
				cancel()
				return DesktopSessionView{}, err
			}
		}
	}

	if m.gate != nil {
		s.unsub = m.gate.SubscribeStop(func(reason string) {
			st := m.gate.State()
			targetState := DesktopStateStopped
			hb := HandbackOwnerStop
			if st.ControlLost {
				targetState = DesktopStateControlLost
				hb = HandbackControlLoss
			}
			m.haltSessionByID(sessID, targetState, hb, reason, false)
		})
	}

	var gateGen uint64
	if req.AllowInput || profile == ProfileClientGranted {
		// Re-check owner controls unlocked after subscribing so any expiry/stop between
		// Inspect and SubscribeStop fails closed without holding m.mu during Check.
		if profile == ProfileClientGranted {
			if err := m.gate.CheckTarget(m.now(), targetCopy.targetID); err != nil {
				if s.unsub != nil {
					s.unsub()
				}
				cancel()
				return DesktopSessionView{}, err
			}
		} else {
			if err := m.gate.Check(m.now()); err != nil {
				if s.unsub != nil {
					s.unsub()
				}
				cancel()
				return DesktopSessionView{}, err
			}
		}
		gateGen = m.gate.State().Generation
	}

	m.mu.Lock()
	// Re-check target generation didn't change while inspecting!
	cur, exists := m.targets[targetCopy.connectionID]
	if !exists || cur.generation != targetCopy.generation || cur.accountID != targetCopy.accountID || cur.targetID != targetCopy.targetID {
		m.mu.Unlock()
		if s.unsub != nil {
			s.unsub()
		}
		cancel()
		return DesktopSessionView{}, ErrTargetReplaced
	}
	if req.AllowInput || profile == ProfileClientGranted {
		// Leaf-lock state check only (never calls gate.Check while holding m.mu).
		st := m.gate.State()
		checkNow := m.now().UTC()
		expired := !st.LastHeartbeat.IsZero() && st.HeartbeatTTL > 0 && checkNow.Sub(st.LastHeartbeat) > st.HeartbeatTTL
		if st.Stopped || st.ControlLost || !st.Authorized || !st.ActivityVisible || !st.StopArmed || !st.HandbackReady || st.Generation != gateGen || expired || (profile == ProfileClientGranted && st.SelectedTarget != targetCopy.targetID) {
			m.mu.Unlock()
			if s.unsub != nil {
				s.unsub()
			}
			cancel()
			if expired {
				_ = m.gate.Check(checkNow)
				return DesktopSessionView{}, ErrControlLoss
			}
			if st.Stopped {
				return DesktopSessionView{}, ErrOwnerStopped
			}
			if st.ControlLost || st.Generation != gateGen {
				return DesktopSessionView{}, ErrControlLoss
			}
			if profile == ProfileClientGranted && st.SelectedTarget != targetCopy.targetID {
				return DesktopSessionView{}, fmt.Errorf("%w: target %q is not selected by owner", ErrTargetSwitchBlocked, targetCopy.targetID)
			}
			return DesktopSessionView{}, ErrOwnerControlsUnauthorized
		}
	}
	m.sessions[sessID] = s
	m.recordActivityLocked(ActivityEvent{
		Subsystem:    "desktop",
		SessionID:    sessID,
		Profile:      profile,
		ConnectionID: targetCopy.connectionID,
		AccountID:    targetCopy.accountID,
		Generation:   targetCopy.generation,
		Target:       targetCopy.targetID,
		Operation:    "open_session",
		State:        string(DesktopStateActive),
		Detail:       "desktop session active",
	})
	view := s.view
	m.mu.Unlock()
	return view, nil
}

// SendInput dispatches one validated input event to an active desktop session.
// It fails closed on missing owner controls, control loss, disconnect, revocation,
// target replacement, or login/MFA/CAPTCHA/lock prompt detection.
func (m *DesktopSessionManager) SendInput(ctx context.Context, sessionID string, ev DesktopInputEvent) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateDesktopInputEvent(ev); err != nil {
		return err
	}

	s, err := m.validateInputPreconditions(sessionID)
	if err != nil {
		return err
	}

	// Serialize input delivery per session so disconnect/release cannot race with driver sends.
	s.inputMu.Lock()
	defer s.inputMu.Unlock()

	if _, err := m.validateInputPreconditions(sessionID); err != nil {
		return err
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

	// Re-check live snapshot for lock screen, login, MFA, CAPTCHA, or silent target swap.
	snap, err := s.driver.Inspect(callCtx)
	if err != nil {
		if errors.Is(err, ErrDesktopDisconnected) || !s.driver.Connected() {
			m.haltSessionByID(sessionID, DesktopStateDisconnected, HandbackControlLoss, "desktop disconnected before input", false)
			return ErrDesktopDisconnected
		}
		return err
	}
	if snap.TargetID != "" && snap.TargetID != s.view.TargetID {
		m.haltSessionByID(sessionID, DesktopStateTargetReplaced, HandbackTargetReplaced, "desktop target changed unexpectedly", true)
		return ErrTargetSwitchBlocked
	}
	if hbReason, needHB := detectDesktopHandback(snap); needHB {
		m.haltSessionByID(sessionID, DesktopStateHandback, hbReason, "sensitive prompt detected; handing back to owner", false)
		return fmt.Errorf("%w: %s", ErrHandbackRequired, hbReason)
	}

	if sendErr := s.driver.SendInput(callCtx, ev); sendErr != nil {
		if errors.Is(sendErr, ErrDesktopDisconnected) || !s.driver.Connected() {
			m.haltSessionByID(sessionID, DesktopStateDisconnected, HandbackControlLoss, "desktop disconnected during input", false)
			releaseCtx, rCancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = s.driver.ReleaseAllInputs(releaseCtx)
			rCancel()
			return ErrDesktopDisconnected
		}
		if s.ctx.Err() != nil || callCtx.Err() != nil || ctx.Err() != nil {
			releaseCtx, rCancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = s.driver.ReleaseAllInputs(releaseCtx)
			rCancel()
			if s.ctx.Err() != nil {
				return m.sessionError(sessionID)
			}
		}
		return sendErr
	}

	m.mu.Lock()
	state := s.view.State
	if state == DesktopStateActive && s.ctx.Err() == nil && ctx.Err() == nil {
		s.view.InputCount++
		s.view.UpdatedAt = m.now().UTC()
		m.recordActivityLocked(ActivityEvent{
			Subsystem:    "desktop",
			SessionID:    s.view.ID,
			Profile:      s.view.Profile,
			ConnectionID: s.view.ConnectionID,
			AccountID:    s.view.AccountID,
			Generation:   s.view.Generation,
			Target:       s.view.TargetID,
			Operation:    string(ev.Kind),
			State:        string(DesktopStateActive),
		})
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()
	// Session halted or caller context cancelled while driver SendInput was in flight:
	// release all inputs again under s.inputMu so no MouseDown/KeyDown can stay latched.
	releaseCtx, rCancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = s.driver.ReleaseAllInputs(releaseCtx)
	rCancel()
	if state != DesktopStateActive {
		return desktopStateToError(state)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return ErrOwnerStopped
}

// StreamMouse sends a sequence of mouse input events, stopping immediately on disconnect,
// owner stop, control loss, or revocation, and releasing any held mouse button.
func (m *DesktopSessionManager) StreamMouse(ctx context.Context, sessionID string, events []DesktopInputEvent, stepDelay time.Duration) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	sent := 0
	for i, ev := range events {
		switch ev.Kind {
		case DesktopInputMouseMove, DesktopInputMouseDown, DesktopInputMouseUp, DesktopInputMouseClick, DesktopInputMouseScroll:
		default:
			return sent, fmt.Errorf("%w: non-mouse event %q in mouse stream", ErrDesktopInputBlocked, ev.Kind)
		}
		if err := m.SendInput(ctx, sessionID, ev); err != nil {
			return sent, err
		}
		sent++
		if stepDelay > 0 && i < len(events)-1 {
			sessCtx := m.sessionContext(sessionID)
			timer := time.NewTimer(stepDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				m.haltSessionByID(sessionID, DesktopStateStopped, HandbackOwnerStop, "caller cancelled mouse stream", false)
				return sent, ctx.Err()
			case <-sessCtx.Done():
				timer.Stop()
				return sent, m.sessionError(sessionID)
			case <-timer.C:
			}
		}
	}
	return sent, nil
}

func (m *DesktopSessionManager) validateInputPreconditions(sessionID string) (*desktopSession, error) {
	m.mu.Lock()
	s, ok := m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return nil, ErrSessionNotFound
	}
	state := s.view.State
	allowInput := s.view.AllowInput
	profile := s.view.Profile
	connID := s.view.ConnectionID
	gen := s.view.Generation
	accountID := s.view.AccountID
	targetID := s.view.TargetID
	action := s.action
	driver := s.driver
	t := m.targets[connID]
	m.mu.Unlock()

	if state != DesktopStateActive {
		return nil, desktopStateToError(state)
	}
	if !allowInput {
		return nil, fmt.Errorf("%w: session opened read-only", ErrDesktopInputBlocked)
	}
	if m.gate == nil {
		m.haltSessionByID(sessionID, DesktopStateStopped, HandbackControlLoss, "owner controls missing", false)
		return nil, ErrOwnerControlsUnauthorized
	}
	if profile == ProfileClientGranted {
		if err := m.gate.CheckTarget(m.now(), targetID); err != nil {
			st := DesktopStateControlLost
			hb := HandbackControlLoss
			if errors.Is(err, ErrOwnerStopped) {
				st = DesktopStateStopped
				hb = HandbackOwnerStop
			}
			m.haltSessionByID(sessionID, st, hb, err.Error(), false)
			return nil, err
		}
	} else {
		if err := m.gate.Check(m.now()); err != nil {
			st := DesktopStateControlLost
			hb := HandbackControlLoss
			if errors.Is(err, ErrOwnerStopped) {
				st = DesktopStateStopped
				hb = HandbackOwnerStop
			}
			m.haltSessionByID(sessionID, st, hb, err.Error(), false)
			return nil, err
		}
	}
	if t == nil || t.generation != gen || t.accountID != accountID || t.targetID != targetID || t.driver != driver {
		m.haltSessionByID(sessionID, DesktopStateTargetReplaced, HandbackTargetReplaced, "target or connection generation changed", true)
		return nil, ErrTargetReplaced
	}
	if !driver.Connected() {
		m.haltSessionByID(sessionID, DesktopStateDisconnected, HandbackControlLoss, "desktop connection dropped", false)
		return nil, ErrDesktopDisconnected
	}
	if profile == ProfileClientGranted {
		if m.actions == nil {
			m.haltSessionByID(sessionID, DesktopStateRevoked, HandbackOwnerStop, "policy store unavailable", false)
			return nil, ErrOwnerControlsUnauthorized
		}
		dec, _, err := m.actions.Proposal(action)
		if err != nil {
			m.haltSessionByID(sessionID, DesktopStateRevoked, HandbackTargetReplaced, err.Error(), errors.Is(err, policy.ErrStale))
			return nil, err
		}
		if dec != policy.Authorized {
			m.haltSessionByID(sessionID, DesktopStateRevoked, HandbackOwnerStop, "client desktop grant revoked", false)
			return nil, ErrSessionRevoked
		}
	}
	return s, nil
}

// NotifyDisconnect immediately halts every desktop session bound to connectionID and releases all inputs.
func (m *DesktopSessionManager) NotifyDisconnect(connectionID, reason string) int {
	reason = sanitizeActivityText(reason)
	if reason == "" {
		reason = "connection disconnected"
	}
	m.mu.Lock()
	halted := m.haltByConnectionLocked(strings.TrimSpace(connectionID), DesktopStateDisconnected, HandbackControlLoss, reason, false)
	m.mu.Unlock()
	releaseSessionsAsyncSafe(halted)
	return len(halted)
}

// RevokeConnection immediately halts every desktop session bound to connectionID,
// removes the target registration so new sessions cannot open, and releases all inputs.
func (m *DesktopSessionManager) RevokeConnection(connectionID, reason string) int {
	connID := strings.TrimSpace(connectionID)
	if connID == "" {
		return 0
	}
	reason = sanitizeActivityText(reason)
	if reason == "" {
		reason = "connection revoked"
	}
	m.mu.Lock()
	halted := m.haltByConnectionLocked(connID, DesktopStateRevoked, HandbackOwnerStop, reason, false)
	if old, ok := m.targets[connID]; ok {
		delete(m.targets, connID)
		if m.defaultConn == connID {
			m.defaultConn = ""
		}
		m.recordActivityLocked(ActivityEvent{
			Subsystem:      "desktop",
			Profile:        old.profile,
			ConnectionID:   connID,
			AccountID:      old.accountID,
			Generation:     old.generation,
			Target:         old.targetID,
			Operation:      "revoke_connection",
			State:          string(DesktopStateRevoked),
			Detail:         reason,
			HandbackReason: HandbackOwnerStop,
			StoppedTarget:  old.targetID,
		})
	}
	m.mu.Unlock()
	releaseSessionsAsyncSafe(halted)
	return len(halted)
}

// OnConnectionReplaced synchronizes an external connection replacement into the desktop manager,
// immediately halting active sessions, advancing generation, and requiring fresh selection and grant.
func (m *DesktopSessionManager) OnConnectionReplaced(connectionID, newAccountID, displayName, newTargetID string, newGen uint64) int {
	connID := strings.TrimSpace(connectionID)
	if connID == "" {
		return 0
	}
	m.mu.Lock()
	halted := m.haltByConnectionLocked(connID, DesktopStateTargetReplaced, HandbackTargetReplaced, "connection account or target replaced; fresh selection and grant required", true)
	if old, ok := m.targets[connID]; ok {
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
		m.targets[connID] = &desktopTarget{
			connectionID: connID,
			profile:      old.profile,
			accountID:    acct,
			displayName:  lbl,
			targetID:     tgt,
			generation:   nextGen,
			driver:       old.driver,
		}
		m.recordActivityLocked(ActivityEvent{
			Subsystem:      "desktop",
			Profile:        old.profile,
			ConnectionID:   connID,
			AccountID:      acct,
			Generation:     nextGen,
			Target:         tgt,
			Operation:      "replace_target",
			State:          string(DesktopStateTargetReplaced),
			Detail:         "connection replaced; reselection required",
			HandbackReason: HandbackTargetReplaced,
			StoppedTarget:  old.targetID,
		})
	}
	m.mu.Unlock()
	releaseSessionsAsyncSafe(halted)
	return len(halted)
}

// StopSession halts one session immediately and releases all inputs.
func (m *DesktopSessionManager) StopSession(sessionID, reason string) error {
	reason = sanitizeActivityText(reason)
	if reason == "" {
		reason = "session stopped by owner"
	}
	if !m.haltSessionByID(sessionID, DesktopStateStopped, HandbackOwnerStop, reason, false) {
		return ErrSessionNotFound
	}
	return nil
}

// StopAll halts every active desktop session immediately and releases all inputs.
func (m *DesktopSessionManager) StopAll(reason string) int {
	reason = sanitizeActivityText(reason)
	if reason == "" {
		reason = "all desktop sessions stopped by owner"
	}
	m.mu.Lock()
	var halted []haltedDesktop
	for _, s := range m.sessions {
		if s.view.State == DesktopStateActive {
			if h, ok := m.haltSessionLocked(s, DesktopStateStopped, HandbackOwnerStop, reason, false); ok {
				halted = append(halted, h)
			}
		}
	}
	m.mu.Unlock()
	releaseSessionsAsyncSafe(halted)
	return len(halted)
}

// Session returns a snapshot of a desktop session.
func (m *DesktopSessionManager) Session(sessionID string) (DesktopSessionView, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[sessionID]
	if !ok {
		return DesktopSessionView{}, false
	}
	return s.view, true
}

// Activity returns live activity events recorded by this manager.
func (m *DesktopSessionManager) Activity() []ActivityEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ActivityEvent, len(m.activity))
	copy(out, m.activity)
	return out
}

func (m *DesktopSessionManager) sessionContext(sessionID string) context.Context {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.sessions[sessionID]; ok {
		return s.ctx
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func (m *DesktopSessionManager) sessionError(sessionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[sessionID]
	if !ok {
		return ErrSessionNotFound
	}
	return desktopStateToError(s.view.State)
}

func (m *DesktopSessionManager) haltSessionByID(sessionID string, state DesktopSessionState, hb HandbackReason, reason string, reselect bool) bool {
	m.mu.Lock()
	s, ok := m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return false
	}
	h, changed := m.haltSessionLocked(s, state, hb, reason, reselect)
	m.mu.Unlock()
	if changed {
		releaseSessionsAsyncSafe([]haltedDesktop{h})
	}
	return true
}

func (m *DesktopSessionManager) haltByConnectionLocked(connID string, state DesktopSessionState, hb HandbackReason, reason string, reselect bool) []haltedDesktop {
	var halted []haltedDesktop
	for _, s := range m.sessions {
		if s.view.ConnectionID == connID && s.view.State == DesktopStateActive {
			if h, ok := m.haltSessionLocked(s, state, hb, reason, reselect); ok {
				halted = append(halted, h)
			}
		}
	}
	return halted
}

func (m *DesktopSessionManager) haltSessionLocked(s *desktopSession, state DesktopSessionState, hb HandbackReason, reason string, reselect bool) (haltedDesktop, bool) {
	if s.view.State != DesktopStateActive {
		return haltedDesktop{}, false
	}
	s.view.State = state
	s.view.StopReason = sanitizeActivityText(reason)
	s.view.HandbackReason = hb
	s.view.StoppedTarget = s.view.TargetID
	s.view.RequiresReselection = reselect
	s.view.UpdatedAt = m.now().UTC()
	if s.cancel != nil {
		s.cancel()
	}
	unsub := s.unsub
	s.unsub = nil
	m.recordActivityLocked(ActivityEvent{
		Subsystem:      "desktop",
		SessionID:      s.view.ID,
		Profile:        s.view.Profile,
		ConnectionID:   s.view.ConnectionID,
		AccountID:      s.view.AccountID,
		Generation:     s.view.Generation,
		Target:         s.view.TargetID,
		Operation:      "halt_session",
		State:          string(state),
		Detail:         reason,
		HandbackReason: hb,
		StoppedTarget:  s.view.TargetID,
	})
	return haltedDesktop{driver: s.driver, unsub: unsub}, true
}

func releaseSessionsAsyncSafe(sessions []haltedDesktop) {
	for _, s := range sessions {
		if s.unsub != nil {
			s.unsub()
		}
		if s.driver == nil {
			continue
		}
		releaseCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = s.driver.ReleaseAllInputs(releaseCtx)
		cancel()
	}
}

func (m *DesktopSessionManager) recordActivity(ev ActivityEvent) {
	m.mu.Lock()
	m.recordActivityLocked(ev)
	m.mu.Unlock()
}

func (m *DesktopSessionManager) recordActivityLocked(ev ActivityEvent) {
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

func desktopStateToError(state DesktopSessionState) error {
	switch state {
	case DesktopStateDisconnected:
		return ErrDesktopDisconnected
	case DesktopStateControlLost:
		return ErrControlLoss
	case DesktopStateRevoked:
		return ErrSessionRevoked
	case DesktopStateTargetReplaced:
		return ErrTargetReplaced
	case DesktopStateHandback:
		return ErrHandbackRequired
	case DesktopStateStopped:
		return ErrOwnerStopped
	default:
		return ErrDesktopInputBlocked
	}
}

func validateDesktopInputEvent(ev DesktopInputEvent) error {
	switch ev.Kind {
	case DesktopInputMouseMove:
		if ev.X < 0 || ev.Y < 0 || ev.X > maxDesktopCoord || ev.Y > maxDesktopCoord {
			return fmt.Errorf("%w: coordinates out of bounds", ErrDesktopInputBlocked)
		}
	case DesktopInputMouseDown, DesktopInputMouseUp, DesktopInputMouseClick:
		if ev.X < 0 || ev.Y < 0 || ev.X > maxDesktopCoord || ev.Y > maxDesktopCoord {
			return fmt.Errorf("%w: coordinates out of bounds", ErrDesktopInputBlocked)
		}
		switch ev.Button {
		case "left", "middle", "right":
		default:
			return fmt.Errorf("%w: invalid mouse button %q", ErrDesktopInputBlocked, ev.Button)
		}
	case DesktopInputMouseScroll:
		if ev.DeltaX < -1000 || ev.DeltaX > 1000 || ev.DeltaY < -1000 || ev.DeltaY > 1000 {
			return fmt.Errorf("%w: scroll delta out of bounds", ErrDesktopInputBlocked)
		}
	case DesktopInputKeyDown, DesktopInputKeyUp:
		if strings.TrimSpace(ev.Key) == "" || len(ev.Key) > 32 {
			return fmt.Errorf("%w: invalid key name", ErrDesktopInputBlocked)
		}
	case DesktopInputKeyType:
		if ev.Text == "" || len(ev.Text) > maxDesktopTextInputBytes || !utf8.ValidString(ev.Text) {
			return fmt.Errorf("%w: invalid text input", ErrDesktopInputBlocked)
		}
		if desktopSecretTextRe.MatchString(ev.Text) {
			return fmt.Errorf("%w: credential or secret text cannot be typed automatically", ErrDesktopInputBlocked)
		}
	default:
		return fmt.Errorf("%w: unsupported desktop input kind %q", ErrDesktopInputBlocked, ev.Kind)
	}
	return nil
}

func detectDesktopHandback(snap DesktopSnapshot) (HandbackReason, bool) {
	if snap.Locked {
		return HandbackLockScreen, true
	}
	if snap.AuthPrompt {
		if snap.PromptKind != HandbackNone {
			return snap.PromptKind, true
		}
		return HandbackLogin, true
	}
	combined := strings.ToLower(snap.AppName + " " + snap.WindowTitle)
	switch {
	case strings.Contains(combined, "captcha") || strings.Contains(combined, "verify you are human") || strings.Contains(combined, "turnstile"):
		return HandbackCAPTCHA, true
	case strings.Contains(combined, "authenticator") || strings.Contains(combined, "two-factor") || strings.Contains(combined, "2fa") || strings.Contains(combined, "mfa") || strings.Contains(combined, "one-time code") || strings.Contains(combined, "security key"):
		return HandbackMFA, true
	case strings.Contains(combined, "polkit") || strings.Contains(combined, "sudo") || strings.Contains(combined, "keychain") || strings.Contains(combined, "1password") || strings.Contains(combined, "bitwarden") || strings.Contains(combined, "keepass") || strings.Contains(combined, "unlock keyring"):
		return HandbackPrivilegePrompt, true
	case strings.Contains(combined, "sign in") || strings.Contains(combined, "log in") || strings.Contains(combined, "enter password") || strings.Contains(combined, "lock screen"):
		return HandbackLogin, true
	}
	return HandbackNone, false
}

// Handler returns an HTTP handler for owner-authenticated desktop session control.
// Mount under /api/desktop and /api/desktop/ behind owner authentication in server.go.
func (m *DesktopSessionManager) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")

		p := r.URL.Path
		switch {
		case p == "/api/desktop/activity":
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", "GET")
				desktopWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			desktopWriteJSON(w, http.StatusOK, map[string]any{"activity": m.Activity()})

		case p == "/api/desktop/stop":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				desktopWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			var req struct {
				Reason string `json:"reason"`
			}
			_ = desktopDecodeJSONBody(w, r, 4096, &req)
			stopped := m.StopAll(req.Reason)
			desktopWriteJSON(w, http.StatusOK, map[string]any{"stopped": stopped})

		case p == "/api/desktop/sessions":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				desktopWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			var req DesktopSessionRequest
			if err := desktopDecodeJSONBody(w, r, 8192, &req); err != nil {
				desktopWriteDecodeError(w, err)
				return
			}
			view, err := m.OpenSession(r.Context(), req)
			if err != nil {
				desktopWriteError(w, err)
				return
			}
			desktopWriteJSON(w, http.StatusCreated, view)

		case p == "/api/desktop/grants":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				desktopWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			var req DesktopGrantRequest
			if err := desktopDecodeJSONBody(w, r, 8192, &req); err != nil {
				desktopWriteDecodeError(w, err)
				return
			}
			act, err := m.GrantClientDesktop(req)
			if err != nil {
				desktopWriteError(w, err)
				return
			}
			desktopWriteJSON(w, http.StatusCreated, act)

		case strings.HasPrefix(p, "/api/desktop/grants/"):
			parts := strings.Split(strings.Trim(strings.TrimPrefix(p, "/api/desktop/grants/"), "/"), "/")
			if len(parts) != 2 || parts[0] == "" || parts[1] != "revoke" {
				desktopWriteJSONError(w, http.StatusNotFound, "not found")
				return
			}
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				desktopWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			var req struct {
				Reason string `json:"reason"`
			}
			_ = desktopDecodeJSONBody(w, r, 4096, &req)
			if err := m.RevokeGrant(parts[0], req.Reason); err != nil {
				desktopWriteError(w, err)
				return
			}
			desktopWriteJSON(w, http.StatusOK, map[string]any{"revoked": true, "grant_id": parts[0]})

		case strings.HasPrefix(p, "/api/desktop/connections/"):
			parts := strings.Split(strings.Trim(strings.TrimPrefix(p, "/api/desktop/connections/"), "/"), "/")
			if len(parts) != 2 || parts[0] == "" || parts[1] != "disconnect" {
				desktopWriteJSONError(w, http.StatusNotFound, "not found")
				return
			}
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				desktopWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			var req struct {
				Reason string `json:"reason"`
			}
			_ = desktopDecodeJSONBody(w, r, 4096, &req)
			halted := m.NotifyDisconnect(parts[0], req.Reason)
			desktopWriteJSON(w, http.StatusOK, map[string]any{"disconnected": true, "halted": halted})

		case strings.HasPrefix(p, "/api/desktop/sessions/"):
			parts := strings.Split(strings.Trim(strings.TrimPrefix(p, "/api/desktop/sessions/"), "/"), "/")
			if len(parts) == 1 && parts[0] != "" {
				if r.Method != http.MethodGet {
					w.Header().Set("Allow", "GET")
					desktopWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
					return
				}
				view, ok := m.Session(parts[0])
				if !ok {
					desktopWriteJSONError(w, http.StatusNotFound, "session not found")
					return
				}
				desktopWriteJSON(w, http.StatusOK, view)
				return
			}
			if len(parts) != 2 || parts[0] == "" {
				desktopWriteJSONError(w, http.StatusNotFound, "not found")
				return
			}
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				desktopWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			switch parts[1] {
			case "input":
				var ev DesktopInputEvent
				if err := desktopDecodeJSONBody(w, r, 4096, &ev); err != nil {
					desktopWriteDecodeError(w, err)
					return
				}
				if err := m.SendInput(r.Context(), parts[0], ev); err != nil {
					desktopWriteError(w, err)
					return
				}
				desktopWriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
			case "stop":
				var req struct {
					Reason string `json:"reason"`
				}
				_ = desktopDecodeJSONBody(w, r, 4096, &req)
				if err := m.StopSession(parts[0], req.Reason); err != nil {
					desktopWriteError(w, err)
					return
				}
				desktopWriteJSON(w, http.StatusOK, map[string]bool{"stopped": true})
			default:
				desktopWriteJSONError(w, http.StatusNotFound, "not found")
			}

		default:
			desktopWriteJSONError(w, http.StatusNotFound, "not found")
		}
	})
}

func desktopWriteError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrSessionNotFound), errors.Is(err, policy.ErrNotFound):
		desktopWriteJSONError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrOwnerControlsUnauthorized), errors.Is(err, ErrOwnerStopped),
		errors.Is(err, ErrControlLoss), errors.Is(err, ErrSessionRevoked),
		errors.Is(err, ErrDesktopInputBlocked), errors.Is(err, policy.ErrApprovalRequired),
		errors.Is(err, policy.ErrDenied):
		desktopWriteJSONError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrTargetReplaced), errors.Is(err, ErrTargetSwitchBlocked),
		errors.Is(err, ErrHandbackRequired), errors.Is(err, ErrDesktopDisconnected),
		errors.Is(err, policy.ErrStale):
		desktopWriteJSONError(w, http.StatusConflict, err.Error())
	default:
		desktopWriteJSONError(w, http.StatusBadRequest, err.Error())
	}
}

func desktopWriteJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		desktopWriteJSONError(w, http.StatusInternalServerError, "failed to encode response")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func desktopWriteJSONError(w http.ResponseWriter, status int, msg string) {
	data, _ := json.Marshal(map[string]string{"error": msg})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func desktopDecodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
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

func desktopWriteDecodeError(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		desktopWriteJSONError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	desktopWriteJSONError(w, http.StatusBadRequest, "invalid json body")
}
