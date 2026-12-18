package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	actStateActive           = "active"
	actStateAwaitingHandback = "awaiting_handback"
	actStateReselectRequired = "reselect_required"
	actStateStopped          = "stopped"
	actStateCompleted        = "completed"

	actFileLimitBytes      = 4 << 20
	actMaxSessions         = 128
	actMaxAuditEntries     = 200
	actDefaultHeartbeatTTL = 30 * time.Second
	actMaxSubscribers      = 32
)

var (
	errActNotFound         = errors.New("activity session not found")
	errActControlStopped   = errors.New("remote control stopped or control channel lost")
	errActReselectRequired = errors.New("target account replaced; explicit reselection and fresh grant required")
	errActHandbackPending  = errors.New("session is paused awaiting owner handback")
	errActInvalid          = errors.New("invalid activity request")
)

type actTargetRef struct {
	Connection string `json:"connection"`
	Account    string `json:"account"`
	Generation uint64 `json:"generation"`
	TargetID   string `json:"target_id"`
	Label      string `json:"label"`
}

type actSession struct {
	ID                    string        `json:"id"`
	GoalID                string        `json:"goal_id,omitempty"`
	Kind                  string        `json:"kind"`
	Connection            string        `json:"connection"`
	Account               string        `json:"account"`
	Generation            uint64        `json:"generation"`
	TargetID              string        `json:"target_id"`
	TargetLabel           string        `json:"target_label"`
	GrantID               string        `json:"grant_id,omitempty"`
	State                 string        `json:"state"`
	RemoteInputAllowed    bool          `json:"remote_input_allowed"`
	RemoteInputEnabled    bool          `json:"remote_input_enabled"`
	ControlAttached       bool          `json:"control_attached"`
	ControlLost           bool          `json:"control_lost,omitempty"`
	ControlHeartbeatUntil *time.Time    `json:"control_heartbeat_until,omitempty"`
	HandbackReason        string        `json:"handback_reason,omitempty"`
	HandbackNote          string        `json:"handback_note,omitempty"`
	StopReason            string        `json:"stop_reason,omitempty"`
	StoppedTarget         *actTargetRef `json:"stopped_target,omitempty"`
	ReplacementCandidate  *actTargetRef `json:"replacement_candidate,omitempty"`
	InputCount            int           `json:"input_count,omitempty"`
	CreatedAt             time.Time     `json:"created_at"`
	UpdatedAt             time.Time     `json:"updated_at"`
}

type actAuditEntry struct {
	Time       string `json:"time"`
	Actor      string `json:"actor"`
	Kind       string `json:"kind"`
	SessionID  string `json:"session_id,omitempty"`
	Connection string `json:"connection,omitempty"`
	Summary    string `json:"summary"`
}

type actDiskState struct {
	Version  int             `json:"version"`
	Sessions []actSession    `json:"sessions"`
	Events   []actAuditEntry `json:"events,omitempty"`
}

type actStartSessionRequest struct {
	ID                 string `json:"id,omitempty"`
	GoalID             string `json:"goal_id,omitempty"`
	Kind               string `json:"kind"`
	Connection         string `json:"connection"`
	Account            string `json:"account"`
	Generation         uint64 `json:"generation"`
	TargetID           string `json:"target_id"`
	TargetLabel        string `json:"target_label"`
	GrantID            string `json:"grant_id,omitempty"`
	RemoteInputAllowed bool   `json:"remote_input_allowed"`
	AttachControl      bool   `json:"attach_control"`
	HeartbeatMS        int64  `json:"heartbeat_ms,omitempty"`
}

type actSelectTargetRequest struct {
	Account           string `json:"account"`
	Generation        uint64 `json:"generation"`
	TargetID          string `json:"target_id"`
	TargetLabel       string `json:"target_label"`
	Grant             bool   `json:"grant"`
	GrantID           string `json:"grant_id,omitempty"`
	EnableRemoteInput bool   `json:"enable_remote_input"`
	HeartbeatMS       int64  `json:"heartbeat_ms,omitempty"`
}

type actRemoteInputRequest struct {
	Kind   string `json:"kind"` // mouse_move, mouse_click, key_press, scroll, extract
	Detail string `json:"detail,omitempty"`
}

type actSubscriber struct {
	ch               chan struct{}
	attachedSessions map[string]struct{}
}

type activityHub struct {
	mu                sync.Mutex
	path              string
	now               func() time.Time
	secrets           []string
	sessions          map[string]*actSession
	events            []actAuditEntry
	cancels           map[string]context.CancelCauseFunc
	subscribers       map[*actSubscriber]struct{}
	onControlAttached func(sess actSession)
	onControlLost     func(sessionID, reason string)
}

func newActivityHub(dir string, now func() time.Time, secrets ...string) (*activityHub, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("activity directory is required")
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve activity directory: %w", err)
	}
	if err := coordPrepareDataDir(absDir); err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	h := &activityHub{
		path:        filepath.Join(absDir, "activity.json"),
		now:         now,
		secrets:     secrets,
		sessions:    make(map[string]*actSession),
		cancels:     make(map[string]context.CancelCauseFunc),
		subscribers: make(map[*actSubscriber]struct{}),
	}
	if err := h.loadLocked(); err != nil {
		return nil, err
	}
	return h, nil
}

func (h *activityHub) loadLocked() error {
	fi, err := os.Lstat(h.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat activity file: %w", err)
	}
	if err := coordCheckOwnedRegularFile(fi, "activity file"); err != nil {
		return err
	}
	f, err := os.OpenFile(h.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open activity file: %w", err)
	}
	defer f.Close()
	openInfo, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat open activity file: %w", err)
	}
	if err := coordCheckOwnedRegularFile(openInfo, "activity file"); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(f, actFileLimitBytes+1))
	if err != nil {
		return fmt.Errorf("read activity file: %w", err)
	}
	if len(data) > actFileLimitBytes {
		return errors.New("activity file exceeds size limit")
	}
	var disk actDiskState
	if err := json.Unmarshal(data, &disk); err != nil {
		return fmt.Errorf("decode activity file: %w", err)
	}
	if disk.Version != 1 {
		return fmt.Errorf("decode activity file: unsupported version %d", disk.Version)
	}
	for _, s := range disk.Sessions {
		if s.ID == "" {
			continue
		}
		cp := actCloneSession(&s)
		// After restart, live remote input never auto-resumes without a fresh owner control channel.
		if cp.RemoteInputEnabled {
			cp.RemoteInputEnabled = false
			cp.ControlAttached = false
			cp.ControlLost = true
			if cp.State == actStateActive {
				cp.State = actStateStopped
				cp.StopReason = "control_lost: server restarted"
			}
		}
		h.sessions[cp.ID] = cp
	}
	h.events = append([]actAuditEntry(nil), disk.Events...)
	if len(h.events) > actMaxAuditEntries {
		h.events = h.events[len(h.events)-actMaxAuditEntries:]
	}
	return nil
}

func (h *activityHub) persistLocked() error {
	if err := coordVerifyDataDir(filepath.Dir(h.path)); err != nil {
		return err
	}
	if fi, err := os.Lstat(h.path); err == nil {
		if err := coordCheckOwnedRegularFile(fi, "activity file"); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat activity file: %w", err)
	}

	sessions := make([]actSession, 0, len(h.sessions))
	for _, s := range h.sessions {
		sessions = append(sessions, *actCloneSession(s))
	}
	sort.Slice(sessions, func(i, j int) bool {
		if !sessions[i].CreatedAt.Equal(sessions[j].CreatedAt) {
			return sessions[i].CreatedAt.Before(sessions[j].CreatedAt)
		}
		return sessions[i].ID < sessions[j].ID
	})

	payload, err := json.Marshal(actDiskState{
		Version:  1,
		Sessions: sessions,
		Events:   h.events,
	})
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	if len(payload) > actFileLimitBytes {
		return errors.New("activity store limit reached")
	}

	tmp, err := os.CreateTemp(filepath.Dir(h.path), ".activity-*.tmp")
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
	if err := os.Rename(tmpPath, h.path); err != nil {
		return err
	}
	cleanup = false
	if dirFD, err := syscall.Open(filepath.Dir(h.path), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0); err == nil {
		_ = syscall.Fsync(dirFD)
		_ = syscall.Close(dirFD)
	}
	return nil
}

func (h *activityHub) RecordEvent(actor, kind, sessionID, connection, summary string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.appendEventLocked(actor, kind, sessionID, connection, summary)
	_ = h.persistLocked()
	h.broadcastLocked()
}

func (h *activityHub) appendEventLocked(actor, kind, sessionID, connection, summary string) {
	ev := actAuditEntry{
		Time:       h.now().UTC().Format(time.RFC3339),
		Actor:      strings.TrimSpace(actor),
		Kind:       strings.TrimSpace(kind),
		SessionID:  strings.TrimSpace(sessionID),
		Connection: strings.TrimSpace(connection),
		Summary:    policy.Redact(strings.TrimSpace(summary), h.secrets...),
	}
	h.events = append(h.events, ev)
	if len(h.events) > actMaxAuditEntries {
		h.events = append([]actAuditEntry(nil), h.events[len(h.events)-actMaxAuditEntries:]...)
	}
}

func (h *activityHub) broadcastLocked() {
	for sub := range h.subscribers {
		select {
		case sub.ch <- struct{}{}:
		default:
		}
	}
}

// Subscribe opens a strictly read-only live SSE notification channel.
// Subscribing never mutates persisted session state or enables remote input.
// If sessionIDs are watched and control is already attached on an active session,
// closing the last watching stream immediately triggers control loss and halts remote input.
func (h *activityHub) Subscribe(sessionIDs ...string) (ch <-chan struct{}, unsubscribe func(), ok bool) {
	h.mu.Lock()
	if len(h.subscribers) >= actMaxSubscribers {
		h.mu.Unlock()
		return nil, nil, false
	}
	sub := &actSubscriber{
		ch:               make(chan struct{}, 1),
		attachedSessions: make(map[string]struct{}),
	}
	for _, id := range sessionIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		sub.attachedSessions[id] = struct{}{}
	}
	h.subscribers[sub] = struct{}{}
	h.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			var toCancel []context.CancelCauseFunc
			var lostEvents []string
			h.mu.Lock()
			delete(h.subscribers, sub)
			var lostIDs []string
			for id := range sub.attachedSessions {
				stillAttached := false
				for other := range h.subscribers {
					if _, has := other.attachedSessions[id]; has {
						stillAttached = true
						break
					}
				}
				if !stillAttached {
					lostIDs = append(lostIDs, id)
				}
			}
			now := h.now().UTC()
			changed := false
			for _, id := range lostIDs {
				s, exists := h.sessions[id]
				if !exists {
					continue
				}
				if s.State == actStateActive && (s.ControlAttached || s.RemoteInputEnabled) {
					s.ControlAttached = false
					s.ControlLost = true
					s.RemoteInputEnabled = false
					s.State = actStateStopped
					s.StopReason = "control_lost: owner stream disconnected"
					s.StoppedTarget = actTargetFromSession(s)
					s.UpdatedAt = now
					if c, ok := h.cancels[id]; ok {
						toCancel = append(toCancel, c)
						delete(h.cancels, id)
					}
					h.appendEventLocked("system", "control_lost", id, s.Connection, "Halted remote input on owner stream disconnect")
					lostEvents = append(lostEvents, id)
					changed = true
				}
			}
			lostHook := h.onControlLost
			if changed {
				_ = h.persistLocked()
				h.broadcastLocked()
			}
			h.mu.Unlock()
			for _, c := range toCancel {
				c(errActControlStopped)
			}
			if lostHook != nil {
				for _, id := range lostEvents {
					lostHook(id, "control_lost: owner stream disconnected")
				}
			}
		})
	}
	return sub.ch, unsub, true
}

// AttachControl explicitly attaches an authenticated owner control channel to an
// active session (invoked via CSRF-protected POST), arming the heartbeat lease and
// enabling remote input if RemoteInputAllowed is true.
func (h *activityHub) AttachControl(sessionID string, lease time.Duration, actions *policy.Store) (actSession, error) {
	var cancelFn context.CancelCauseFunc
	h.mu.Lock()
	s, ok := h.sessions[sessionID]
	if !ok {
		h.mu.Unlock()
		return actSession{}, errActNotFound
	}
	if s.State == actStateReselectRequired {
		cp := *actCloneSession(s)
		h.mu.Unlock()
		return cp, errActReselectRequired
	}
	if s.State == actStateAwaitingHandback {
		cp := *actCloneSession(s)
		h.mu.Unlock()
		return cp, errActHandbackPending
	}
	if s.State != actStateActive || s.ControlLost {
		cp := *actCloneSession(s)
		h.mu.Unlock()
		return cp, errActControlStopped
	}
	if actions != nil {
		if b, exists := actions.Connection(s.Connection); exists {
			if b.Revoked {
				h.haltSessionLocked(s, actStateStopped, "connection_revoked", false, &cancelFn)
				_ = h.persistLocked()
				h.broadcastLocked()
				cp := *actCloneSession(s)
				h.mu.Unlock()
				if cancelFn != nil {
					cancelFn(errActControlStopped)
				}
				return cp, errActControlStopped
			}
			if b.Account != s.Account || b.Generation != s.Generation {
				s.StoppedTarget = actTargetFromSession(s)
				s.ReplacementCandidate = &actTargetRef{
					Connection: b.Connection,
					Account:    b.Account,
					Generation: b.Generation,
					TargetID:   s.TargetID,
					Label:      b.Label,
				}
				h.haltSessionLocked(s, actStateReselectRequired, "account_replaced", false, &cancelFn)
				_ = h.persistLocked()
				h.broadcastLocked()
				cp := *actCloneSession(s)
				h.mu.Unlock()
				if cancelFn != nil {
					cancelFn(errActReselectRequired)
				}
				return cp, errActReselectRequired
			}
		}
	}
	if lease <= 0 {
		lease = actDefaultHeartbeatTTL
	}
	if lease > 5*time.Minute {
		lease = 5 * time.Minute
	}
	prev := actCloneSession(s)
	prevEventsLen := len(h.events)
	now := h.now().UTC()
	until := now.Add(lease)
	s.ControlAttached = true
	s.ControlHeartbeatUntil = &until
	if s.RemoteInputAllowed && !s.ControlLost {
		s.RemoteInputEnabled = true
	}
	s.UpdatedAt = now
	h.appendEventLocked("owner", "control_attached", s.ID, s.Connection, fmt.Sprintf("Attached owner control channel on %s", s.TargetLabel))
	if err := h.persistLocked(); err != nil {
		h.sessions[sessionID] = prev
		if prevEventsLen <= len(h.events) {
			h.events = h.events[:prevEventsLen]
		}
		h.mu.Unlock()
		return actSession{}, err
	}
	h.broadcastLocked()
	cp := *actCloneSession(s)
	attachHook := h.onControlAttached
	h.mu.Unlock()
	if attachHook != nil && cp.RemoteInputEnabled {
		attachHook(cp)
	}
	return cp, nil
}

func (h *activityHub) RegisterSessionCancel(sessionID string, cancel context.CancelCauseFunc) {
	if sessionID == "" || cancel == nil {
		return
	}
	h.mu.Lock()
	s, ok := h.sessions[sessionID]
	if ok && s.State != actStateActive {
		h.mu.Unlock()
		cancel(errActControlStopped)
		return
	}
	h.cancels[sessionID] = cancel
	h.mu.Unlock()
}

func (h *activityHub) UnregisterSessionCancel(sessionID string) {
	h.mu.Lock()
	delete(h.cancels, sessionID)
	h.mu.Unlock()
}

func (h *activityHub) StartSession(req actStartSessionRequest, actions *policy.Store) (actSession, error) {
	conn := strings.TrimSpace(req.Connection)
	acct := strings.TrimSpace(req.Account)
	targetID := strings.TrimSpace(req.TargetID)
	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		kind = "browser"
	}
	if conn == "" || acct == "" || req.Generation == 0 || targetID == "" {
		return actSession{}, errActInvalid
	}
	if actions != nil {
		if b, ok := actions.Connection(conn); ok {
			if b.Revoked || b.Account != acct || b.Generation != req.Generation {
				return actSession{}, policy.ErrStale
			}
		}
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		var err error
		id, err = coordRandomID(12)
		if err != nil {
			return actSession{}, err
		}
	}
	if len(h.sessions) >= actMaxSessions {
		h.pruneOldInactiveSessionsLocked()
	}
	now := h.now().UTC()
	label := strings.TrimSpace(req.TargetLabel)
	if label == "" {
		label = targetID
	}
	hbTTL := actDefaultHeartbeatTTL
	if req.HeartbeatMS > 0 {
		hbTTL = time.Duration(req.HeartbeatMS) * time.Millisecond
		if hbTTL > 5*time.Minute {
			hbTTL = 5 * time.Minute
		}
	}
	var hbUntil *time.Time
	attached := req.AttachControl
	if attached {
		u := now.Add(hbTTL)
		hbUntil = &u
	}
	// Remote input is fail-closed unless both allowed AND an owner control channel/heartbeat is active.
	remoteEnabled := req.RemoteInputAllowed && attached
	sess := &actSession{
		ID:                    id,
		GoalID:                strings.TrimSpace(req.GoalID),
		Kind:                  kind,
		Connection:            conn,
		Account:               acct,
		Generation:            req.Generation,
		TargetID:              policy.Redact(targetID, h.secrets...),
		TargetLabel:           policy.Redact(label, h.secrets...),
		GrantID:               strings.TrimSpace(req.GrantID),
		State:                 actStateActive,
		RemoteInputAllowed:    req.RemoteInputAllowed,
		RemoteInputEnabled:    remoteEnabled,
		ControlAttached:       attached,
		ControlHeartbeatUntil: hbUntil,
		CreatedAt:             now,
		UpdatedAt:             now,
	}
	prev := h.sessions[id]
	h.sessions[id] = sess
	h.appendEventLocked("owner", "session_started", id, conn, fmt.Sprintf("Started %s session on %s (gen %d)", kind, sess.TargetLabel, sess.Generation))
	if err := h.persistLocked(); err != nil {
		if prev == nil {
			delete(h.sessions, id)
		} else {
			h.sessions[id] = prev
		}
		return actSession{}, err
	}
	h.broadcastLocked()
	return *actCloneSession(sess), nil
}

func (h *activityHub) CompleteSession(sessionID, summary string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.sessions[sessionID]
	if !ok || s.State != actStateActive {
		return
	}
	s.State = actStateCompleted
	s.RemoteInputEnabled = false
	s.ControlAttached = false
	s.UpdatedAt = h.now().UTC()
	delete(h.cancels, sessionID)
	if summary != "" {
		h.appendEventLocked("system", "session_completed", sessionID, s.Connection, summary)
	}
	_ = h.persistLocked()
	h.broadcastLocked()
}

func (h *activityHub) Heartbeat(sessionID string, lease time.Duration) (actSession, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.sessions[sessionID]
	if !ok {
		return actSession{}, errActNotFound
	}
	if s.State == actStateReselectRequired {
		return *actCloneSession(s), errActReselectRequired
	}
	if s.State == actStateAwaitingHandback {
		return *actCloneSession(s), errActHandbackPending
	}
	if s.State != actStateActive || s.ControlLost {
		return *actCloneSession(s), errActControlStopped
	}
	if lease <= 0 {
		lease = actDefaultHeartbeatTTL
	}
	if lease > 5*time.Minute {
		lease = 5 * time.Minute
	}
	now := h.now().UTC()
	until := now.Add(lease)
	s.ControlAttached = true
	s.ControlHeartbeatUntil = &until
	if s.RemoteInputAllowed {
		s.RemoteInputEnabled = true
	}
	s.UpdatedAt = now
	if err := h.persistLocked(); err != nil {
		return actSession{}, err
	}
	return *actCloneSession(s), nil
}

// AuthorizeRemoteInput enforces the T025 fail-closed control gate before any remote mouse,
// keyboard, or extraction action executes.
func (h *activityHub) AuthorizeRemoteInput(sessionID string, req actRemoteInputRequest, globalPaused bool, actions *policy.Store) (actSession, error) {
	var cancelFn context.CancelCauseFunc
	h.mu.Lock()
	s, ok := h.sessions[sessionID]
	if !ok {
		h.mu.Unlock()
		return actSession{}, errActNotFound
	}
	if globalPaused {
		h.haltSessionLocked(s, actStateStopped, "globally_paused", false, &cancelFn)
		_ = h.persistLocked()
		h.broadcastLocked()
		cp := *actCloneSession(s)
		h.mu.Unlock()
		if cancelFn != nil {
			cancelFn(errActControlStopped)
		}
		return cp, errActControlStopped
	}
	if s.State == actStateReselectRequired {
		cp := *actCloneSession(s)
		h.mu.Unlock()
		return cp, errActReselectRequired
	}
	if s.State == actStateAwaitingHandback {
		cp := *actCloneSession(s)
		h.mu.Unlock()
		return cp, errActHandbackPending
	}
	if s.State != actStateActive || !s.RemoteInputAllowed || !s.RemoteInputEnabled || s.ControlLost {
		cp := *actCloneSession(s)
		h.mu.Unlock()
		return cp, errActControlStopped
	}
	now := h.now().UTC()
	if !s.ControlAttached || s.ControlHeartbeatUntil == nil || !s.ControlHeartbeatUntil.After(now) {
		s.ControlLost = true
		h.haltSessionLocked(s, actStateStopped, "control_lost: heartbeat expired", false, &cancelFn)
		h.appendEventLocked("system", "control_lost", s.ID, s.Connection, "Halted remote input after control heartbeat expiry")
		_ = h.persistLocked()
		h.broadcastLocked()
		cp := *actCloneSession(s)
		lostHook := h.onControlLost
		h.mu.Unlock()
		if cancelFn != nil {
			cancelFn(errActControlStopped)
		}
		if lostHook != nil {
			lostHook(cp.ID, "control_lost: heartbeat expired")
		}
		return cp, errActControlStopped
	}
	if actions != nil {
		if b, exists := actions.Connection(s.Connection); exists {
			if b.Revoked {
				h.haltSessionLocked(s, actStateStopped, "connection_revoked", false, &cancelFn)
				_ = h.persistLocked()
				h.broadcastLocked()
				cp := *actCloneSession(s)
				h.mu.Unlock()
				if cancelFn != nil {
					cancelFn(errActControlStopped)
				}
				return cp, errActControlStopped
			}
			if b.Account != s.Account || b.Generation != s.Generation {
				s.StoppedTarget = actTargetFromSession(s)
				s.ReplacementCandidate = &actTargetRef{
					Connection: b.Connection,
					Account:    b.Account,
					Generation: b.Generation,
					TargetID:   s.TargetID,
					Label:      b.Label,
				}
				h.haltSessionLocked(s, actStateReselectRequired, "account_replaced", false, &cancelFn)
				_ = h.persistLocked()
				h.broadcastLocked()
				cp := *actCloneSession(s)
				h.mu.Unlock()
				if cancelFn != nil {
					cancelFn(errActReselectRequired)
				}
				return cp, errActReselectRequired
			}
		}
	}

	s.InputCount++
	s.UpdatedAt = now
	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		kind = "input"
	}
	h.appendEventLocked("assistant", "remote_input", s.ID, s.Connection, fmt.Sprintf("Authorized %s on %s", kind, s.TargetLabel))
	if err := h.persistLocked(); err != nil {
		h.mu.Unlock()
		return actSession{}, err
	}
	h.broadcastLocked()
	cp := *actCloneSession(s)
	h.mu.Unlock()
	return cp, nil
}

func (h *activityHub) TriggerControlLoss(sessionID, reason string) (actSession, error) {
	var cancelFn context.CancelCauseFunc
	h.mu.Lock()
	s, ok := h.sessions[sessionID]
	if !ok {
		h.mu.Unlock()
		return actSession{}, errActNotFound
	}
	if reason == "" {
		reason = "control_lost"
	}
	s.ControlLost = true
	h.haltSessionLocked(s, actStateStopped, reason, false, &cancelFn)
	h.appendEventLocked("system", "control_lost", s.ID, s.Connection, reason)
	err := h.persistLocked()
	h.broadcastLocked()
	cp := *actCloneSession(s)
	lostHook := h.onControlLost
	h.mu.Unlock()
	if cancelFn != nil {
		cancelFn(errActControlStopped)
	}
	if lostHook != nil {
		lostHook(cp.ID, reason)
	}
	return cp, err
}

func (h *activityHub) StopSession(sessionID, reason string) (actSession, error) {
	var cancelFn context.CancelCauseFunc
	h.mu.Lock()
	s, ok := h.sessions[sessionID]
	if !ok {
		h.mu.Unlock()
		return actSession{}, errActNotFound
	}
	if reason == "" {
		reason = "owner_stopped"
	}
	h.haltSessionLocked(s, actStateStopped, reason, false, &cancelFn)
	h.appendEventLocked("owner", "session_stopped", s.ID, s.Connection, fmt.Sprintf("Stopped session on %s (%s)", s.TargetLabel, reason))
	err := h.persistLocked()
	h.broadcastLocked()
	cp := *actCloneSession(s)
	lostHook := h.onControlLost
	h.mu.Unlock()
	if cancelFn != nil {
		cancelFn(errActControlStopped)
	}
	if lostHook != nil {
		lostHook(cp.ID, reason)
	}
	return cp, err
}

func (h *activityHub) StopAll(reason string) (int, error) {
	if reason == "" {
		reason = "emergency_stop"
	}
	var cancels []context.CancelCauseFunc
	h.mu.Lock()
	stopped := 0
	for _, s := range h.sessions {
		if s.State == actStateActive || s.State == actStateAwaitingHandback {
			var c context.CancelCauseFunc
			h.haltSessionLocked(s, actStateStopped, reason, false, &c)
			if c != nil {
				cancels = append(cancels, c)
			}
			stopped++
		}
	}
	h.appendEventLocked("owner", "stop_all", "", "", fmt.Sprintf("Emergency stop halted %d session(s): %s", stopped, reason))
	err := h.persistLocked()
	h.broadcastLocked()
	h.mu.Unlock()
	for _, c := range cancels {
		c(errActControlStopped)
	}
	return stopped, err
}

func (h *activityHub) RequestHandback(sessionID, reason, note string) (actSession, error) {
	var cancelFn context.CancelCauseFunc
	h.mu.Lock()
	s, ok := h.sessions[sessionID]
	if !ok {
		h.mu.Unlock()
		return actSession{}, errActNotFound
	}
	if s.State == actStateReselectRequired {
		cp := *actCloneSession(s)
		h.mu.Unlock()
		return cp, errActReselectRequired
	}
	normReason := actNormalizeHandbackReason(reason)
	s.HandbackReason = normReason
	s.HandbackNote = policy.Redact(strings.TrimSpace(note), h.secrets...)
	h.haltSessionLocked(s, actStateAwaitingHandback, "handback:"+normReason, true, &cancelFn)
	h.appendEventLocked("owner", "handback_requested", s.ID, s.Connection, fmt.Sprintf("Paused for %s handback on %s", normReason, s.TargetLabel))
	err := h.persistLocked()
	h.broadcastLocked()
	cp := *actCloneSession(s)
	h.mu.Unlock()
	if cancelFn != nil {
		cancelFn(errActHandbackPending)
	}
	return cp, err
}

func (h *activityHub) ResumeAfterHandback(sessionID string, enableRemoteInput bool, heartbeatTTL time.Duration, actions *policy.Store) (actSession, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.sessions[sessionID]
	if !ok {
		return actSession{}, errActNotFound
	}
	if s.State == actStateReselectRequired {
		return *actCloneSession(s), errActReselectRequired
	}
	if s.State != actStateAwaitingHandback {
		return *actCloneSession(s), errActControlStopped
	}
	// Recheck immutable connection account & generation before resuming after handback.
	if actions != nil {
		if b, exists := actions.Connection(s.Connection); exists {
			if b.Revoked {
				s.State = actStateStopped
				s.StopReason = "connection_revoked"
				s.RemoteInputEnabled = false
				s.UpdatedAt = h.now().UTC()
				_ = h.persistLocked()
				h.broadcastLocked()
				return *actCloneSession(s), errActControlStopped
			}
			if b.Account != s.Account || b.Generation != s.Generation {
				s.State = actStateReselectRequired
				s.StopReason = "account_replaced"
				s.RemoteInputEnabled = false
				s.StoppedTarget = actTargetFromSession(s)
				s.ReplacementCandidate = &actTargetRef{
					Connection: b.Connection,
					Account:    b.Account,
					Generation: b.Generation,
					TargetID:   s.TargetID,
					Label:      b.Label,
				}
				s.UpdatedAt = h.now().UTC()
				h.appendEventLocked("system", "reselect_required", s.ID, s.Connection, "Account changed during handback; explicit target reselection required")
				_ = h.persistLocked()
				h.broadcastLocked()
				return *actCloneSession(s), errActReselectRequired
			}
		}
	}
	if heartbeatTTL <= 0 {
		heartbeatTTL = actDefaultHeartbeatTTL
	}
	now := h.now().UTC()
	until := now.Add(heartbeatTTL)
	s.State = actStateActive
	s.HandbackReason = ""
	s.HandbackNote = ""
	s.StopReason = ""
	s.ControlLost = false
	s.ControlAttached = true
	s.ControlHeartbeatUntil = &until
	s.RemoteInputEnabled = enableRemoteInput && s.RemoteInputAllowed
	s.UpdatedAt = now
	h.appendEventLocked("owner", "handback_resumed", s.ID, s.Connection, fmt.Sprintf("Owner resumed session on %s", s.TargetLabel))
	if err := h.persistLocked(); err != nil {
		return actSession{}, err
	}
	h.broadcastLocked()
	return *actCloneSession(s), nil
}

// OnConnectionReplaced halts all active or handback-paused sessions on connection, records
// the exact stopped target and replacement candidate (even for identical display labels),
// and blocks all operations until explicit owner reselection and fresh grant.
func (h *activityHub) OnConnectionReplaced(connection string, replacement actTargetRef) int {
	var cancels []context.CancelCauseFunc
	h.mu.Lock()
	halted := 0
	for _, s := range h.sessions {
		if s.Connection != connection {
			continue
		}
		if s.State == actStateActive || s.State == actStateAwaitingHandback {
			stopped := actTargetFromSession(s)
			cand := replacement
			if cand.TargetID == "" {
				cand.TargetID = s.TargetID
			}
			if cand.Label == "" {
				cand.Label = s.TargetLabel
			}
			s.StoppedTarget = stopped
			s.ReplacementCandidate = &cand
			var c context.CancelCauseFunc
			h.haltSessionLocked(s, actStateReselectRequired, "account_replaced", false, &c)
			if c != nil {
				cancels = append(cancels, c)
			}
			h.appendEventLocked("system", "account_replaced", s.ID, connection,
				fmt.Sprintf("Halted session on %s (account %s gen %d); replacement candidate %s gen %d requires reselection",
					stopped.Label, stopped.Account, stopped.Generation, cand.Account, cand.Generation))
			halted++
		}
	}
	if halted > 0 {
		_ = h.persistLocked()
		h.broadcastLocked()
	}
	h.mu.Unlock()
	for _, c := range cancels {
		c(errActReselectRequired)
	}
	return halted
}

func (h *activityHub) OnConnectionRevoked(connection string) int {
	var cancels []context.CancelCauseFunc
	h.mu.Lock()
	halted := 0
	for _, s := range h.sessions {
		if s.Connection != connection {
			continue
		}
		if s.State == actStateActive || s.State == actStateAwaitingHandback || s.State == actStateReselectRequired {
			var c context.CancelCauseFunc
			h.haltSessionLocked(s, actStateStopped, "connection_revoked", false, &c)
			if c != nil {
				cancels = append(cancels, c)
			}
			h.appendEventLocked("owner", "connection_revoked", s.ID, connection, fmt.Sprintf("Halted session on revoked connection %s", connection))
			halted++
		}
	}
	if halted > 0 {
		_ = h.persistLocked()
		h.broadcastLocked()
	}
	h.mu.Unlock()
	for _, c := range cancels {
		c(errActControlStopped)
	}
	return halted
}

// SelectReplacementTarget explicitly selects a replacement target account/generation and
// requires a fresh owner grant before re-activating a stopped or account-replaced session.
func (h *activityHub) SelectReplacementTarget(sessionID string, req actSelectTargetRequest, actions *policy.Store) (actSession, error) {
	acct := strings.TrimSpace(req.Account)
	targetID := strings.TrimSpace(req.TargetID)
	if acct == "" || req.Generation == 0 || !req.Grant {
		return actSession{}, errActInvalid
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.sessions[sessionID]
	if !ok {
		return actSession{}, errActNotFound
	}
	if targetID == "" {
		targetID = s.TargetID
	}
	if actions != nil {
		b, exists := actions.Connection(s.Connection)
		if !exists || b.Revoked || b.Account != acct || b.Generation != req.Generation {
			return actSession{}, policy.ErrStale
		}
		grantID := strings.TrimSpace(req.GrantID)
		if grantID == "" {
			var err error
			grantID, err = coordRandomID(8)
			if err != nil {
				return actSession{}, err
			}
			grantID = "session-" + grantID
		}
		op := "session_control"
		if s.Kind == "calendar" {
			op = "organize_private_calendar"
		}
		if err := actions.GrantTypedOwner(policy.Grant{
			ID:         grantID,
			Subject:    "owner",
			Connection: s.Connection,
			Account:    acct,
			Generation: req.Generation,
			Operation:  op,
			Target:     targetID,
			Expires:    h.now().UTC().Add(time.Hour),
		}); err != nil {
			return actSession{}, err
		}
		s.GrantID = grantID
	}

	now := h.now().UTC()
	hbTTL := actDefaultHeartbeatTTL
	if req.HeartbeatMS > 0 {
		hbTTL = time.Duration(req.HeartbeatMS) * time.Millisecond
		if hbTTL > 5*time.Minute {
			hbTTL = 5 * time.Minute
		}
	}
	until := now.Add(hbTTL)
	s.Account = acct
	s.Generation = req.Generation
	s.TargetID = policy.Redact(targetID, h.secrets...)
	if strings.TrimSpace(req.TargetLabel) != "" {
		s.TargetLabel = policy.Redact(strings.TrimSpace(req.TargetLabel), h.secrets...)
	} else if s.ReplacementCandidate != nil && s.ReplacementCandidate.Label != "" {
		s.TargetLabel = s.ReplacementCandidate.Label
	}
	s.State = actStateActive
	s.StopReason = ""
	s.HandbackReason = ""
	s.HandbackNote = ""
	s.StoppedTarget = nil
	s.ReplacementCandidate = nil
	s.ControlLost = false
	s.ControlAttached = true
	s.ControlHeartbeatUntil = &until
	s.RemoteInputAllowed = s.RemoteInputAllowed || req.EnableRemoteInput
	s.RemoteInputEnabled = req.EnableRemoteInput
	s.UpdatedAt = now
	h.appendEventLocked("owner", "target_reselected", s.ID, s.Connection,
		fmt.Sprintf("Owner selected %s (account %s gen %d) with fresh grant %s", s.TargetLabel, s.Account, s.Generation, s.GrantID))
	if err := h.persistLocked(); err != nil {
		return actSession{}, err
	}
	h.broadcastLocked()
	return *actCloneSession(s), nil
}

func (h *activityHub) GetSession(sessionID string) (actSession, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.sessions[sessionID]
	if !ok {
		return actSession{}, false
	}
	return *actCloneSession(s), true
}

func (h *activityHub) ListSessions() []actSession {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]actSession, 0, len(h.sessions))
	for _, s := range h.sessions {
		out = append(out, *actCloneSession(s))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
			return out[i].UpdatedAt.After(out[j].UpdatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (h *activityHub) ListEvents() []actAuditEntry {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]actAuditEntry, len(h.events))
	copy(out, h.events)
	return out
}

func (h *activityHub) haltSessionLocked(s *actSession, nextState, reason string, keepTarget bool, cancelOut *context.CancelCauseFunc) {
	now := h.now().UTC()
	s.RemoteInputEnabled = false
	s.ControlAttached = false
	s.State = nextState
	s.StopReason = reason
	if !keepTarget && s.StoppedTarget == nil {
		s.StoppedTarget = actTargetFromSession(s)
	}
	s.UpdatedAt = now
	if c, ok := h.cancels[s.ID]; ok {
		if cancelOut != nil {
			*cancelOut = c
		}
		delete(h.cancels, s.ID)
	}
}

func (h *activityHub) pruneOldInactiveSessionsLocked() {
	var oldestID string
	var oldestTime time.Time
	for id, s := range h.sessions {
		if s.State == actStateActive || s.State == actStateAwaitingHandback || s.State == actStateReselectRequired {
			continue
		}
		if oldestID == "" || s.UpdatedAt.Before(oldestTime) {
			oldestID = id
			oldestTime = s.UpdatedAt
		}
	}
	if oldestID != "" {
		delete(h.sessions, oldestID)
	}
}

func actTargetFromSession(s *actSession) *actTargetRef {
	return &actTargetRef{
		Connection: s.Connection,
		Account:    s.Account,
		Generation: s.Generation,
		TargetID:   s.TargetID,
		Label:      s.TargetLabel,
	}
}

func actNormalizeHandbackReason(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "login", "mfa", "captcha", "owner_takeover", "control_loss":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "owner_takeover"
	}
}

func actCloneSession(s *actSession) *actSession {
	cp := *s
	if s.ControlHeartbeatUntil != nil {
		t := *s.ControlHeartbeatUntil
		cp.ControlHeartbeatUntil = &t
	}
	if s.StoppedTarget != nil {
		t := *s.StoppedTarget
		cp.StoppedTarget = &t
	}
	if s.ReplacementCandidate != nil {
		t := *s.ReplacementCandidate
		cp.ReplacementCandidate = &t
	}
	return &cp
}
