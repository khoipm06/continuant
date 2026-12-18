package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/khoipm06/continuant/policy"
)

const (
	initiativeFileLimit        = 16 << 20
	initiativeDefaultRoutineN  = 3
	initiativeMaxDigestItems   = 50
	initiativeDigestSummaryMax = 8 * 1024
)

var (
	ErrInitiativeNotFound       = errors.New("initiative record not found")
	ErrInitiativeInvalid        = errors.New("invalid initiative request")
	ErrDigestSuppressed         = errors.New("digest deferred by attention or quiet hours")
	ErrDigestEmpty              = errors.New("digest has no valid items to deliver")
	ErrDraftSenderNotConfigured = errors.New("draft sender is not configured")
)

type Urgency string

const (
	UrgencyCritical   Urgency = "critical"
	UrgencyImportant  Urgency = "important"
	UrgencyNormal     Urgency = "normal"
	UrgencyBackground Urgency = "background"
)

type NotificationRoute string

const (
	RouteInterrupt      NotificationRoute = "interrupt"
	RouteDeliverNow     NotificationRoute = "deliver_now"
	RouteWaitAvailable  NotificationRoute = "wait_available"
	RouteDigest         NotificationRoute = "digest"
	RouteSearchableOnly NotificationRoute = "searchable_only"
)

type AttentionState struct {
	FocusMode             bool   `json:"focus_mode"`
	Available             bool   `json:"available"`
	QuietHoursEnabled     bool   `json:"quiet_hours_enabled"`
	QuietStartHour        int    `json:"quiet_start_hour"`
	QuietEndHour          int    `json:"quiet_end_hour"`
	Timezone              string `json:"timezone,omitempty"`
	LockScreenShowPrivate bool   `json:"lock_screen_show_private"`
}

func defaultAttentionState() AttentionState {
	return AttentionState{
		FocusMode:             false,
		Available:             true,
		QuietHoursEnabled:     false,
		QuietStartHour:        22,
		QuietEndHour:          7,
		Timezone:              "UTC",
		LockScreenShowPrivate: false,
	}
}

type InitiativeEvent struct {
	EventID          string     `json:"event_id,omitempty"`
	Workspace        string     `json:"workspace"`
	Source           string     `json:"source"`
	SourceType       string     `json:"source_type,omitempty"`
	Actor            string     `json:"actor,omitempty"`
	Subject          string     `json:"subject,omitempty"`
	Text             string     `json:"text"`
	Scope            string     `json:"scope,omitempty"`
	Trust            string     `json:"trust,omitempty"`
	ObservedAt       *time.Time `json:"observed_at,omitempty"`
	Due              *time.Time `json:"due,omitempty"`
	Urgency          Urgency    `json:"urgency,omitempty"`
	CommitmentKey    string     `json:"commitment_key,omitempty"`
	SupersedesSource string     `json:"supersedes_source,omitempty"`
	RoutineKey       string     `json:"routine_key,omitempty"`
	DraftReply       string     `json:"draft_reply,omitempty"`
	Recipient        string     `json:"recipient,omitempty"`
	ResearchNote     string     `json:"research_note,omitempty"`
}

type InitiativeEventHook func(evt InitiativeEvent, res InitiativeIngestResult)

type InitiativeIngestResult struct {
	Deduplicated         bool                    `json:"deduplicated"`
	EntryID              string                  `json:"entry_id,omitempty"`
	Commitment           *Commitment             `json:"commitment,omitempty"`
	Task                 *ReversibleTask         `json:"task,omitempty"`
	Draft                *InitiativeDraft        `json:"draft,omitempty"`
	Notification         *InitiativeNotification `json:"notification,omitempty"`
	AutomationSuggestion *AutomationSuggestion   `json:"automation_suggestion,omitempty"`
	SourceVersions       map[string]uint64       `json:"source_versions,omitempty"`
}

type ScheduleKind string

const (
	ScheduleKindFixed    ScheduleKind = "fixed"
	ScheduleKindPeriodic ScheduleKind = "periodic"
)

type InitiativeSchedule struct {
	ID              string       `json:"id"`
	Workspace       string       `json:"workspace"`
	Name            string       `json:"name"`
	Kind            ScheduleKind `json:"kind"`
	DigestKind      string       `json:"digest_kind,omitempty"`
	Hour            int          `json:"hour,omitempty"`
	Minute          int          `json:"minute,omitempty"`
	Timezone        string       `json:"timezone,omitempty"`
	IntervalSeconds int          `json:"interval_seconds,omitempty"`
	Enabled         bool         `json:"enabled"`
	LastWindowKey   string       `json:"last_window_key,omitempty"`
	LastRunAt       *time.Time   `json:"last_run_at,omitempty"`
	NextRunAt       *time.Time   `json:"next_run_at,omitempty"`
	CreatedAt       time.Time    `json:"created_at"`
	UpdatedAt       time.Time    `json:"updated_at"`
}

type DigestStatus string

const (
	DigestPrepared    DigestStatus = "prepared"
	DigestPaused      DigestStatus = "paused"
	DigestDelivered   DigestStatus = "delivered"
	DigestInvalidated DigestStatus = "invalidated"
	DigestSkipped     DigestStatus = "skipped"
)

type DigestItem struct {
	Kind           string            `json:"kind"`
	RefID          string            `json:"ref_id"`
	ChangeSeq      uint64            `json:"change_seq,omitempty"`
	Revision       int64             `json:"revision,omitempty"`
	Title          string            `json:"title"`
	Detail         string            `json:"detail"`
	Due            *time.Time        `json:"due,omitempty"`
	Urgency        Urgency           `json:"urgency"`
	Ambiguous      bool              `json:"ambiguous,omitempty"`
	Citations      []string          `json:"citations,omitempty"`
	SourceVersions map[string]uint64 `json:"source_versions,omitempty"`
}

type ProactiveDigest struct {
	ID                string            `json:"id"`
	Workspace         string            `json:"workspace"`
	Kind              string            `json:"kind"`
	ScheduleID        string            `json:"schedule_id,omitempty"`
	WindowKey         string            `json:"window_key,omitempty"`
	DedupeKey         string            `json:"dedupe_key,omitempty"`
	Status            DigestStatus      `json:"status"`
	Items             []DigestItem      `json:"items"`
	SummaryText       string            `json:"summary_text,omitempty"`
	LockScreenPreview string            `json:"lock_screen_preview"`
	SourceVersions    map[string]uint64 `json:"source_versions,omitempty"`
	PreparedAt        time.Time         `json:"prepared_at"`
	DeliveredAt       *time.Time        `json:"delivered_at,omitempty"`
	InvalidatedAt     *time.Time        `json:"invalidated_at,omitempty"`
	InvalidReason     string            `json:"invalid_reason,omitempty"`
}

type DigestPrepareRequest struct {
	Workspace  string `json:"workspace"`
	Kind       string `json:"kind,omitempty"`
	ScheduleID string `json:"schedule_id,omitempty"`
	WindowKey  string `json:"window_key,omitempty"`
}

type DigestDeliveryFunc func(d ProactiveDigest) error
type NotifyDeliveryFunc func(n InitiativeNotification) error
type DraftSendFunc func(ctx context.Context, idempotencyKey string, draft InitiativeDraft, action policy.Action) (string, error)

type InitiativeNotification struct {
	ID                string            `json:"id"`
	Workspace         string            `json:"workspace"`
	DedupeKey         string            `json:"dedupe_key"`
	CommitmentID      string            `json:"commitment_id,omitempty"`
	ChangeSeq         uint64            `json:"change_seq,omitempty"`
	Urgency           Urgency           `json:"urgency"`
	Route             NotificationRoute `json:"route"`
	Status            string            `json:"status"` // "delivered", "queued", "digest_pending", "searchable", "invalidated"
	Title             string            `json:"title,omitempty"`
	Body              string            `json:"body,omitempty"`
	LockScreenPreview string            `json:"lock_screen_preview"`
	SourceVersions    map[string]uint64 `json:"source_versions,omitempty"`
	CreatedAt         time.Time         `json:"created_at"`
	DeliveredAt       *time.Time        `json:"delivered_at,omitempty"`
	InvalidatedAt     *time.Time        `json:"invalidated_at,omitempty"`
}

type DraftStatus string

const (
	DraftStatusHeld        DraftStatus = "draft"
	DraftStatusSent        DraftStatus = "sent"
	DraftStatusInvalidated DraftStatus = "invalidated"
)

type InitiativeDraft struct {
	ID             string            `json:"id"`
	Workspace      string            `json:"workspace"`
	CommitmentID   string            `json:"commitment_id,omitempty"`
	Recipient      string            `json:"recipient"`
	Subject        string            `json:"subject,omitempty"`
	Body           string            `json:"body"`
	Status         DraftStatus       `json:"status"`
	ReceiptID      string            `json:"receipt_id,omitempty"`
	SourceVersions map[string]uint64 `json:"source_versions,omitempty"`
	Revision       int64             `json:"revision"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
	SentAt         *time.Time        `json:"sent_at,omitempty"`
	InvalidatedAt  *time.Time        `json:"invalidated_at,omitempty"`
}

type ReversibleTask struct {
	ID             string            `json:"id"`
	Workspace      string            `json:"workspace"`
	CommitmentID   string            `json:"commitment_id,omitempty"`
	Title          string            `json:"title"`
	PreparedNote   string            `json:"prepared_note,omitempty"`
	Due            *time.Time        `json:"due,omitempty"`
	Status         string            `json:"status"` // "open", "reverted", "withdrawn"
	Reversible     bool              `json:"reversible"`
	SourceVersions map[string]uint64 `json:"source_versions,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
	RevertedAt     *time.Time        `json:"reverted_at,omitempty"`
}

type AutomationSuggestion struct {
	ID             string            `json:"id"`
	Workspace      string            `json:"workspace"`
	RoutineKey     string            `json:"routine_key"`
	Title          string            `json:"title"`
	Occurrences    int               `json:"occurrences"`
	Status         string            `json:"status"` // "suggested", "dismissed", "invalidated"
	Citations      []string          `json:"citations,omitempty"`
	SourceVersions map[string]uint64 `json:"source_versions,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
}

type AssumptionChallenge struct {
	Workspace           string            `json:"workspace"`
	Assumption          string            `json:"assumption"`
	ConflictDetected    bool              `json:"conflict_detected"`
	Summary             string            `json:"summary"`
	ConflictingEvidence []string          `json:"conflicting_evidence"`
	SupportingEvidence  []string          `json:"supporting_evidence"`
	SourceVersions      map[string]uint64 `json:"source_versions"`
}

type InitiativeTickResult struct {
	DeliveredDigests       []ProactiveDigest        `json:"delivered_digests"`
	SkippedDigests         []string                 `json:"skipped_digests"`
	RejectedStaleDigests   []string                 `json:"rejected_stale_digests"`
	DeliveredNotifications []InitiativeNotification `json:"delivered_notifications"`
	InvalidatedAlerts      []string                 `json:"invalidated_alerts"`
}

type routineOccurrence struct {
	EventID        string            `json:"event_id,omitempty"`
	Source         string            `json:"source,omitempty"`
	Label          string            `json:"label,omitempty"`
	SourceVersions map[string]uint64 `json:"source_versions,omitempty"`
}

type routineTracker struct {
	Workspace      string              `json:"workspace"`
	RoutineKey     string              `json:"routine_key"`
	Label          string              `json:"label"`
	EventIDs       []string            `json:"event_ids,omitempty"`
	Citations      []string            `json:"citations,omitempty"`
	SourceVersions map[string]uint64   `json:"source_versions,omitempty"`
	Occurrences    []routineOccurrence `json:"occurrences,omitempty"`
	Count          int                 `json:"count"`
	UpdatedAt      time.Time           `json:"updated_at"`
}

type ingestedEventRecord struct {
	EventKey     string    `json:"event_key"`
	Workspace    string    `json:"workspace"`
	EventID      string    `json:"event_id"`
	EntryID      string    `json:"entry_id,omitempty"`
	CommitmentID string    `json:"commitment_id,omitempty"`
	TaskID       string    `json:"task_id,omitempty"`
	DraftID      string    `json:"draft_id,omitempty"`
	NotifyID     string    `json:"notify_id,omitempty"`
	IngestedAt   time.Time `json:"ingested_at"`
}

type initiativeDisk struct {
	Version        int                      `json:"version,omitempty"`
	Attention      AttentionState           `json:"attention"`
	Schedules      []InitiativeSchedule     `json:"schedules,omitempty"`
	Digests        []ProactiveDigest        `json:"digests,omitempty"`
	Notifications  []InitiativeNotification `json:"notifications,omitempty"`
	Drafts         []InitiativeDraft        `json:"drafts,omitempty"`
	Tasks          []ReversibleTask         `json:"tasks,omitempty"`
	Suggestions    []AutomationSuggestion   `json:"suggestions,omitempty"`
	Routines       []routineTracker         `json:"routines,omitempty"`
	IngestedEvents []ingestedEventRecord    `json:"ingested_events,omitempty"`
	DeliveredKeys  map[string]time.Time     `json:"delivered_keys,omitempty"`
	NotifyKeys     map[string]string        `json:"notify_keys,omitempty"`
}

type initiativeSnapshotState struct {
	attention      AttentionState
	schedules      map[string]InitiativeSchedule
	digests        map[string]ProactiveDigest
	notifications  map[string]InitiativeNotification
	drafts         map[string]InitiativeDraft
	tasks          map[string]ReversibleTask
	suggestions    map[string]AutomationSuggestion
	routines       map[string]routineTracker
	ingestedEvents map[string]ingestedEventRecord
	deliveredKeys  map[string]time.Time
	notifyKeys     map[string]string
}

type InitiativeEngine struct {
	ingestMu         sync.Mutex
	mu               sync.Mutex
	dir              string
	path             string
	mem              *memoryHandler
	policyStore      *policy.Store
	now              func() time.Time
	routineThreshold int

	attention      AttentionState
	schedules      map[string]InitiativeSchedule
	digests        map[string]ProactiveDigest
	notifications  map[string]InitiativeNotification
	drafts         map[string]InitiativeDraft
	tasks          map[string]ReversibleTask
	suggestions    map[string]AutomationSuggestion
	routines       map[string]routineTracker
	ingestedEvents map[string]ingestedEventRecord
	deliveredKeys  map[string]time.Time
	notifyKeys     map[string]string
	hooks          []InitiativeEventHook
	draftSender    DraftSendFunc
}

// newInitiativeEngine opens or creates a durable proactive initiative engine backed by dir and mem.
func newInitiativeEngine(dir string, mem *memoryHandler, ps *policy.Store, now func() time.Time) (*InitiativeEngine, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("initiative directory is required")
	}
	if mem == nil {
		return nil, errors.New("memory handler is required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve initiative directory: %w", err)
	}
	if err := coordPrepareDataDir(abs); err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}

	e := &InitiativeEngine{
		dir:              abs,
		path:             filepath.Join(abs, "initiative.json"),
		mem:              mem,
		policyStore:      ps,
		now:              now,
		routineThreshold: initiativeDefaultRoutineN,
		attention:        defaultAttentionState(),
		schedules:        make(map[string]InitiativeSchedule),
		digests:          make(map[string]ProactiveDigest),
		notifications:    make(map[string]InitiativeNotification),
		drafts:           make(map[string]InitiativeDraft),
		tasks:            make(map[string]ReversibleTask),
		suggestions:      make(map[string]AutomationSuggestion),
		routines:         make(map[string]routineTracker),
		ingestedEvents:   make(map[string]ingestedEventRecord),
		deliveredKeys:    make(map[string]time.Time),
		notifyKeys:       make(map[string]string),
	}

	fi, err := os.Lstat(e.path)
	if err == nil {
		if err := coordCheckOwnedRegularFile(fi, "initiative file"); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(e.path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return nil, fmt.Errorf("open initiative file: %w", err)
		}
		defer f.Close()
		opened, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if err := coordCheckOwnedRegularFile(opened, "initiative file"); err != nil {
			return nil, err
		}
		dec := json.NewDecoder(io.LimitReader(f, initiativeFileLimit+1))
		var disk initiativeDisk
		if err := dec.Decode(&disk); err != nil {
			return nil, fmt.Errorf("decode initiative file: %w", err)
		}
		if opened.Size() > initiativeFileLimit || dec.Decode(new(any)) != io.EOF {
			return nil, errors.New("invalid initiative file size or trailing data")
		}
		if disk.Attention.Timezone == "" {
			disk.Attention.Timezone = "UTC"
		}
		e.attention = disk.Attention
		for _, s := range disk.Schedules {
			e.schedules[s.ID] = cloneSchedule(s)
		}
		for _, d := range disk.Digests {
			e.digests[d.ID] = cloneDigest(d)
		}
		for _, n := range disk.Notifications {
			e.notifications[n.ID] = cloneNotification(n)
		}
		for _, dr := range disk.Drafts {
			e.drafts[dr.ID] = cloneDraft(dr)
		}
		for _, tk := range disk.Tasks {
			e.tasks[tk.ID] = cloneTask(tk)
		}
		for _, sg := range disk.Suggestions {
			e.suggestions[sg.ID] = cloneSuggestion(sg)
		}
		for _, rt := range disk.Routines {
			e.routines[routineMapKey(rt.Workspace, rt.RoutineKey)] = cloneRoutine(rt)
		}
		for _, ev := range disk.IngestedEvents {
			e.ingestedEvents[ev.EventKey] = ev
		}
		for k, v := range disk.DeliveredKeys {
			e.deliveredKeys[k] = v.UTC()
		}
		for k, v := range disk.NotifyKeys {
			e.notifyKeys[k] = v
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat initiative file: %w", err)
	}
	return e, nil
}

func (e *InitiativeEngine) SetClock(now func() time.Time) {
	if now == nil {
		now = time.Now
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = now
}

func (e *InitiativeEngine) AttachPolicyStore(ps *policy.Store) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.policyStore = ps
}

// SetDraftSender configures the real outbound dispatcher used by POST /api/initiative/drafts/{id}/send.
// Leaving it nil causes draft send endpoints to fail closed with 501 Not Implemented.
func (e *InitiativeEngine) SetDraftSender(fn DraftSendFunc) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.draftSender = fn
}

func (e *InitiativeEngine) RegisterEventHook(hook InitiativeEventHook) {
	if hook == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.hooks = append(e.hooks, hook)
}

func (e *InitiativeEngine) nowUTC() time.Time {
	if e.now != nil {
		return e.now().UTC()
	}
	return time.Now().UTC()
}

// SetAttention updates focus mode, availability, quiet hours, and lock-screen redaction preferences durably.
func (e *InitiativeEngine) SetAttention(state AttentionState) error {
	if state.QuietStartHour < 0 || state.QuietStartHour > 23 || state.QuietEndHour < 0 || state.QuietEndHour > 23 {
		return fmt.Errorf("%w: quiet hours must be between 0 and 23", ErrInitiativeInvalid)
	}
	tz := strings.TrimSpace(state.Timezone)
	if tz == "" {
		tz = "UTC"
	}
	if _, err := time.LoadLocation(tz); err != nil {
		return fmt.Errorf("%w: invalid timezone %q", ErrInitiativeInvalid, tz)
	}
	state.Timezone = tz

	e.mu.Lock()
	defer e.mu.Unlock()
	snap := e.snapshotLocked()
	e.attention = state
	if err := e.persistLocked(); err != nil {
		e.restoreLocked(snap)
		return err
	}
	return nil
}

func (e *InitiativeEngine) Attention() AttentionState {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.attention
}

// IngestEvent processes an external or internal event hook: deduplicates replays, records memory, detects promises/deadline changes/ambiguity/routines, creates reversible tasks and held drafts (never auto-sent), and emits attention-routed deduplicated notifications.
func (e *InitiativeEngine) IngestEvent(evt InitiativeEvent) (InitiativeIngestResult, error) {
	ws := strings.TrimSpace(evt.Workspace)
	src := strings.TrimSpace(evt.Source)
	text := strings.TrimSpace(evt.Text)
	if ws == "" || src == "" || text == "" {
		return InitiativeIngestResult{}, fmt.Errorf("%w: workspace, source, and text are required", ErrInitiativeInvalid)
	}
	if memoryHasNUL(ws, src, text, evt.EventID, evt.Actor, evt.Subject, evt.CommitmentKey, evt.SupersedesSource, evt.RoutineKey, evt.DraftReply, evt.Recipient) {
		return InitiativeIngestResult{}, fmt.Errorf("%w: NUL byte not allowed", ErrInitiativeInvalid)
	}
	if e.mem.IsSourceTombstoned(ws, src) {
		return InitiativeIngestResult{}, fmt.Errorf("%w: source %q was forgotten", ErrStaleSource, src)
	}

	e.ingestMu.Lock()

	e.mu.Lock()
	now := e.nowUTC()
	obsAt := now
	if evt.ObservedAt != nil {
		obsAt = evt.ObservedAt.UTC()
	}

	eventID := strings.TrimSpace(evt.EventID)
	eventKey := ""
	if eventID != "" {
		eventKey = strings.ToLower(ws) + "|id:" + eventID
	} else {
		dueStr := ""
		if evt.Due != nil {
			dueStr = evt.Due.UTC().Format(time.RFC3339)
		}
		fp := sha256.Sum256([]byte(ws + "\x1f" + src + "\x1f" + strings.TrimSpace(evt.Subject) + "\x1f" + text + "\x1f" + dueStr))
		eventKey = strings.ToLower(ws) + "|fp:" + hex.EncodeToString(fp[:16])
	}
	if prev, ok := e.ingestedEvents[eventKey]; ok {
		if prev.EntryID != "" {
			if rec, exists := e.mem.SourceVersion(memoryEntrySourceKey(prev.EntryID)); exists && rec.Tombstoned {
				e.mu.Unlock()
				e.ingestMu.Unlock()
				return InitiativeIngestResult{}, fmt.Errorf("%w: previously ingested entry %s was forgotten", ErrStaleSource, prev.EntryID)
			}
		}
		res := InitiativeIngestResult{
			Deduplicated: true,
			EntryID:      prev.EntryID,
		}
		if prev.CommitmentID != "" {
			if c, exists := e.mem.GetCommitment(prev.CommitmentID); exists {
				res.Commitment = &c
				res.SourceVersions = cloneSourceVersionMap(c.SourceVersions)
			}
		}
		if prev.TaskID != "" {
			if tk, exists := e.tasks[prev.TaskID]; exists {
				cp := cloneTask(tk)
				res.Task = &cp
			}
		}
		if prev.DraftID != "" {
			if dr, exists := e.drafts[prev.DraftID]; exists {
				cp := cloneDraft(dr)
				res.Draft = &cp
			}
		}
		if prev.NotifyID != "" {
			if nt, exists := e.notifications[prev.NotifyID]; exists {
				cp := cloneNotification(nt)
				res.Notification = &cp
			}
		}
		e.mu.Unlock()
		e.ingestMu.Unlock()
		return res, nil
	}
	e.mu.Unlock()

	trust := strings.TrimSpace(evt.Trust)
	if trust == "" {
		trust = memoryTrustExternal
	}
	scope := strings.TrimSpace(evt.Scope)
	if scope == "" {
		scope = memoryScopeWorkspace
	}

	parsed := detectCommitmentSignal(evt)
	due := cloneTimePtr(evt.Due)
	if due == nil && parsed.detectedDue != nil {
		due = cloneTimePtr(parsed.detectedDue)
	}

	entry, err := e.mem.CreateEntry(MemoryEntryInput{
		Workspace:  ws,
		Kind:       memoryKindEpisode,
		Scope:      scope,
		Trust:      trust,
		Text:       text,
		Source:     src,
		Due:        due,
		ObservedAt: &obsAt,
		Confidence: parsed.confidence,
	})
	if err != nil {
		e.ingestMu.Unlock()
		return InitiativeIngestResult{}, err
	}

	sv := map[string]uint64{}
	if rec, ok := e.mem.SourceVersion(memoryEntrySourceKey(entry.ID)); ok {
		sv[rec.Key] = rec.Version
	}
	if rec, ok := e.mem.SourceVersion(memoryLogicalSourceKey(ws, src)); ok {
		sv[rec.Key] = rec.Version
	}

	urgency := evt.Urgency
	if urgency == "" {
		urgency = parsed.urgency
	}
	if urgency == "" {
		urgency = UrgencyNormal
	}

	var upsertRes *CommitmentUpsertResult
	if parsed.isCommitment || due != nil || strings.TrimSpace(evt.CommitmentKey) != "" {
		actor := strings.TrimSpace(evt.Actor)
		if actor == "" {
			actor = "owner"
		}
		dedupeKey := strings.TrimSpace(evt.CommitmentKey)
		if dedupeKey == "" {
			dedupeKey = deriveInitiativeCommitmentKey(ws, actor, evt.Subject, text)
		}
		title := deriveInitiativeCommitmentTitle(evt.Subject, text)
		ur, err := e.mem.UpsertCommitment(CommitmentInput{
			Workspace:        ws,
			DedupeKey:        dedupeKey,
			Title:            title,
			Actor:            actor,
			Scope:            scope,
			Urgency:          string(urgency),
			Due:              due,
			EntryID:          entry.ID,
			Source:           src,
			Excerpt:          text,
			EventID:          eventID,
			SupersedesSource: strings.TrimSpace(evt.SupersedesSource),
			IsCorrection:     strings.TrimSpace(evt.SupersedesSource) != "" || (parsed.isCorrection && !parsed.ambiguous),
			Ambiguous:        parsed.ambiguous,
			AmbiguityReason:  parsed.ambiguityReason,
			Confidence:       parsed.confidence,
			ObservedAt:       &obsAt,
		})
		if err != nil {
			e.ingestMu.Unlock()
			return InitiativeIngestResult{}, err
		}
		upsertRes = &ur
	}

	e.mu.Lock()
	snap := e.snapshotLocked()
	res := InitiativeIngestResult{
		EntryID:        entry.ID,
		SourceVersions: maps.Clone(sv),
	}

	if upsertRes != nil {
		c := upsertRes.Commitment
		res.Commitment = &c
		res.SourceVersions = mergeSourceVersionMaps(res.SourceVersions, c.SourceVersions)

		if !upsertRes.Deduplicated {
			tk := e.upsertReversibleTaskLocked(ws, c, evt.ResearchNote, now)
			res.Task = &tk

			if strings.TrimSpace(evt.DraftReply) != "" {
				dr := e.createHeldDraftLocked(ws, c.ID, evt.Recipient, evt.Subject, evt.DraftReply, c.SourceVersions, now)
				res.Draft = &dr
			}

			notifUrgency := urgency
			if c.Urgency != "" {
				notifUrgency = Urgency(c.Urgency)
			}
			nt, _ := e.emitNotificationLocked(ws, notificationDedupeKey(c.ID, c.ChangeSeq, notifUrgency), c.ID, c.ChangeSeq, notifUrgency, c.Title, formatCommitmentAlertBody(c), c.SourceVersions, now)
			res.Notification = &nt
		} else {
			res.Deduplicated = true
		}
	} else if strings.TrimSpace(evt.DraftReply) != "" {
		dr := e.createHeldDraftLocked(ws, "", evt.Recipient, evt.Subject, evt.DraftReply, sv, now)
		res.Draft = &dr
	}

	routineKey := strings.TrimSpace(evt.RoutineKey)
	if routineKey == "" {
		routineKey = detectRoutinePattern(evt.Subject, text)
	}
	if routineKey != "" {
		if sg, createdOrUpdated := e.recordRoutineLocked(ws, routineKey, deriveRoutineLabel(routineKey, evt.Subject, text), eventID, src, sv, now); createdOrUpdated {
			res.AutomationSuggestion = &sg
		}
	}

	if res.Notification == nil && (urgency == UrgencyCritical || urgency == UrgencyImportant || urgency == UrgencyBackground) {
		nKey := fmt.Sprintf("evt:%s:%s:%s", ws, entry.ID, urgency)
		if eventID != "" {
			nKey = fmt.Sprintf("evt:%s:%s:%s", ws, eventID, urgency)
		}
		title := strings.TrimSpace(evt.Subject)
		if title == "" {
			title = coordTruncateUTF8(text, 80)
		}
		nt, _ := e.emitNotificationLocked(ws, nKey, "", 1, urgency, title, text, sv, now)
		res.Notification = &nt
	}

	if eventKey != "" {
		rec := ingestedEventRecord{
			EventKey:   eventKey,
			Workspace:  ws,
			EventID:    eventID,
			EntryID:    entry.ID,
			IngestedAt: now,
		}
		if res.Commitment != nil {
			rec.CommitmentID = res.Commitment.ID
		}
		if res.Task != nil {
			rec.TaskID = res.Task.ID
		}
		if res.Draft != nil {
			rec.DraftID = res.Draft.ID
		}
		if res.Notification != nil {
			rec.NotifyID = res.Notification.ID
		}
		e.ingestedEvents[eventKey] = rec
	}

	if err := e.persistLocked(); err != nil {
		e.restoreLocked(snap)
		e.mu.Unlock()
		e.ingestMu.Unlock()
		return InitiativeIngestResult{}, err
	}

	hooks := slices.Clone(e.hooks)
	e.mu.Unlock()
	e.ingestMu.Unlock()

	for _, hook := range hooks {
		hook(evt, res)
	}
	return res, nil
}

// UpsertSchedule creates or updates a fixed schedule (morning digest, evening review) or periodic review schedule.
func (e *InitiativeEngine) UpsertSchedule(sched InitiativeSchedule) (InitiativeSchedule, error) {
	ws := strings.TrimSpace(sched.Workspace)
	name := strings.TrimSpace(sched.Name)
	if ws == "" || name == "" {
		return InitiativeSchedule{}, fmt.Errorf("%w: workspace and name are required", ErrInitiativeInvalid)
	}
	if memoryHasNUL(ws, name, sched.ID, sched.DigestKind, sched.Timezone) {
		return InitiativeSchedule{}, fmt.Errorf("%w: NUL byte not allowed", ErrInitiativeInvalid)
	}
	switch sched.Kind {
	case ScheduleKindFixed:
		if sched.Hour < 0 || sched.Hour > 23 || sched.Minute < 0 || sched.Minute > 59 {
			return InitiativeSchedule{}, fmt.Errorf("%w: fixed schedule requires valid hour (0-23) and minute (0-59)", ErrInitiativeInvalid)
		}
		tz := strings.TrimSpace(sched.Timezone)
		if tz == "" {
			tz = "UTC"
		}
		if _, err := time.LoadLocation(tz); err != nil {
			return InitiativeSchedule{}, fmt.Errorf("%w: invalid timezone %q", ErrInitiativeInvalid, tz)
		}
		sched.Timezone = tz
	case ScheduleKindPeriodic:
		if sched.IntervalSeconds < 60 || sched.IntervalSeconds > 7*24*3600 {
			return InitiativeSchedule{}, fmt.Errorf("%w: periodic interval_seconds must be between 60 and 604800", ErrInitiativeInvalid)
		}
	default:
		return InitiativeSchedule{}, fmt.Errorf("%w: kind must be fixed or periodic", ErrInitiativeInvalid)
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowUTC()
	if strings.TrimSpace(sched.ID) == "" {
		id, err := memoryID()
		if err != nil {
			return InitiativeSchedule{}, err
		}
		sched.ID = id
		sched.CreatedAt = now
	} else if existing, ok := e.schedules[sched.ID]; ok {
		sched.CreatedAt = existing.CreatedAt
		if sched.LastWindowKey == "" {
			sched.LastWindowKey = existing.LastWindowKey
		}
		if sched.LastRunAt == nil {
			sched.LastRunAt = cloneTimePtr(existing.LastRunAt)
		}
	} else {
		sched.CreatedAt = now
	}
	if strings.TrimSpace(sched.DigestKind) == "" {
		if sched.Kind == ScheduleKindFixed {
			sched.DigestKind = "scheduled_digest"
		} else {
			sched.DigestKind = "periodic_review"
		}
	}
	sched.Workspace = ws
	sched.Name = name
	sched.UpdatedAt = now
	if sched.Kind == ScheduleKindPeriodic && sched.NextRunAt == nil {
		next := now
		sched.NextRunAt = &next
	}

	snap := e.snapshotLocked()
	e.schedules[sched.ID] = cloneSchedule(sched)
	if err := e.persistLocked(); err != nil {
		e.restoreLocked(snap)
		return InitiativeSchedule{}, err
	}
	return cloneSchedule(sched), nil
}

func (e *InitiativeEngine) ListSchedules(workspace string) []InitiativeSchedule {
	ws := strings.TrimSpace(workspace)
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]InitiativeSchedule, 0, len(e.schedules))
	for _, s := range e.schedules {
		if ws != "" && s.Workspace != ws {
			continue
		}
		out = append(out, cloneSchedule(s))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// PrepareDigest builds a proactive digest snapshot with the exact source version vector of all included items.
func (e *InitiativeEngine) PrepareDigest(req DigestPrepareRequest) (ProactiveDigest, error) {
	ws := strings.TrimSpace(req.Workspace)
	if ws == "" {
		return ProactiveDigest{}, fmt.Errorf("%w: workspace is required", ErrInitiativeInvalid)
	}
	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		kind = "morning_digest"
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	snap := e.snapshotLocked()
	d, err := e.prepareDigestLocked(ws, kind, strings.TrimSpace(req.ScheduleID), strings.TrimSpace(req.WindowKey), e.nowUTC())
	if err != nil {
		e.restoreLocked(snap)
		return ProactiveDigest{}, err
	}
	if err := e.persistLocked(); err != nil {
		e.restoreLocked(snap)
		return ProactiveDigest{}, err
	}
	return cloneDigest(d), nil
}

// PauseDigest suspends a prepared digest before delivery so callers or tests can simulate pause -> forget -> resume.
func (e *InitiativeEngine) PauseDigest(id string) (ProactiveDigest, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	d, ok := e.digests[strings.TrimSpace(id)]
	if !ok {
		return ProactiveDigest{}, ErrInitiativeNotFound
	}
	if d.Status == DigestInvalidated {
		return cloneDigest(d), ErrStaleSource
	}
	if d.Status == DigestDelivered {
		return cloneDigest(d), nil
	}
	snap := e.snapshotLocked()
	d.Status = DigestPaused
	e.digests[d.ID] = cloneDigest(d)
	if err := e.persistLocked(); err != nil {
		e.restoreLocked(snap)
		return ProactiveDigest{}, err
	}
	return cloneDigest(d), nil
}

// DeliverDigest verifies all source versions and item freshness IMMEDIATELY before delivery; stale or forgotten inputs are rejected and scrubbed.
func (e *InitiativeEngine) DeliverDigest(id string, deliver DigestDeliveryFunc) (ProactiveDigest, error) {
	return e.deliverDigestInternal(id, deliver, false)
}

// ResumeAndDeliverDigest resumes a paused digest and enforces the same pre-delivery source-version checks.
func (e *InitiativeEngine) ResumeAndDeliverDigest(id string, deliver DigestDeliveryFunc) (ProactiveDigest, error) {
	return e.deliverDigestInternal(id, deliver, false)
}

func (e *InitiativeEngine) deliverDigestInternal(id string, deliver DigestDeliveryFunc, ignoreAttention bool) (ProactiveDigest, error) {
	e.mu.Lock()
	d, ok := e.digests[strings.TrimSpace(id)]
	if !ok {
		e.mu.Unlock()
		return ProactiveDigest{}, ErrInitiativeNotFound
	}
	now := e.nowUTC()
	if d.Status == DigestDelivered {
		e.mu.Unlock()
		return cloneDigest(d), nil
	}
	if d.Status == DigestInvalidated {
		e.mu.Unlock()
		return cloneDigest(d), ErrStaleSource
	}
	if d.Status == DigestSkipped || len(d.Items) == 0 {
		e.mu.Unlock()
		return cloneDigest(d), ErrDigestEmpty
	}
	if d.DedupeKey != "" {
		if _, dup := e.deliveredKeys[d.DedupeKey]; dup {
			e.mu.Unlock()
			return cloneDigest(d), nil
		}
	}

	// Mandatory pre-delivery freshness check against authoritative memory source versions!
	if err := e.verifyDigestFreshLocked(d); err != nil {
		snap := e.snapshotLocked()
		e.invalidateDigestRecordLocked(&d, "stale or forgotten source immediately before delivery", now)
		e.digests[d.ID] = cloneDigest(d)
		if pErr := e.persistLocked(); pErr != nil {
			e.restoreLocked(snap)
		}
		e.mu.Unlock()
		return cloneDigest(d), fmt.Errorf("%w: %v", ErrStaleSource, err)
	}

	hasCritical := false
	for _, it := range d.Items {
		if it.Urgency == UrgencyCritical {
			hasCritical = true
			break
		}
	}
	if !ignoreAttention && !hasCritical && (e.attention.FocusMode || inQuietHours(e.attention, now)) {
		e.mu.Unlock()
		return cloneDigest(d), ErrDigestSuppressed
	}

	// Re-build lock screen preview with current redaction settings right before delivery.
	d.LockScreenPreview = formatDigestLockScreenPreview(d, e.attention.LockScreenShowPrivate)
	toDeliver := cloneDigest(d)
	e.mu.Unlock()

	if deliver != nil {
		if err := deliver(toDeliver); err != nil {
			return toDeliver, err
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	// Re-check in case a forget raced concurrently during deliver callback.
	cur, exists := e.digests[d.ID]
	if !exists {
		return ProactiveDigest{}, ErrInitiativeNotFound
	}
	if cur.Status == DigestInvalidated {
		return cloneDigest(cur), ErrStaleSource
	}
	snap := e.snapshotLocked()
	t := e.nowUTC()
	cur.Status = DigestDelivered
	cur.DeliveredAt = &t
	cur.LockScreenPreview = toDeliver.LockScreenPreview
	e.digests[cur.ID] = cloneDigest(cur)
	if cur.DedupeKey != "" {
		e.deliveredKeys[cur.DedupeKey] = t
	}
	// Mark included digest-pending notifications as delivered.
	for nid, n := range e.notifications {
		if n.Workspace == cur.Workspace && n.Route == RouteDigest && n.Status == "digest_pending" {
			n.Status = "delivered"
			nt := t
			n.DeliveredAt = &nt
			e.notifications[nid] = n
		}
	}
	if err := e.persistLocked(); err != nil {
		e.restoreLocked(snap)
		return ProactiveDigest{}, err
	}
	return cloneDigest(cur), nil
}

// RebuildDigest rebuilds indexes and reconstructs a digest from only currently valid, non-forgotten items (returning DigestSkipped with 0 items if none remain).
func (e *InitiativeEngine) RebuildDigest(id string) (ProactiveDigest, error) {
	if _, err := e.mem.RebuildIndex(); err != nil {
		return ProactiveDigest{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	old, ok := e.digests[strings.TrimSpace(id)]
	if !ok {
		return ProactiveDigest{}, ErrInitiativeNotFound
	}
	snap := e.snapshotLocked()
	now := e.nowUTC()
	rebuilt, err := e.buildDigestStructLocked(old.ID, old.Workspace, old.Kind, old.ScheduleID, old.WindowKey, now)
	if err != nil {
		e.restoreLocked(snap)
		return ProactiveDigest{}, err
	}
	e.digests[rebuilt.ID] = cloneDigest(rebuilt)
	if err := e.persistLocked(); err != nil {
		e.restoreLocked(snap)
		return ProactiveDigest{}, err
	}
	return cloneDigest(rebuilt), nil
}

func (e *InitiativeEngine) ListDigests(workspace string) []ProactiveDigest {
	ws := strings.TrimSpace(workspace)
	e.mu.Lock()
	defer e.mu.Unlock()
	snap := e.snapshotLocked()
	dirty := false
	out := make([]ProactiveDigest, 0, len(e.digests))
	for id, d := range e.digests {
		if ws != "" && d.Workspace != ws {
			continue
		}
		if (d.Status == DigestPrepared || d.Status == DigestPaused) && e.verifyDigestFreshLocked(d) != nil {
			e.invalidateDigestRecordLocked(&d, "stale or forgotten source", e.nowUTC())
			e.digests[id] = cloneDigest(d)
			dirty = true
		}
		out = append(out, cloneDigest(d))
	}
	if dirty {
		if err := e.persistLocked(); err != nil {
			e.restoreLocked(snap)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PreparedAt.Equal(out[j].PreparedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].PreparedAt.Before(out[j].PreparedAt)
	})
	return out
}

// Tick evaluates queued availability-gated notifications and due fixed/periodic schedules at now.
func (e *InitiativeEngine) Tick(now time.Time, deliver DigestDeliveryFunc, notify NotifyDeliveryFunc) (InitiativeTickResult, error) {
	now = now.UTC()
	res := InitiativeTickResult{
		DeliveredDigests:       make([]ProactiveDigest, 0),
		SkippedDigests:         make([]string, 0),
		RejectedStaleDigests:   make([]string, 0),
		DeliveredNotifications: make([]InitiativeNotification, 0),
		InvalidatedAlerts:      make([]string, 0),
	}

	// 1. Flush important alerts waiting for availability (with pre-delivery source-version verification).
	e.mu.Lock()
	busy := e.attention.FocusMode || !e.attention.Available || inQuietHours(e.attention, now)
	var readyNotifs []InitiativeNotification
	dirty := false
	snap := e.snapshotLocked()
	for id, n := range e.notifications {
		if n.Status != "queued" || n.Route != RouteWaitAvailable {
			continue
		}
		if len(n.SourceVersions) > 0 && e.mem.CheckSourceVersions(n.SourceVersions) != nil {
			t := now
			n.Status = "invalidated"
			n.Title = ""
			n.Body = ""
			n.LockScreenPreview = ""
			n.SourceVersions = nil
			n.InvalidatedAt = &t
			e.notifications[id] = n
			res.InvalidatedAlerts = append(res.InvalidatedAlerts, id)
			dirty = true
			continue
		}
		if !busy {
			n.LockScreenPreview = formatAlertLockScreenPreview(n.Urgency, n.Title, e.attention.LockScreenShowPrivate)
			readyNotifs = append(readyNotifs, cloneNotification(n))
		}
	}
	if dirty {
		if err := e.persistLocked(); err != nil {
			e.restoreLocked(snap)
			e.mu.Unlock()
			return res, err
		}
	}
	e.mu.Unlock()

	sort.Slice(readyNotifs, func(i, j int) bool { return readyNotifs[i].CreatedAt.Before(readyNotifs[j].CreatedAt) })
	for _, n := range readyNotifs {
		// Re-check source versions immediately before notify delivery.
		if len(n.SourceVersions) > 0 && e.mem.CheckSourceVersions(n.SourceVersions) != nil {
			e.mu.Lock()
			if cur, ok := e.notifications[n.ID]; ok {
				t := now
				cur.Status = "invalidated"
				cur.Title = ""
				cur.Body = ""
				cur.LockScreenPreview = ""
				cur.SourceVersions = nil
				cur.InvalidatedAt = &t
				e.notifications[n.ID] = cur
				_ = e.persistLocked()
			}
			e.mu.Unlock()
			res.InvalidatedAlerts = append(res.InvalidatedAlerts, n.ID)
			continue
		}
		if notify != nil {
			if err := notify(n); err != nil {
				continue
			}
		}
		e.mu.Lock()
		if cur, ok := e.notifications[n.ID]; ok && cur.Status == "queued" {
			t := now
			cur.Status = "delivered"
			cur.DeliveredAt = &t
			cur.LockScreenPreview = n.LockScreenPreview
			e.notifications[n.ID] = cur
			_ = e.persistLocked()
			res.DeliveredNotifications = append(res.DeliveredNotifications, cloneNotification(cur))
		}
		e.mu.Unlock()
	}

	// 2. Evaluate due fixed schedules and periodic reviews.
	e.mu.Lock()
	var dueScheds []struct {
		sched     InitiativeSchedule
		windowKey string
	}
	for _, s := range e.schedules {
		if !s.Enabled {
			continue
		}
		if wk, due := scheduleDueAt(s, now); due {
			dueScheds = append(dueScheds, struct {
				sched     InitiativeSchedule
				windowKey string
			}{sched: cloneSchedule(s), windowKey: wk})
		}
	}
	sort.Slice(dueScheds, func(i, j int) bool { return dueScheds[i].sched.ID < dueScheds[j].sched.ID })
	e.mu.Unlock()

	for _, ds := range dueScheds {
		e.mu.Lock()
		snapSched := e.snapshotLocked()
		d, err := e.prepareDigestLocked(ds.sched.Workspace, ds.sched.DigestKind, ds.sched.ID, ds.windowKey, now)
		if err != nil {
			e.restoreLocked(snapSched)
			e.mu.Unlock()
			return res, err
		}
		if err := e.persistLocked(); err != nil {
			e.restoreLocked(snapSched)
			e.mu.Unlock()
			return res, err
		}
		e.mu.Unlock()

		if d.Status == DigestSkipped || len(d.Items) == 0 {
			res.SkippedDigests = append(res.SkippedDigests, d.ID)
			e.advanceScheduleAfterRun(ds.sched.ID, ds.windowKey, now)
			continue
		}

		delivered, err := e.deliverDigestInternal(d.ID, deliver, false)
		if errors.Is(err, ErrStaleSource) {
			res.RejectedStaleDigests = append(res.RejectedStaleDigests, d.ID)
			e.advanceScheduleAfterRun(ds.sched.ID, ds.windowKey, now)
			continue
		}
		if errors.Is(err, ErrDigestSuppressed) {
			// Deferred by focus/quiet hours: do not mark schedule window complete yet.
			res.SkippedDigests = append(res.SkippedDigests, d.ID)
			continue
		}
		if err != nil {
			return res, err
		}
		res.DeliveredDigests = append(res.DeliveredDigests, delivered)
		e.advanceScheduleAfterRun(ds.sched.ID, ds.windowKey, now)
	}

	return res, nil
}

// NextWakeTime returns the earliest upcoming scheduled digest/review time for coordinator scheduler loops.
func (e *InitiativeEngine) NextWakeTime() (time.Time, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.nowUTC()
	var earliest time.Time
	found := false
	for _, s := range e.schedules {
		if !s.Enabled {
			continue
		}
		next, ok := scheduleNextAt(s, now)
		if !ok {
			continue
		}
		if !found || next.Before(earliest) {
			earliest = next
			found = true
		}
	}
	return earliest, found
}

func (e *InitiativeEngine) advanceScheduleAfterRun(scheduleID, windowKey string, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s, ok := e.schedules[scheduleID]
	if !ok {
		return
	}
	snap := e.snapshotLocked()
	t := now.UTC()
	s.LastRunAt = &t
	s.LastWindowKey = windowKey
	if s.Kind == ScheduleKindPeriodic {
		next := t.Add(time.Duration(s.IntervalSeconds) * time.Second)
		s.NextRunAt = &next
	}
	s.UpdatedAt = t
	e.schedules[scheduleID] = s
	if err := e.persistLocked(); err != nil {
		e.restoreLocked(snap)
	}
}

// DraftPolicyAction constructs the exact policy.Action and proposal digest for sending a held draft.
func (e *InitiativeEngine) DraftPolicyAction(draftID, connection, account string, generation uint64) (policy.Action, string, error) {
	e.mu.Lock()
	dr, ok := e.drafts[strings.TrimSpace(draftID)]
	ps := e.policyStore
	e.mu.Unlock()
	if !ok {
		return policy.Action{}, "", ErrInitiativeNotFound
	}
	if dr.Status == DraftStatusInvalidated {
		return policy.Action{}, "", ErrStaleSource
	}
	if len(dr.SourceVersions) > 0 {
		if err := e.mem.CheckSourceVersions(dr.SourceVersions); err != nil {
			return policy.Action{}, "", err
		}
	}
	act := buildDraftPolicyAction(ps, dr, connection, account, generation)
	if ps != nil {
		_, dig, err := ps.Proposal(act)
		if err != nil {
			return act, policy.Digest(act), err
		}
		return act, dig, nil
	}
	return act, policy.Digest(act), nil
}

// SendDraft dispatches a held draft ONLY through an attached policy.Store with valid owner approval/grant and fresh source versions.
func (e *InitiativeEngine) SendDraft(draftID, intentID, connection, account string, generation uint64, dispatch func(key string) (string, error)) (policy.Receipt, error) {
	return e.SendDraftContext(context.Background(), draftID, intentID, connection, account, generation, dispatch)
}

// SendDraftContext dispatches a held draft through an attached policy.Store using either
// the explicit dispatch function or the engine's configured DraftSendFunc, verifying effect
// authority immediately before remote dispatch. Fails closed when no dispatcher is configured.
func (e *InitiativeEngine) SendDraftContext(ctx context.Context, draftID, intentID, connection, account string, generation uint64, dispatch func(key string) (string, error)) (policy.Receipt, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	e.mu.Lock()
	dr, ok := e.drafts[strings.TrimSpace(draftID)]
	ps := e.policyStore
	sender := e.draftSender
	e.mu.Unlock()
	if dispatch == nil && sender == nil {
		return policy.Receipt{}, ErrDraftSenderNotConfigured
	}
	if !ok {
		return policy.Receipt{}, ErrInitiativeNotFound
	}
	if ps == nil {
		return policy.Receipt{}, policy.ErrDenied
	}
	if dr.Status == DraftStatusInvalidated {
		return policy.Receipt{}, ErrStaleSource
	}
	if dr.Status == DraftStatusSent && dr.ReceiptID != "" {
		if r, err := ps.Receipt(dr.ReceiptID); err == nil {
			return r, nil
		}
	}
	if len(dr.SourceVersions) > 0 {
		if err := e.mem.CheckSourceVersions(dr.SourceVersions); err != nil {
			return policy.Receipt{}, err
		}
	}
	act := buildDraftPolicyAction(ps, dr, connection, account, generation)
	cleanIntentID := strings.TrimSpace(intentID)

	receipt, err := ps.Execute(cleanIntentID, act, func(key string) (string, error) {
		if err := ps.VerifyEffect(cleanIntentID, act); err != nil {
			return "", err
		}
		if len(dr.SourceVersions) > 0 {
			if err := e.mem.CheckSourceVersions(dr.SourceVersions); err != nil {
				return "", err
			}
		}
		if dispatch != nil {
			return dispatch(key)
		}
		return sender(ctx, key, cloneDraft(dr), act)
	})
	if err != nil {
		return receipt, err
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if cur, exists := e.drafts[dr.ID]; exists {
		snap := e.snapshotLocked()
		t := e.nowUTC()
		cur.Status = DraftStatusSent
		cur.ReceiptID = receipt.IntentID
		cur.SentAt = &t
		cur.UpdatedAt = t
		e.drafts[dr.ID] = cur
		if pErr := e.persistLocked(); pErr != nil {
			e.restoreLocked(snap)
		}
	}
	return receipt, nil
}

func buildDraftPolicyAction(ps *policy.Store, dr InitiativeDraft, connection, account string, generation uint64) policy.Action {
	sum := sha256.Sum256([]byte(dr.Body))
	target := strings.TrimSpace(dr.Recipient)
	if target == "" {
		target = "unspecified-recipient"
	}
	connName := strings.TrimSpace(connection)
	acctName := strings.TrimSpace(account)
	device := ""
	origin := ""
	if ps != nil && connName != "" {
		if binding, ok := ps.Connection(connName); ok && !binding.Revoked && binding.Account == acctName && binding.Generation == generation {
			device = binding.Device
			origin = binding.Origin
		}
	}
	return policy.Action{
		TaskID:         "draft:" + dr.ID,
		Workspace:      dr.Workspace,
		Subject:        retrievalDefaultSubject,
		Revision:       dr.Revision,
		Operation:      "send",
		Connection:     connName,
		Account:        acctName,
		Generation:     generation,
		Device:         device,
		Origin:         origin,
		Target:         target,
		Recipient:      strings.TrimSpace(dr.Recipient),
		Payload:        dr.Body,
		PayloadDigest:  "sha256:" + hex.EncodeToString(sum[:]),
		Classification: "external",
		Owner:          "owner",
		Effect:         true,
		SourceVersions: cloneSourceVersionMap(dr.SourceVersions),
	}
}

func (e *InitiativeEngine) ListNotifications(workspace string) []InitiativeNotification {
	ws := strings.TrimSpace(workspace)
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]InitiativeNotification, 0, len(e.notifications))
	for _, n := range e.notifications {
		if ws != "" && n.Workspace != ws {
			continue
		}
		out = append(out, cloneNotification(n))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

func (e *InitiativeEngine) ListDrafts(workspace string) []InitiativeDraft {
	ws := strings.TrimSpace(workspace)
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]InitiativeDraft, 0, len(e.drafts))
	for _, d := range e.drafts {
		if ws != "" && d.Workspace != ws {
			continue
		}
		out = append(out, cloneDraft(d))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

func (e *InitiativeEngine) ListTasks(workspace string) []ReversibleTask {
	ws := strings.TrimSpace(workspace)
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]ReversibleTask, 0, len(e.tasks))
	for _, tk := range e.tasks {
		if ws != "" && tk.Workspace != ws {
			continue
		}
		out = append(out, cloneTask(tk))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// RevertTask reverses an automatically prepared reversible task.
func (e *InitiativeEngine) RevertTask(taskID string) (ReversibleTask, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	tk, ok := e.tasks[strings.TrimSpace(taskID)]
	if !ok {
		return ReversibleTask{}, ErrInitiativeNotFound
	}
	if tk.Status == "reverted" {
		return cloneTask(tk), nil
	}
	snap := e.snapshotLocked()
	t := e.nowUTC()
	tk.Status = "reverted"
	tk.RevertedAt = &t
	tk.UpdatedAt = t
	e.tasks[tk.ID] = cloneTask(tk)
	if err := e.persistLocked(); err != nil {
		e.restoreLocked(snap)
		return ReversibleTask{}, err
	}
	return cloneTask(tk), nil
}

func (e *InitiativeEngine) ListAutomationSuggestions(workspace string) []AutomationSuggestion {
	ws := strings.TrimSpace(workspace)
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]AutomationSuggestion, 0, len(e.suggestions))
	for _, s := range e.suggestions {
		if ws != "" && s.Workspace != ws {
			continue
		}
		if s.Status == "invalidated" {
			continue
		}
		if len(s.SourceVersions) > 0 && e.mem.CheckSourceVersions(s.SourceVersions) != nil {
			continue
		}
		out = append(out, cloneSuggestion(s))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ChallengeAssumption checks an assumption against workspace memory entries and active commitments, returning cited conflicts.
func (e *InitiativeEngine) ChallengeAssumption(workspace, assumption, query string) (AssumptionChallenge, error) {
	ws := strings.TrimSpace(workspace)
	assump := strings.TrimSpace(assumption)
	if ws == "" || assump == "" {
		return AssumptionChallenge{}, fmt.Errorf("%w: workspace and assumption are required", ErrInitiativeInvalid)
	}
	q := strings.TrimSpace(query)
	if q == "" {
		q = assump
	}
	entries, sv, err := e.mem.Search(MemorySearchQuery{
		Workspace: ws,
		Query:     q,
	})
	if err != nil {
		return AssumptionChallenge{}, err
	}
	commitments := e.mem.ListCommitments(ws, true)
	assumpDue, _ := extractDateFromText(assump)

	conflicts := make([]string, 0)
	supporting := make([]string, 0)
	for _, ent := range entries {
		citation := fmt.Sprintf("[%s] %s", ent.Source, ent.Text)
		if assumpDue != nil && ent.Due != nil && !sameCalendarDay(*assumpDue, *ent.Due) {
			conflicts = append(conflicts, fmt.Sprintf("%s (due %s conflicts with assumed %s)", citation, ent.Due.UTC().Format("2006-01-02"), assumpDue.UTC().Format("2006-01-02")))
		} else if containsNegationConflict(assump, ent.Text) {
			conflicts = append(conflicts, citation)
		} else {
			supporting = append(supporting, citation)
		}
	}
	for _, c := range commitments {
		if ok, _ := memoryTextMatchesQuery(c.Title, memoryTextTokenSet(c.Title), q); !ok && q != assump {
			continue
		}
		sv = mergeSourceVersionMaps(sv, c.SourceVersions)
		if c.Ambiguous {
			conflicts = append(conflicts, fmt.Sprintf("[commitment:%s] %s (%s)", c.ID, c.Title, c.AmbiguityReason))
		} else if assumpDue != nil && c.Due != nil && !sameCalendarDay(*assumpDue, *c.Due) {
			conflicts = append(conflicts, fmt.Sprintf("[commitment:%s] %s due %s conflicts with assumed %s", c.ID, c.Title, c.Due.UTC().Format("2006-01-02"), assumpDue.UTC().Format("2006-01-02")))
		}
	}

	summary := "No conflicting evidence found."
	if len(conflicts) > 0 {
		summary = fmt.Sprintf("Found %d conflicting evidence item(s) challenging the assumption.", len(conflicts))
	} else if len(supporting) > 0 {
		summary = fmt.Sprintf("Found %d supporting evidence item(s).", len(supporting))
	}
	return AssumptionChallenge{
		Workspace:           ws,
		Assumption:          assump,
		ConflictDetected:    len(conflicts) > 0,
		Summary:             summary,
		ConflictingEvidence: conflicts,
		SupportingEvidence:  supporting,
		SourceVersions:      sv,
	}, nil
}

// handleMemorySourceChanges eagerly invalidates pending/paused digests, queued alerts, drafts, tasks, suggestions, and routines tied to changed or forgotten sources.
func (e *InitiativeEngine) handleMemorySourceChanges(changes []memorySourceChange) {
	if len(changes) == 0 {
		return
	}
	changedKeys := make(map[string]struct{}, len(changes))
	forgottenKeys := make(map[string]struct{})
	forgottenSourcesByWS := make(map[string]map[string]struct{})
	for _, ch := range changes {
		changedKeys[ch.Key] = struct{}{}
		legacySK := ""
		if ch.Workspace != "" && ch.Source != "" {
			legacySK = memoryLegacyLogicalSourceKey(ch.Workspace, ch.Source)
			changedKeys[legacySK] = struct{}{}
		}
		if ch.Forgotten {
			forgottenKeys[ch.Key] = struct{}{}
			if legacySK != "" {
				forgottenKeys[legacySK] = struct{}{}
			}
			if ch.Workspace != "" && ch.Source != "" {
				if forgottenSourcesByWS[ch.Workspace] == nil {
					forgottenSourcesByWS[ch.Workspace] = make(map[string]struct{})
				}
				forgottenSourcesByWS[ch.Workspace][ch.Source] = struct{}{}
			}
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowUTC()
	snap := e.snapshotLocked()
	dirty := false

	for id, d := range e.digests {
		if (d.Status == DigestPrepared || d.Status == DigestPaused) && sourceVersionMapOverlaps(d.SourceVersions, changedKeys) {
			e.invalidateDigestRecordLocked(&d, "source updated or forgotten before delivery", now)
			e.digests[id] = d
			dirty = true
			continue
		}
		if len(forgottenKeys) > 0 && sourceVersionMapOverlaps(d.SourceVersions, forgottenKeys) {
			d.Items = []DigestItem{}
			d.SummaryText = ""
			d.LockScreenPreview = ""
			d.SourceVersions = nil
			e.digests[id] = d
			dirty = true
		}
	}

	if len(forgottenKeys) > 0 {
		for id, n := range e.notifications {
			if sourceVersionMapOverlaps(n.SourceVersions, forgottenKeys) {
				if n.Status != "delivered" && n.Status != "invalidated" {
					t := now
					n.Status = "invalidated"
					n.InvalidatedAt = &t
				}
				n.Title = ""
				n.Body = ""
				n.LockScreenPreview = ""
				n.SourceVersions = nil
				e.notifications[id] = n
				dirty = true
			}
		}
		for id, dr := range e.drafts {
			if sourceVersionMapOverlaps(dr.SourceVersions, forgottenKeys) {
				if dr.Status == DraftStatusHeld {
					t := now
					dr.Status = DraftStatusInvalidated
					dr.InvalidatedAt = &t
				}
				dr.Recipient = ""
				dr.Body = ""
				dr.Subject = ""
				dr.SourceVersions = nil
				dr.UpdatedAt = now
				e.drafts[id] = dr
				dirty = true
			}
		}
		for id, tk := range e.tasks {
			if sourceVersionMapOverlaps(tk.SourceVersions, forgottenKeys) {
				if tk.Status == "open" {
					tk.Status = "withdrawn"
				}
				tk.Title = ""
				tk.PreparedNote = ""
				tk.Due = nil
				tk.SourceVersions = nil
				tk.UpdatedAt = now
				e.tasks[id] = tk
				dirty = true
			}
		}
		for id, sg := range e.suggestions {
			wsSources := forgottenSourcesByWS[sg.Workspace]
			if sourceVersionMapOverlaps(sg.SourceVersions, forgottenKeys) || citationsOverlapSources(sg.Citations, wsSources) {
				sg.Status = "invalidated"
				sg.Title = ""
				sg.RoutineKey = ""
				sg.Citations = nil
				sg.SourceVersions = nil
				sg.Occurrences = 0
				sg.UpdatedAt = now
				e.suggestions[id] = sg
				dirty = true
			}
		}
		for mk, rt := range e.routines {
			wsSources := forgottenSourcesByWS[rt.Workspace]
			if len(rt.Occurrences) > 0 {
				surviving := make([]routineOccurrence, 0, len(rt.Occurrences))
				dropped := false
				for _, occ := range rt.Occurrences {
					_, srcForgotten := wsSources[occ.Source]
					if srcForgotten || sourceVersionMapOverlaps(occ.SourceVersions, forgottenKeys) {
						dropped = true
						continue
					}
					surviving = append(surviving, occ)
				}
				if dropped {
					if len(surviving) == 0 {
						delete(e.routines, mk)
					} else {
						rebuildRoutineFromOccurrences(&rt, surviving, now)
						e.routines[mk] = cloneRoutine(rt)
					}
					dirty = true
				}
				continue
			}
			// Legacy routine tracker without per-occurrence tracking: delete completely on overlap.
			if sourceVersionMapOverlaps(rt.SourceVersions, forgottenKeys) || citationsOverlapSources(rt.Citations, wsSources) {
				delete(e.routines, mk)
				dirty = true
			}
		}
	}

	if dirty {
		if err := e.persistLocked(); err != nil {
			e.restoreLocked(snap)
		}
	}
}

func citationsOverlapSources(citations []string, sources map[string]struct{}) bool {
	if len(citations) == 0 || len(sources) == 0 {
		return false
	}
	for _, c := range citations {
		if _, ok := sources[c]; ok {
			return true
		}
	}
	return false
}

func rebuildRoutineFromOccurrences(rt *routineTracker, occs []routineOccurrence, now time.Time) {
	rt.Occurrences = make([]routineOccurrence, 0, len(occs))
	rt.EventIDs = nil
	rt.Citations = nil
	rt.SourceVersions = nil
	rt.Label = ""
	for _, occ := range occs {
		cp := routineOccurrence{
			EventID:        occ.EventID,
			Source:         occ.Source,
			Label:          occ.Label,
			SourceVersions: cloneSourceVersionMap(occ.SourceVersions),
		}
		rt.Occurrences = append(rt.Occurrences, cp)
		if cp.EventID != "" && !slices.Contains(rt.EventIDs, cp.EventID) {
			rt.EventIDs = append(rt.EventIDs, cp.EventID)
		}
		if cp.Source != "" && !slices.Contains(rt.Citations, cp.Source) {
			rt.Citations = append(rt.Citations, cp.Source)
		}
		if len(cp.SourceVersions) > 0 {
			rt.SourceVersions = mergeSourceVersionMaps(rt.SourceVersions, cp.SourceVersions)
		}
		if cp.Label != "" {
			rt.Label = cp.Label
		}
	}
	if rt.Label == "" {
		rt.Label = rt.RoutineKey
	}
	rt.Count = len(rt.Occurrences)
	rt.UpdatedAt = now
}

func (e *InitiativeEngine) prepareDigestLocked(workspace, kind, scheduleID, windowKey string, now time.Time) (ProactiveDigest, error) {
	id, err := memoryID()
	if err != nil {
		return ProactiveDigest{}, err
	}
	d, err := e.buildDigestStructLocked(id, workspace, kind, scheduleID, windowKey, now)
	if err != nil {
		return ProactiveDigest{}, err
	}
	e.digests[id] = cloneDigest(d)
	return d, nil
}

func (e *InitiativeEngine) buildDigestStructLocked(id, workspace, kind, scheduleID, windowKey string, now time.Time) (ProactiveDigest, error) {
	commitments := e.mem.ListCommitments(workspace, true)
	derived := e.mem.ListDerived(workspace, derivedKindSummary)

	items := make([]DigestItem, 0)
	sv := make(map[string]uint64)

	for _, c := range commitments {
		if len(items) >= initiativeMaxDigestItems {
			break
		}
		urg := Urgency(c.Urgency)
		if urg == "" {
			urg = UrgencyNormal
		}
		if urg == UrgencyBackground {
			// Background items remain searchable only, never pushed into proactive digest alerts.
			continue
		}
		cites := make([]string, 0, len(c.Evidence))
		for _, ev := range c.Evidence {
			if !ev.Superseded && ev.Source != "" {
				cites = append(cites, ev.Source)
			}
		}
		detail := fmt.Sprintf("status=%s actor=%s", c.Status, c.Actor)
		if c.Due != nil {
			detail += " due=" + c.Due.UTC().Format(time.RFC3339)
		}
		if c.Ambiguous {
			detail += " [ambiguous: " + c.AmbiguityReason + "]"
		}
		items = append(items, DigestItem{
			Kind:           "commitment",
			RefID:          c.ID,
			ChangeSeq:      c.ChangeSeq,
			Revision:       c.Revision,
			Title:          c.Title,
			Detail:         detail,
			Due:            cloneTimePtr(c.Due),
			Urgency:        urg,
			Ambiguous:      c.Ambiguous,
			Citations:      cites,
			SourceVersions: cloneSourceVersionMap(c.SourceVersions),
		})
		sv = mergeSourceVersionMaps(sv, c.SourceVersions)
	}

	for _, d := range derived {
		if len(items) >= initiativeMaxDigestItems {
			break
		}
		title := d.Title
		if title == "" {
			title = "Workspace summary"
		}
		items = append(items, DigestItem{
			Kind:           "summary",
			RefID:          d.ID,
			Revision:       d.Revision,
			Title:          title,
			Detail:         d.Text,
			Urgency:        UrgencyNormal,
			SourceVersions: cloneSourceVersionMap(d.SourceVersions),
		})
		sv = mergeSourceVersionMaps(sv, d.SourceVersions)
	}

	for _, sg := range e.suggestions {
		if len(items) >= initiativeMaxDigestItems {
			break
		}
		if sg.Workspace != workspace || sg.Status != "suggested" {
			continue
		}
		if len(sg.SourceVersions) > 0 && e.mem.CheckSourceVersions(sg.SourceVersions) != nil {
			continue
		}
		items = append(items, DigestItem{
			Kind:           "routine_suggestion",
			RefID:          sg.ID,
			Title:          sg.Title,
			Detail:         fmt.Sprintf("observed %d times; automation suggested for owner approval", sg.Occurrences),
			Urgency:        UrgencyNormal,
			Citations:      slices.Clone(sg.Citations),
			SourceVersions: cloneSourceVersionMap(sg.SourceVersions),
		})
		sv = mergeSourceVersionMaps(sv, sg.SourceVersions)
	}

	status := DigestPrepared
	summaryText := ""
	if len(items) == 0 {
		status = DigestSkipped
	} else {
		var b strings.Builder
		fmt.Fprintf(&b, "%s (%s): %d item(s)\n", kind, workspace, len(items))
		for _, it := range items {
			fmt.Fprintf(&b, "- [%s|%s] %s — %s", it.Kind, it.Urgency, it.Title, it.Detail)
			if len(it.Citations) > 0 {
				fmt.Fprintf(&b, " (sources: %s)", strings.Join(it.Citations, ", "))
			}
			b.WriteByte('\n')
		}
		summaryText = coordTruncateUTF8(strings.TrimSpace(b.String()), initiativeDigestSummaryMax)
	}

	dedupeKey := ""
	if scheduleID != "" && windowKey != "" {
		dedupeKey = fmt.Sprintf("digest:%s:%s:%s", workspace, scheduleID, windowKey)
	}

	d := ProactiveDigest{
		ID:             id,
		Workspace:      workspace,
		Kind:           kind,
		ScheduleID:     scheduleID,
		WindowKey:      windowKey,
		DedupeKey:      dedupeKey,
		Status:         status,
		Items:          items,
		SummaryText:    summaryText,
		SourceVersions: cloneSourceVersionMap(sv),
		PreparedAt:     now,
	}
	d.LockScreenPreview = formatDigestLockScreenPreview(d, e.attention.LockScreenShowPrivate)
	return d, nil
}

func (e *InitiativeEngine) verifyDigestFreshLocked(d ProactiveDigest) error {
	if len(d.Items) == 0 {
		return ErrDigestEmpty
	}
	if len(d.SourceVersions) > 0 {
		if err := e.mem.CheckSourceVersions(d.SourceVersions); err != nil {
			return err
		}
	}
	for _, it := range d.Items {
		if len(it.SourceVersions) > 0 {
			if err := e.mem.CheckSourceVersions(it.SourceVersions); err != nil {
				return err
			}
		}
		switch it.Kind {
		case "commitment":
			c, ok := e.mem.GetCommitment(it.RefID)
			if !ok || (c.Status != CommitmentProposed && c.Status != CommitmentConfirmed) {
				return fmt.Errorf("commitment %s is no longer active", it.RefID)
			}
			if it.ChangeSeq > 0 && c.ChangeSeq != it.ChangeSeq {
				return fmt.Errorf("commitment %s changed since digest preparation", it.RefID)
			}
			if !c.OwnerConfirmed && len(c.SourceVersions) == 0 {
				return fmt.Errorf("commitment %s has no remaining evidence", it.RefID)
			}
			if len(c.SourceVersions) > 0 {
				if err := e.mem.CheckSourceVersions(c.SourceVersions); err != nil {
					return err
				}
			}
		case "summary":
			found := false
			for _, cur := range e.mem.ListDerived(d.Workspace, "") {
				if cur.ID == it.RefID && (it.Revision == 0 || cur.Revision == it.Revision) {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("derived summary %s is no longer valid", it.RefID)
			}
		case "routine_suggestion":
			sg, ok := e.suggestions[it.RefID]
			if !ok || sg.Status != "suggested" {
				return fmt.Errorf("routine suggestion %s is no longer active", it.RefID)
			}
			if len(sg.SourceVersions) > 0 {
				if err := e.mem.CheckSourceVersions(sg.SourceVersions); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (e *InitiativeEngine) invalidateDigestRecordLocked(d *ProactiveDigest, reason string, now time.Time) {
	t := now.UTC()
	d.Status = DigestInvalidated
	d.InvalidatedAt = &t
	d.InvalidReason = reason
	d.Items = []DigestItem{}
	d.SummaryText = ""
	d.LockScreenPreview = ""
	d.SourceVersions = nil
}

func (e *InitiativeEngine) emitNotificationLocked(workspace, dedupeKey, commitmentID string, changeSeq uint64, urgency Urgency, title, body string, sv map[string]uint64, now time.Time) (InitiativeNotification, bool) {
	if existingID, dup := e.notifyKeys[dedupeKey]; dup {
		if existing, ok := e.notifications[existingID]; ok {
			return cloneNotification(existing), true
		}
	}
	route := routeForUrgency(urgency, e.attention, now)
	status := "digest_pending"
	var deliveredAt *time.Time
	switch route {
	case RouteInterrupt, RouteDeliverNow:
		status = "delivered"
		t := now
		deliveredAt = &t
	case RouteWaitAvailable:
		status = "queued"
	case RouteDigest:
		status = "digest_pending"
	case RouteSearchableOnly:
		status = "searchable"
	}

	id, err := memoryID()
	if err != nil {
		id = fmt.Sprintf("n-%d", now.UnixNano())
	}
	n := InitiativeNotification{
		ID:                id,
		Workspace:         workspace,
		DedupeKey:         dedupeKey,
		CommitmentID:      commitmentID,
		ChangeSeq:         changeSeq,
		Urgency:           urgency,
		Route:             route,
		Status:            status,
		Title:             title,
		Body:              body,
		LockScreenPreview: formatAlertLockScreenPreview(urgency, title, e.attention.LockScreenShowPrivate),
		SourceVersions:    cloneSourceVersionMap(sv),
		CreatedAt:         now,
		DeliveredAt:       deliveredAt,
	}
	e.notifications[id] = cloneNotification(n)
	e.notifyKeys[dedupeKey] = id
	return n, false
}

func (e *InitiativeEngine) upsertReversibleTaskLocked(workspace string, c Commitment, researchNote string, now time.Time) ReversibleTask {
	for id, tk := range e.tasks {
		if tk.Workspace == workspace && tk.CommitmentID == c.ID && tk.Status == "open" {
			tk.Title = c.Title
			tk.Due = cloneTimePtr(c.Due)
			if strings.TrimSpace(researchNote) != "" {
				tk.PreparedNote = strings.TrimSpace(researchNote)
			}
			tk.SourceVersions = cloneSourceVersionMap(c.SourceVersions)
			tk.UpdatedAt = now
			e.tasks[id] = cloneTask(tk)
			return tk
		}
	}
	id, err := memoryID()
	if err != nil {
		id = fmt.Sprintf("t-%d", now.UnixNano())
	}
	tk := ReversibleTask{
		ID:             id,
		Workspace:      workspace,
		CommitmentID:   c.ID,
		Title:          c.Title,
		PreparedNote:   strings.TrimSpace(researchNote),
		Due:            cloneTimePtr(c.Due),
		Status:         "open",
		Reversible:     true,
		SourceVersions: cloneSourceVersionMap(c.SourceVersions),
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	e.tasks[id] = cloneTask(tk)
	return tk
}

func (e *InitiativeEngine) createHeldDraftLocked(workspace, commitmentID, recipient, subject, body string, sv map[string]uint64, now time.Time) InitiativeDraft {
	id, err := memoryID()
	if err != nil {
		id = fmt.Sprintf("dr-%d", now.UnixNano())
	}
	dr := InitiativeDraft{
		ID:             id,
		Workspace:      workspace,
		CommitmentID:   commitmentID,
		Recipient:      strings.TrimSpace(recipient),
		Subject:        strings.TrimSpace(subject),
		Body:           strings.TrimSpace(body),
		Status:         DraftStatusHeld,
		SourceVersions: cloneSourceVersionMap(sv),
		Revision:       1,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	e.drafts[id] = cloneDraft(dr)
	return dr
}

func (e *InitiativeEngine) recordRoutineLocked(workspace, routineKey, label, eventID, source string, sv map[string]uint64, now time.Time) (AutomationSuggestion, bool) {
	mk := routineMapKey(workspace, routineKey)
	rt, existed := e.routines[mk]
	if existed {
		// Prune any routine occurrences whose backing sources were tombstoned/forgotten
		// (guards against simulated missed invalidation or restart replay).
		if len(rt.Occurrences) > 0 {
			fresh := make([]routineOccurrence, 0, len(rt.Occurrences))
			for _, occ := range rt.Occurrences {
				if len(occ.SourceVersions) > 0 && e.mem.CheckSourceVersions(occ.SourceVersions) != nil {
					continue
				}
				if occ.Source != "" && e.mem.IsSourceTombstoned(workspace, occ.Source) {
					continue
				}
				fresh = append(fresh, occ)
			}
			if len(fresh) != len(rt.Occurrences) {
				if len(fresh) == 0 {
					rt = routineTracker{}
				} else {
					rebuildRoutineFromOccurrences(&rt, fresh, now)
				}
			}
		} else if len(rt.SourceVersions) > 0 && e.mem.CheckSourceVersions(rt.SourceVersions) != nil {
			rt = routineTracker{}
		}
	}
	rt.Workspace = workspace
	rt.RoutineKey = routineKey
	if eventID != "" && slices.Contains(rt.EventIDs, eventID) {
		return AutomationSuggestion{}, false
	}
	occ := routineOccurrence{
		EventID:        eventID,
		Source:         source,
		Label:          label,
		SourceVersions: cloneSourceVersionMap(sv),
	}
	if len(rt.Occurrences) == 0 && rt.Count > 0 {
		// Upgrade legacy tracker count if preserved without stale sources.
		rt.Occurrences = append(rt.Occurrences, occ)
		if label != "" {
			rt.Label = label
		}
		if eventID != "" {
			rt.EventIDs = append(rt.EventIDs, eventID)
		}
		if source != "" && !slices.Contains(rt.Citations, source) {
			rt.Citations = append(rt.Citations, source)
		}
		rt.SourceVersions = mergeSourceVersionMaps(rt.SourceVersions, sv)
		rt.Count++
		rt.UpdatedAt = now
	} else {
		occs := append(rt.Occurrences, occ)
		rebuildRoutineFromOccurrences(&rt, occs, now)
	}
	e.routines[mk] = cloneRoutine(rt)

	if rt.Count < e.routineThreshold {
		return AutomationSuggestion{}, false
	}

	for id, sg := range e.suggestions {
		if sg.Workspace == workspace && sg.RoutineKey == routineKey && sg.Status == "suggested" {
			sg.Occurrences = rt.Count
			sg.Citations = slices.Clone(rt.Citations)
			sg.SourceVersions = cloneSourceVersionMap(rt.SourceVersions)
			sg.UpdatedAt = now
			e.suggestions[id] = cloneSuggestion(sg)
			return sg, true
		}
	}

	id, err := memoryID()
	if err != nil {
		id = fmt.Sprintf("sg-%d", now.UnixNano())
	}
	sg := AutomationSuggestion{
		ID:             id,
		Workspace:      workspace,
		RoutineKey:     routineKey,
		Title:          fmt.Sprintf("Automate repeated routine: %s", rt.Label),
		Occurrences:    rt.Count,
		Status:         "suggested",
		Citations:      slices.Clone(rt.Citations),
		SourceVersions: cloneSourceVersionMap(rt.SourceVersions),
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	e.suggestions[id] = cloneSuggestion(sg)
	return sg, true
}

func notificationDedupeKey(commitmentID string, changeSeq uint64, urgency Urgency) string {
	return fmt.Sprintf("notif:%s:c%d:%s", commitmentID, changeSeq, urgency)
}

func routeForUrgency(urgency Urgency, att AttentionState, now time.Time) NotificationRoute {
	switch urgency {
	case UrgencyCritical:
		return RouteInterrupt
	case UrgencyImportant:
		if att.FocusMode || !att.Available || inQuietHours(att, now) {
			return RouteWaitAvailable
		}
		return RouteDeliverNow
	case UrgencyBackground:
		return RouteSearchableOnly
	default:
		return RouteDigest
	}
}

func inQuietHours(att AttentionState, now time.Time) bool {
	if !att.QuietHoursEnabled {
		return false
	}
	loc := time.UTC
	if att.Timezone != "" {
		if parsed, err := time.LoadLocation(att.Timezone); err == nil {
			loc = parsed
		}
	}
	h := now.In(loc).Hour()
	start, end := att.QuietStartHour, att.QuietEndHour
	if start == end {
		return false
	}
	if start < end {
		return h >= start && h < end
	}
	return h >= start || h < end
}

func formatAlertLockScreenPreview(urgency Urgency, privateTitle string, showPrivate bool) string {
	if showPrivate && strings.TrimSpace(privateTitle) != "" {
		return coordTruncateUTF8(strings.TrimSpace(privateTitle), 120)
	}
	switch urgency {
	case UrgencyCritical:
		return "Critical alert — open console to view"
	case UrgencyImportant:
		return "Important update — open console to view"
	case UrgencyBackground:
		return "Background update recorded"
	default:
		return "Update added to your digest"
	}
}

func formatDigestLockScreenPreview(d ProactiveDigest, showPrivate bool) string {
	if len(d.Items) == 0 {
		return ""
	}
	if showPrivate && strings.TrimSpace(d.SummaryText) != "" {
		return coordTruncateUTF8(strings.TrimSpace(d.SummaryText), 140)
	}
	return fmt.Sprintf("Digest ready (%d item(s)) — open console to view", len(d.Items))
}

func formatCommitmentAlertBody(c Commitment) string {
	body := c.Title
	if c.Due != nil {
		body += " (due " + c.Due.UTC().Format(time.RFC3339) + ")"
	}
	if c.Ambiguous {
		body += " — ambiguous: " + c.AmbiguityReason
	}
	return body
}

type commitmentSignal struct {
	isCommitment    bool
	isCorrection    bool
	ambiguous       bool
	ambiguityReason string
	detectedDue     *time.Time
	urgency         Urgency
	confidence      float64
}

var (
	isoDateRegex    = regexp.MustCompile(`\b(20\d{2}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}Z)?)\b`)
	promiseKeywords = []string{"i will", "i'll", "promise", "commit", "submit", "deliver", "send by", "due", "deadline", "need this by", "follow up", "owe", "reschedule", "moved to", "pushed to", "updated deadline"}
	changeKeywords  = []string{"moved to", "changed to", "pushed to", "rescheduled", "updated deadline", "now due", "instead of", "correction", "deadline change", "new deadline"}
	vagueKeywords   = []string{"sometime", "next week", "tbd", "tentative", "maybe", "asap", "soon", "around then", "either "}
	routineKeywords = []string{"every week", "weekly", "every day", "daily", "every monday", "every friday", "recurring", "routine"}
)

func detectCommitmentSignal(evt InitiativeEvent) commitmentSignal {
	combined := strings.ToLower(evt.Subject + " " + evt.Text)
	sig := commitmentSignal{urgency: UrgencyNormal, confidence: 0.7}

	for _, kw := range promiseKeywords {
		if strings.Contains(combined, kw) {
			sig.isCommitment = true
			sig.confidence = 0.85
			break
		}
	}
	for _, kw := range changeKeywords {
		if strings.Contains(combined, kw) {
			sig.isCommitment = true
			sig.isCorrection = true
			sig.confidence = 0.9
			break
		}
	}

	matches := isoDateRegex.FindAllString(evt.Text, -1)
	uniqueDates := make([]time.Time, 0, len(matches))
	seen := make(map[string]struct{}, len(matches))
	for _, raw := range matches {
		if t, ok := parseFlexibleDate(raw); ok {
			key := t.UTC().Format("2006-01-02")
			if _, dup := seen[key]; !dup {
				seen[key] = struct{}{}
				uniqueDates = append(uniqueDates, t)
			}
		}
	}
	if len(uniqueDates) == 1 {
		t := uniqueDates[0]
		sig.detectedDue = &t
		sig.isCommitment = true
	} else if len(uniqueDates) > 1 && evt.Due == nil && !sig.isCorrection {
		t := uniqueDates[len(uniqueDates)-1]
		sig.detectedDue = &t
		sig.isCommitment = true
		sig.ambiguous = true
		sig.ambiguityReason = "multiple dates mentioned without clear precedence"
	} else if len(uniqueDates) > 1 && sig.isCorrection && evt.Due == nil {
		// e.g. "moved from 2026-12-25 to 2026-12-28" -> take the latest target date
		t := uniqueDates[len(uniqueDates)-1]
		sig.detectedDue = &t
	}

	for _, kw := range vagueKeywords {
		if strings.Contains(combined, kw) {
			sig.ambiguous = true
			if sig.ambiguityReason == "" {
				sig.ambiguityReason = fmt.Sprintf("vague or tentative timing phrasing (%q)", strings.TrimSpace(kw))
			}
			break
		}
	}

	if strings.Contains(combined, "urgent") || strings.Contains(combined, "critical") || strings.Contains(combined, "emergency") {
		sig.urgency = UrgencyCritical
	} else if sig.ambiguous || sig.isCorrection {
		sig.urgency = UrgencyImportant
	}
	return sig
}

func extractDateFromText(text string) (*time.Time, bool) {
	m := isoDateRegex.FindString(text)
	if m == "" {
		return nil, false
	}
	t, ok := parseFlexibleDate(m)
	if !ok {
		return nil, false
	}
	return &t, true
}

func parseFlexibleDate(raw string) (time.Time, bool) {
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC(), true
	}
	if t, err := time.Parse("2006-01-02", raw); err == nil {
		return time.Date(t.Year(), t.Month(), t.Day(), 17, 0, 0, 0, time.UTC), true
	}
	return time.Time{}, false
}

func sameCalendarDay(a, b time.Time) bool {
	au, bu := a.UTC(), b.UTC()
	return au.Year() == bu.Year() && au.Month() == bu.Month() && au.Day() == bu.Day()
}

func containsNegationConflict(assumption, evidence string) bool {
	la, le := strings.ToLower(assumption), strings.ToLower(evidence)
	aNeg := strings.Contains(la, "not ") || strings.Contains(la, "no ") || strings.Contains(la, "cancel") || strings.Contains(la, "never")
	eNeg := strings.Contains(le, "not ") || strings.Contains(le, "no ") || strings.Contains(le, "cancel") || strings.Contains(le, "never")
	return aNeg != eNeg
}

func deriveInitiativeCommitmentKey(workspace, actor, subject, text string) string {
	base := cleanSubjectPrefix(subject)
	if base == "" {
		base = isoDateRegex.ReplaceAllString(text, "")
	}
	return commitmentDefaultDedupeKey(workspace, actor, base)
}

func deriveInitiativeCommitmentTitle(subject, text string) string {
	base := cleanSubjectPrefix(subject)
	if base != "" {
		return base
	}
	return coordTruncateUTF8(strings.TrimSpace(text), 120)
}

func cleanSubjectPrefix(subject string) string {
	s := strings.TrimSpace(subject)
	for {
		lower := strings.ToLower(s)
		trimmed := s
		for _, pfx := range []string{"re:", "fwd:", "fw:", "update:", "correction:"} {
			if strings.HasPrefix(lower, pfx) {
				trimmed = strings.TrimSpace(s[len(pfx):])
				break
			}
		}
		if trimmed == s {
			break
		}
		s = trimmed
	}
	return s
}

func detectRoutinePattern(subject, text string) string {
	combined := strings.ToLower(subject + " " + text)
	for _, kw := range routineKeywords {
		if strings.Contains(combined, kw) {
			label := cleanSubjectPrefix(subject)
			if label == "" {
				label = text
			}
			toks := memoryTokenize(label)
			if len(toks) > 4 {
				toks = toks[:4]
			}
			if len(toks) > 0 {
				return strings.Join(toks, "-")
			}
		}
	}
	return ""
}

func deriveRoutineLabel(routineKey, subject, text string) string {
	if s := cleanSubjectPrefix(subject); s != "" {
		return s
	}
	if strings.TrimSpace(routineKey) != "" {
		return strings.ReplaceAll(routineKey, "-", " ")
	}
	return coordTruncateUTF8(strings.TrimSpace(text), 64)
}

func routineMapKey(workspace, routineKey string) string {
	return strings.ToLower(strings.TrimSpace(workspace)) + "|" + strings.ToLower(strings.TrimSpace(routineKey))
}

func scheduleDueAt(s InitiativeSchedule, now time.Time) (string, bool) {
	switch s.Kind {
	case ScheduleKindFixed:
		loc := time.UTC
		if s.Timezone != "" {
			if parsed, err := time.LoadLocation(s.Timezone); err == nil {
				loc = parsed
			}
		}
		localNow := now.In(loc)
		target := time.Date(localNow.Year(), localNow.Month(), localNow.Day(), s.Hour, s.Minute, 0, 0, loc)
		if localNow.Before(target) {
			return "", false
		}
		wk := fmt.Sprintf("%s@%02d:%02d", target.Format("2006-01-02"), s.Hour, s.Minute)
		if s.LastWindowKey == wk {
			return "", false
		}
		return wk, true
	case ScheduleKindPeriodic:
		if s.NextRunAt != nil && now.Before(*s.NextRunAt) {
			return "", false
		}
		bucket := now.Unix() / int64(s.IntervalSeconds)
		wk := fmt.Sprintf("p-%d", bucket)
		if s.LastWindowKey == wk {
			return "", false
		}
		return wk, true
	default:
		return "", false
	}
}

func scheduleNextAt(s InitiativeSchedule, now time.Time) (time.Time, bool) {
	switch s.Kind {
	case ScheduleKindFixed:
		loc := time.UTC
		if s.Timezone != "" {
			if parsed, err := time.LoadLocation(s.Timezone); err == nil {
				loc = parsed
			}
		}
		localNow := now.In(loc)
		target := time.Date(localNow.Year(), localNow.Month(), localNow.Day(), s.Hour, s.Minute, 0, 0, loc)
		wk := fmt.Sprintf("%s@%02d:%02d", target.Format("2006-01-02"), s.Hour, s.Minute)
		if !localNow.Before(target) && s.LastWindowKey == wk {
			target = target.AddDate(0, 0, 1)
		}
		return target.UTC(), true
	case ScheduleKindPeriodic:
		if s.NextRunAt != nil {
			return s.NextRunAt.UTC(), true
		}
		return now.UTC(), true
	default:
		return time.Time{}, false
	}
}

func sourceVersionMapOverlaps(sv map[string]uint64, keys map[string]struct{}) bool {
	for k := range sv {
		if _, ok := keys[k]; ok {
			return true
		}
	}
	return false
}

func (e *InitiativeEngine) snapshotLocked() initiativeSnapshotState {
	schedules := make(map[string]InitiativeSchedule, len(e.schedules))
	for k, v := range e.schedules {
		schedules[k] = cloneSchedule(v)
	}
	digests := make(map[string]ProactiveDigest, len(e.digests))
	for k, v := range e.digests {
		digests[k] = cloneDigest(v)
	}
	notifications := make(map[string]InitiativeNotification, len(e.notifications))
	for k, v := range e.notifications {
		notifications[k] = cloneNotification(v)
	}
	drafts := make(map[string]InitiativeDraft, len(e.drafts))
	for k, v := range e.drafts {
		drafts[k] = cloneDraft(v)
	}
	tasks := make(map[string]ReversibleTask, len(e.tasks))
	for k, v := range e.tasks {
		tasks[k] = cloneTask(v)
	}
	suggestions := make(map[string]AutomationSuggestion, len(e.suggestions))
	for k, v := range e.suggestions {
		suggestions[k] = cloneSuggestion(v)
	}
	routines := make(map[string]routineTracker, len(e.routines))
	for k, v := range e.routines {
		routines[k] = cloneRoutine(v)
	}
	return initiativeSnapshotState{
		attention:      e.attention,
		schedules:      schedules,
		digests:        digests,
		notifications:  notifications,
		drafts:         drafts,
		tasks:          tasks,
		suggestions:    suggestions,
		routines:       routines,
		ingestedEvents: maps.Clone(e.ingestedEvents),
		deliveredKeys:  maps.Clone(e.deliveredKeys),
		notifyKeys:     maps.Clone(e.notifyKeys),
	}
}

func (e *InitiativeEngine) restoreLocked(snap initiativeSnapshotState) {
	e.attention = snap.attention
	e.schedules = snap.schedules
	e.digests = snap.digests
	e.notifications = snap.notifications
	e.drafts = snap.drafts
	e.tasks = snap.tasks
	e.suggestions = snap.suggestions
	e.routines = snap.routines
	e.ingestedEvents = snap.ingestedEvents
	e.deliveredKeys = snap.deliveredKeys
	e.notifyKeys = snap.notifyKeys
}

func (e *InitiativeEngine) persistLocked() error {
	schedules := make([]InitiativeSchedule, 0, len(e.schedules))
	for _, s := range e.schedules {
		schedules = append(schedules, s)
	}
	sort.Slice(schedules, func(i, j int) bool { return schedules[i].ID < schedules[j].ID })

	digests := make([]ProactiveDigest, 0, len(e.digests))
	for _, d := range e.digests {
		digests = append(digests, d)
	}
	sort.Slice(digests, func(i, j int) bool { return digests[i].ID < digests[j].ID })

	notifications := make([]InitiativeNotification, 0, len(e.notifications))
	for _, n := range e.notifications {
		notifications = append(notifications, n)
	}
	sort.Slice(notifications, func(i, j int) bool { return notifications[i].ID < notifications[j].ID })

	drafts := make([]InitiativeDraft, 0, len(e.drafts))
	for _, dr := range e.drafts {
		drafts = append(drafts, dr)
	}
	sort.Slice(drafts, func(i, j int) bool { return drafts[i].ID < drafts[j].ID })

	tasks := make([]ReversibleTask, 0, len(e.tasks))
	for _, tk := range e.tasks {
		tasks = append(tasks, tk)
	}
	sort.Slice(tasks, func(i, j int) bool { return tasks[i].ID < tasks[j].ID })

	suggestions := make([]AutomationSuggestion, 0, len(e.suggestions))
	for _, sg := range e.suggestions {
		suggestions = append(suggestions, sg)
	}
	sort.Slice(suggestions, func(i, j int) bool { return suggestions[i].ID < suggestions[j].ID })

	routines := make([]routineTracker, 0, len(e.routines))
	for _, rt := range e.routines {
		routines = append(routines, rt)
	}
	sort.Slice(routines, func(i, j int) bool {
		return routineMapKey(routines[i].Workspace, routines[i].RoutineKey) < routineMapKey(routines[j].Workspace, routines[j].RoutineKey)
	})

	events := make([]ingestedEventRecord, 0, len(e.ingestedEvents))
	for _, ev := range e.ingestedEvents {
		events = append(events, ev)
	}
	sort.Slice(events, func(i, j int) bool { return events[i].EventKey < events[j].EventKey })

	disk := initiativeDisk{
		Version:        1,
		Attention:      e.attention,
		Schedules:      schedules,
		Digests:        digests,
		Notifications:  notifications,
		Drafts:         drafts,
		Tasks:          tasks,
		Suggestions:    suggestions,
		Routines:       routines,
		IngestedEvents: events,
		DeliveredKeys:  e.deliveredKeys,
		NotifyKeys:     e.notifyKeys,
	}
	b, err := json.Marshal(disk)
	if err != nil {
		return err
	}
	if len(b)+1 > initiativeFileLimit {
		return errors.New("initiative storage limit reached")
	}
	return memoryWriteFileAtomic(e.path, append(b, '\n'), ".initiative-*.tmp")
}

func cloneSchedule(s InitiativeSchedule) InitiativeSchedule {
	out := s
	out.LastRunAt = cloneTimePtr(s.LastRunAt)
	out.NextRunAt = cloneTimePtr(s.NextRunAt)
	return out
}

func cloneDigest(d ProactiveDigest) ProactiveDigest {
	out := d
	out.DeliveredAt = cloneTimePtr(d.DeliveredAt)
	out.InvalidatedAt = cloneTimePtr(d.InvalidatedAt)
	out.SourceVersions = cloneSourceVersionMap(d.SourceVersions)
	if d.Items != nil {
		out.Items = make([]DigestItem, len(d.Items))
		for i, it := range d.Items {
			out.Items[i] = it
			out.Items[i].Due = cloneTimePtr(it.Due)
			out.Items[i].Citations = slices.Clone(it.Citations)
			out.Items[i].SourceVersions = cloneSourceVersionMap(it.SourceVersions)
		}
	} else {
		out.Items = []DigestItem{}
	}
	return out
}

func cloneNotification(n InitiativeNotification) InitiativeNotification {
	out := n
	out.DeliveredAt = cloneTimePtr(n.DeliveredAt)
	out.InvalidatedAt = cloneTimePtr(n.InvalidatedAt)
	out.SourceVersions = cloneSourceVersionMap(n.SourceVersions)
	return out
}

func cloneDraft(dr InitiativeDraft) InitiativeDraft {
	out := dr
	out.SentAt = cloneTimePtr(dr.SentAt)
	out.InvalidatedAt = cloneTimePtr(dr.InvalidatedAt)
	out.SourceVersions = cloneSourceVersionMap(dr.SourceVersions)
	return out
}

func cloneTask(tk ReversibleTask) ReversibleTask {
	out := tk
	out.Due = cloneTimePtr(tk.Due)
	out.RevertedAt = cloneTimePtr(tk.RevertedAt)
	out.SourceVersions = cloneSourceVersionMap(tk.SourceVersions)
	return out
}

func cloneSuggestion(sg AutomationSuggestion) AutomationSuggestion {
	out := sg
	out.Citations = slices.Clone(sg.Citations)
	out.SourceVersions = cloneSourceVersionMap(sg.SourceVersions)
	return out
}

func cloneRoutine(rt routineTracker) routineTracker {
	out := rt
	out.EventIDs = slices.Clone(rt.EventIDs)
	out.Citations = slices.Clone(rt.Citations)
	out.SourceVersions = cloneSourceVersionMap(rt.SourceVersions)
	if len(rt.Occurrences) > 0 {
		out.Occurrences = make([]routineOccurrence, len(rt.Occurrences))
		for i, occ := range rt.Occurrences {
			out.Occurrences[i] = routineOccurrence{
				EventID:        occ.EventID,
				Source:         occ.Source,
				Label:          occ.Label,
				SourceVersions: cloneSourceVersionMap(occ.SourceVersions),
			}
		}
	}
	return out
}

// Handler exposes the initiative HTTP API (supporting both /api/initiative/... and /api/memory/initiative/...).
func (e *InitiativeEngine) Handler() http.Handler {
	return http.HandlerFunc(e.ServeHTTP)
}

func (e *InitiativeEngine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	var rest string
	switch {
	case strings.HasPrefix(p, "/api/memory/initiative/"):
		rest = strings.Trim(strings.TrimPrefix(p, "/api/memory/initiative/"), "/")
	case p == "/api/memory/initiative":
		rest = ""
	case strings.HasPrefix(p, "/api/initiative/"):
		rest = strings.Trim(strings.TrimPrefix(p, "/api/initiative/"), "/")
	case p == "/api/initiative":
		rest = ""
	default:
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if rest == "" {
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	parts := strings.Split(rest, "/")
	switch parts[0] {
	case "events":
		e.handleEventsHTTP(w, r, parts[1:])
	case "attention":
		e.handleAttentionHTTP(w, r, parts[1:])
	case "schedules":
		e.handleSchedulesHTTP(w, r, parts[1:])
	case "digests":
		e.handleDigestsHTTP(w, r, parts[1:])
	case "notifications":
		e.handleNotificationsHTTP(w, r, parts[1:])
	case "drafts":
		e.handleDraftsHTTP(w, r, parts[1:])
	case "tasks":
		e.handleTasksHTTP(w, r, parts[1:])
	case "suggestions":
		e.handleSuggestionsHTTP(w, r, parts[1:])
	case "challenge":
		e.handleChallengeHTTP(w, r, parts[1:])
	case "tick":
		e.handleTickHTTP(w, r, parts[1:])
	default:
		coordWriteJSONError(w, http.StatusNotFound, "not found")
	}
}

func (e *InitiativeEngine) writeInitiativeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrDraftSenderNotConfigured):
		coordWriteJSONError(w, http.StatusNotImplemented, err.Error())
	case errors.Is(err, ErrInitiativeNotFound), errors.Is(err, ErrMemoryNotFound):
		coordWriteJSONError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrStaleSource), errors.Is(err, ErrMemoryConflict), errors.Is(err, policy.ErrStale), errors.Is(err, policy.ErrRevoked):
		coordWriteJSONError(w, http.StatusConflict, err.Error())
	case errors.Is(err, ErrDigestSuppressed), errors.Is(err, ErrDigestEmpty):
		coordWriteJSONError(w, http.StatusPreconditionFailed, err.Error())
	case errors.Is(err, policy.ErrDenied), errors.Is(err, policy.ErrApprovalRequired):
		coordWriteJSONError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrInitiativeInvalid), errors.Is(err, ErrMemoryInvalid):
		coordWriteJSONError(w, http.StatusBadRequest, err.Error())
	default:
		coordWriteJSONError(w, http.StatusInternalServerError, "initiative operation failed")
	}
}

func (e *InitiativeEngine) handleEventsHTTP(w http.ResponseWriter, r *http.Request, sub []string) {
	if len(sub) != 0 {
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		EventID          string  `json:"event_id"`
		Workspace        string  `json:"workspace"`
		Source           string  `json:"source"`
		SourceType       string  `json:"source_type"`
		Actor            string  `json:"actor"`
		Subject          string  `json:"subject"`
		Text             string  `json:"text"`
		Scope            string  `json:"scope"`
		Trust            string  `json:"trust"`
		ObservedAt       *string `json:"observed_at"`
		Due              *string `json:"due"`
		Urgency          Urgency `json:"urgency"`
		CommitmentKey    string  `json:"commitment_key"`
		SupersedesSource string  `json:"supersedes_source"`
		RoutineKey       string  `json:"routine_key"`
		DraftReply       string  `json:"draft_reply"`
		Recipient        string  `json:"recipient"`
		ResearchNote     string  `json:"research_note"`
	}
	if err := coordDecodeJSONBody(w, r, memoryMaxBody, &req); err != nil {
		coordWriteDecodeError(w, err)
		return
	}
	due, err := memoryDue(req.Due)
	if err != nil {
		coordWriteJSONError(w, http.StatusBadRequest, "due must be RFC3339")
		return
	}
	obsAt, err := memoryDue(req.ObservedAt)
	if err != nil {
		coordWriteJSONError(w, http.StatusBadRequest, "observed_at must be RFC3339")
		return
	}
	res, err := e.IngestEvent(InitiativeEvent{
		EventID:          req.EventID,
		Workspace:        req.Workspace,
		Source:           req.Source,
		SourceType:       req.SourceType,
		Actor:            req.Actor,
		Subject:          req.Subject,
		Text:             req.Text,
		Scope:            req.Scope,
		Trust:            req.Trust,
		ObservedAt:       obsAt,
		Due:              due,
		Urgency:          req.Urgency,
		CommitmentKey:    req.CommitmentKey,
		SupersedesSource: req.SupersedesSource,
		RoutineKey:       req.RoutineKey,
		DraftReply:       req.DraftReply,
		Recipient:        req.Recipient,
		ResearchNote:     req.ResearchNote,
	})
	if err != nil {
		e.writeInitiativeError(w, err)
		return
	}
	status := http.StatusCreated
	if res.Deduplicated {
		status = http.StatusOK
	}
	coordWriteJSON(w, status, res)
}

func (e *InitiativeEngine) handleAttentionHTTP(w http.ResponseWriter, r *http.Request, sub []string) {
	if len(sub) != 0 {
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		coordWriteJSON(w, http.StatusOK, e.Attention())
	case http.MethodPost:
		var req AttentionState
		if err := coordDecodeJSONBody(w, r, memoryMaxBody, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		if err := e.SetAttention(req); err != nil {
			e.writeInitiativeError(w, err)
			return
		}
		coordWriteJSON(w, http.StatusOK, e.Attention())
	default:
		w.Header().Set("Allow", "GET, POST")
		coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (e *InitiativeEngine) handleSchedulesHTTP(w http.ResponseWriter, r *http.Request, sub []string) {
	if len(sub) != 0 {
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		coordWriteJSON(w, http.StatusOK, e.ListSchedules(r.URL.Query().Get("workspace")))
	case http.MethodPost:
		var req InitiativeSchedule
		if err := coordDecodeJSONBody(w, r, memoryMaxBody, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		s, err := e.UpsertSchedule(req)
		if err != nil {
			e.writeInitiativeError(w, err)
			return
		}
		coordWriteJSON(w, http.StatusCreated, s)
	default:
		w.Header().Set("Allow", "GET, POST")
		coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (e *InitiativeEngine) handleDigestsHTTP(w http.ResponseWriter, r *http.Request, sub []string) {
	if len(sub) == 0 {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		coordWriteJSON(w, http.StatusOK, e.ListDigests(r.URL.Query().Get("workspace")))
		return
	}
	if len(sub) == 1 && sub[0] == "prepare" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var req DigestPrepareRequest
		if err := coordDecodeJSONBody(w, r, memoryMaxBody, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		d, err := e.PrepareDigest(req)
		if err != nil {
			e.writeInitiativeError(w, err)
			return
		}
		coordWriteJSON(w, http.StatusCreated, d)
		return
	}
	if len(sub) == 2 && sub[0] != "" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		id, action := sub[0], sub[1]
		switch action {
		case "pause":
			d, err := e.PauseDigest(id)
			if err != nil {
				e.writeInitiativeError(w, err)
				return
			}
			coordWriteJSON(w, http.StatusOK, d)
		case "deliver":
			d, err := e.DeliverDigest(id, nil)
			if err != nil {
				e.writeInitiativeError(w, err)
				return
			}
			coordWriteJSON(w, http.StatusOK, d)
		case "rebuild":
			d, err := e.RebuildDigest(id)
			if err != nil {
				e.writeInitiativeError(w, err)
				return
			}
			coordWriteJSON(w, http.StatusOK, d)
		default:
			coordWriteJSONError(w, http.StatusNotFound, "not found")
		}
		return
	}
	coordWriteJSONError(w, http.StatusNotFound, "not found")
}

func (e *InitiativeEngine) handleNotificationsHTTP(w http.ResponseWriter, r *http.Request, sub []string) {
	if len(sub) != 0 {
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	coordWriteJSON(w, http.StatusOK, e.ListNotifications(r.URL.Query().Get("workspace")))
}

func (e *InitiativeEngine) handleDraftsHTTP(w http.ResponseWriter, r *http.Request, sub []string) {
	if len(sub) == 0 {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		coordWriteJSON(w, http.StatusOK, e.ListDrafts(r.URL.Query().Get("workspace")))
		return
	}
	if len(sub) == 2 && sub[0] != "" && sub[1] == "send" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var req struct {
			IntentID   string `json:"intent_id"`
			Connection string `json:"connection"`
			Account    string `json:"account"`
			Generation uint64 `json:"generation"`
		}
		if err := coordDecodeJSONBody(w, r, memoryMaxBody, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		receipt, err := e.SendDraftContext(r.Context(), sub[0], req.IntentID, req.Connection, req.Account, req.Generation, nil)
		if err != nil {
			if errors.Is(err, policy.ErrUnknownOutcome) {
				coordWriteJSON(w, http.StatusConflict, map[string]any{
					"error":   err.Error(),
					"receipt": receipt,
				})
				return
			}
			e.writeInitiativeError(w, err)
			return
		}
		coordWriteJSON(w, http.StatusOK, receipt)
		return
	}
	coordWriteJSONError(w, http.StatusNotFound, "not found")
}

func (e *InitiativeEngine) handleTickHTTP(w http.ResponseWriter, r *http.Request, sub []string) {
	if len(sub) != 0 {
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	at := e.nowUTC()
	if r.ContentLength != 0 {
		var req struct {
			Now *string `json:"now"`
		}
		if err := coordDecodeJSONBody(w, r, memoryMaxBody, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		if req.Now != nil {
			parsed, err := memoryDue(req.Now)
			if err != nil {
				coordWriteJSONError(w, http.StatusBadRequest, "now must be RFC3339")
				return
			}
			if parsed != nil {
				at = *parsed
			}
		}
	}
	res, err := e.Tick(at, nil, nil)
	if err != nil {
		e.writeInitiativeError(w, err)
		return
	}
	coordWriteJSON(w, http.StatusOK, res)
}

func (e *InitiativeEngine) handleTasksHTTP(w http.ResponseWriter, r *http.Request, sub []string) {
	if len(sub) == 0 {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		coordWriteJSON(w, http.StatusOK, e.ListTasks(r.URL.Query().Get("workspace")))
		return
	}
	if len(sub) == 2 && sub[0] != "" && sub[1] == "revert" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		tk, err := e.RevertTask(sub[0])
		if err != nil {
			e.writeInitiativeError(w, err)
			return
		}
		coordWriteJSON(w, http.StatusOK, tk)
		return
	}
	coordWriteJSONError(w, http.StatusNotFound, "not found")
}

func (e *InitiativeEngine) handleSuggestionsHTTP(w http.ResponseWriter, r *http.Request, sub []string) {
	if len(sub) != 0 {
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	coordWriteJSON(w, http.StatusOK, e.ListAutomationSuggestions(r.URL.Query().Get("workspace")))
}

func (e *InitiativeEngine) handleChallengeHTTP(w http.ResponseWriter, r *http.Request, sub []string) {
	if len(sub) != 0 {
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Workspace  string `json:"workspace"`
		Assumption string `json:"assumption"`
		Query      string `json:"query"`
	}
	if err := coordDecodeJSONBody(w, r, memoryMaxBody, &req); err != nil {
		coordWriteDecodeError(w, err)
		return
	}
	res, err := e.ChallengeAssumption(req.Workspace, req.Assumption, req.Query)
	if err != nil {
		e.writeInitiativeError(w, err)
		return
	}
	coordWriteJSON(w, http.StatusOK, res)
}
