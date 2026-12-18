package main

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

type CommitmentStatus string

const (
	CommitmentProposed  CommitmentStatus = "proposed"
	CommitmentConfirmed CommitmentStatus = "confirmed"
	CommitmentFulfilled CommitmentStatus = "fulfilled"
	CommitmentWithdrawn CommitmentStatus = "withdrawn"
)

type CommitmentEvidence struct {
	EntryID          string     `json:"entry_id,omitempty"`
	SourceKey        string     `json:"source_key"`
	Source           string     `json:"source"`
	SourceVersion    uint64     `json:"source_version"`
	Excerpt          string     `json:"excerpt,omitempty"`
	ProposedDue      *time.Time `json:"proposed_due,omitempty"`
	ObservedAt       time.Time  `json:"observed_at"`
	EventID          string     `json:"event_id,omitempty"`
	SupersedesKey    string     `json:"supersedes_key,omitempty"`
	SupersedesSource string     `json:"supersedes_source,omitempty"`
	Superseded       bool       `json:"superseded,omitempty"`
	Confidence       float64    `json:"confidence,omitempty"`
}

type Commitment struct {
	ID               string               `json:"id"`
	Workspace        string               `json:"workspace"`
	DedupeKey        string               `json:"dedupe_key,omitempty"`
	Title            string               `json:"title"`
	Actor            string               `json:"actor"`
	Scope            string               `json:"scope,omitempty"`
	Due              *time.Time           `json:"due,omitempty"`
	Status           CommitmentStatus     `json:"status"`
	Urgency          string               `json:"urgency,omitempty"`
	OwnerConfirmed   bool                 `json:"owner_confirmed,omitempty"`
	OwnerConfirmedAt *time.Time           `json:"owner_confirmed_at,omitempty"`
	Ambiguous        bool                 `json:"ambiguous,omitempty"`
	AmbiguityReason  string               `json:"ambiguity_reason,omitempty"`
	Evidence         []CommitmentEvidence `json:"evidence,omitempty"`
	SourceVersions   map[string]uint64    `json:"source_versions,omitempty"`
	Revision         int64                `json:"revision"`
	ChangeSeq        uint64               `json:"change_seq"`
	CreatedAt        time.Time            `json:"created_at"`
	UpdatedAt        time.Time            `json:"updated_at"`
	FulfilledAt      *time.Time           `json:"fulfilled_at,omitempty"`
	WithdrawnAt      *time.Time           `json:"withdrawn_at,omitempty"`
	WithdrawnReason  string               `json:"withdrawn_reason,omitempty"`
}

type CommitmentInput struct {
	ID                     string            `json:"id,omitempty"`
	Workspace              string            `json:"workspace"`
	DedupeKey              string            `json:"dedupe_key,omitempty"`
	Title                  string            `json:"title"`
	Actor                  string            `json:"actor,omitempty"`
	Scope                  string            `json:"scope,omitempty"`
	Urgency                string            `json:"urgency,omitempty"`
	Due                    *time.Time        `json:"due,omitempty"`
	EntryID                string            `json:"entry_id,omitempty"`
	Source                 string            `json:"source,omitempty"`
	Excerpt                string            `json:"excerpt,omitempty"`
	EventID                string            `json:"event_id,omitempty"`
	SupersedesSource       string            `json:"supersedes_source,omitempty"`
	SupersedesKey          string            `json:"supersedes_key,omitempty"`
	IsCorrection           bool              `json:"is_correction,omitempty"`
	OwnerConfirmed         bool              `json:"owner_confirmed,omitempty"`
	Ambiguous              bool              `json:"ambiguous,omitempty"`
	AmbiguityReason        string            `json:"ambiguity_reason,omitempty"`
	Confidence             float64           `json:"confidence,omitempty"`
	ObservedAt             *time.Time        `json:"observed_at,omitempty"`
	ExpectedSourceVersions map[string]uint64 `json:"expected_source_versions,omitempty"`
}

type CommitmentUpsertResult struct {
	Commitment   Commitment `json:"commitment"`
	Created      bool       `json:"created"`
	Updated      bool       `json:"updated"`
	Deduplicated bool       `json:"deduplicated"`
	Conflicted   bool       `json:"conflicted,omitempty"`
}

type CommitmentCorrection struct {
	Title                  string            `json:"title,omitempty"`
	Due                    *time.Time        `json:"due,omitempty"`
	HasDue                 bool              `json:"-"`
	Urgency                string            `json:"urgency,omitempty"`
	EntryID                string            `json:"entry_id,omitempty"`
	Source                 string            `json:"source,omitempty"`
	Excerpt                string            `json:"excerpt,omitempty"`
	EventID                string            `json:"event_id,omitempty"`
	SupersedesSource       string            `json:"supersedes_source,omitempty"`
	SupersedesKey          string            `json:"supersedes_key,omitempty"`
	OwnerOverride          bool              `json:"owner_override,omitempty"`
	ExpectedSourceVersions map[string]uint64 `json:"expected_source_versions,omitempty"`
}

// UpsertCommitment creates, deduplicates, updates, or flags conflicting evidence on a durable commitment.
func (h *memoryHandler) UpsertCommitment(req CommitmentInput) (CommitmentUpsertResult, error) {
	ws := strings.TrimSpace(req.Workspace)
	title := strings.TrimSpace(req.Title)
	if ws == "" || title == "" {
		return CommitmentUpsertResult{}, fmt.Errorf("%w: workspace and title are required", ErrMemoryInvalid)
	}
	if memoryHasNUL(ws, title, req.Actor, req.DedupeKey, req.Source, req.Excerpt, req.EventID, req.SupersedesSource, req.SupersedesKey, req.AmbiguityReason) {
		return CommitmentUpsertResult{}, fmt.Errorf("%w: NUL byte not allowed", ErrMemoryInvalid)
	}
	actor := strings.TrimSpace(req.Actor)
	if actor == "" {
		actor = "owner"
	}
	scope, err := memoryNormalizeScope(req.Scope)
	if err != nil {
		return CommitmentUpsertResult{}, err
	}
	if scope == memoryScopeTemporary {
		return CommitmentUpsertResult{}, fmt.Errorf("%w: commitments cannot use temporary scope", ErrMemoryInvalid)
	}
	urgency, err := normalizeCommitmentUrgency(req.Urgency)
	if err != nil {
		return CommitmentUpsertResult{}, err
	}
	if req.Confidence < 0 || req.Confidence > 1 {
		return CommitmentUpsertResult{}, fmt.Errorf("%w: confidence must be between 0 and 1", ErrMemoryInvalid)
	}

	source := strings.TrimSpace(req.Source)
	entryID := strings.TrimSpace(req.EntryID)
	if source == "" && entryID == "" && !req.OwnerConfirmed {
		return CommitmentUpsertResult{}, fmt.Errorf("%w: commitment requires evidence source or owner confirmation", ErrMemoryInvalid)
	}

	h.mu.Lock()
	now := h.nowUTC()
	obsAt := now
	if req.ObservedAt != nil {
		obsAt = req.ObservedAt.UTC()
	}

	if len(req.ExpectedSourceVersions) > 0 {
		if err := h.checkSourceVersionsLocked(req.ExpectedSourceVersions); err != nil {
			h.mu.Unlock()
			return CommitmentUpsertResult{}, err
		}
	}

	var ev *CommitmentEvidence
	var sourceChanges []memorySourceChange
	if entryID != "" {
		e, ok := h.entries[entryID]
		if !ok || e.DeletedAt != nil || e.Workspace != ws {
			h.mu.Unlock()
			return CommitmentUpsertResult{}, fmt.Errorf("%w: entry %s is missing or forgotten", ErrStaleSource, entryID)
		}
		ek := memoryEntrySourceKey(entryID)
		er, ok := h.sources[ek]
		if !ok || er.Tombstoned {
			h.mu.Unlock()
			return CommitmentUpsertResult{}, fmt.Errorf("%w: %s", ErrStaleSource, ek)
		}
		if source == "" {
			source = e.Source
		}
		sk := memoryLogicalSourceKey(ws, source)
		if sr, exists := h.sources[sk]; exists && sr.Tombstoned {
			h.mu.Unlock()
			return CommitmentUpsertResult{}, fmt.Errorf("%w: source %q was forgotten", ErrStaleSource, source)
		}
		scope = memoryStrictestScope(scope, e.Scope)
		ev = &CommitmentEvidence{
			EntryID:          entryID,
			SourceKey:        sk,
			Source:           source,
			SourceVersion:    er.Version,
			Excerpt:          strings.TrimSpace(req.Excerpt),
			ProposedDue:      cloneTimePtr(req.Due),
			ObservedAt:       obsAt,
			EventID:          strings.TrimSpace(req.EventID),
			SupersedesKey:    strings.TrimSpace(req.SupersedesKey),
			SupersedesSource: strings.TrimSpace(req.SupersedesSource),
			Confidence:       req.Confidence,
		}
		if ev.Excerpt == "" {
			ev.Excerpt = e.Text
		}
	} else if source != "" {
		sk := memoryLogicalSourceKey(ws, source)
		if existingSrc, exists := h.sources[sk]; exists && existingSrc.Tombstoned {
			h.mu.Unlock()
			return CommitmentUpsertResult{}, fmt.Errorf("%w: source %q was forgotten", ErrStaleSource, source)
		}
		ev = &CommitmentEvidence{
			SourceKey:        sk,
			Source:           source,
			Excerpt:          strings.TrimSpace(req.Excerpt),
			ProposedDue:      cloneTimePtr(req.Due),
			ObservedAt:       obsAt,
			EventID:          strings.TrimSpace(req.EventID),
			SupersedesKey:    strings.TrimSpace(req.SupersedesKey),
			SupersedesSource: strings.TrimSpace(req.SupersedesSource),
			Confidence:       req.Confidence,
		}
	}

	dedupeKey := strings.TrimSpace(req.DedupeKey)
	if dedupeKey == "" {
		dedupeKey = commitmentDefaultDedupeKey(ws, actor, title)
	}

	existingID := ""
	if req.ID != "" {
		if existing, ok := h.commitments[strings.TrimSpace(req.ID)]; ok {
			if existing.Workspace != ws {
				h.mu.Unlock()
				return CommitmentUpsertResult{}, ErrMemoryNotFound
			}
			existingID = existing.ID
		}
	}
	if existingID == "" {
		for id, c := range h.commitments {
			if c.Workspace != ws {
				continue
			}
			if c.Status == CommitmentWithdrawn || c.Status == CommitmentFulfilled {
				continue
			}
			if c.DedupeKey == dedupeKey {
				existingID = id
				break
			}
		}
	}

	// Ensure logical source exists before recording evidence.
	snap := h.snapshotPersistentLocked()
	if ev != nil {
		rec := h.ensureOrBumpLogicalSourceLocked(ws, ev.Source, now, false)
		if ev.EntryID == "" {
			ev.SourceVersion = rec.Version
		}
		sourceChanges = append(sourceChanges, memorySourceChange{
			Key:       rec.Key,
			Workspace: ws,
			Source:    ev.Source,
			Version:   rec.Version,
		})
	}

	if existingID != "" {
		c := cloneCommitment(h.commitments[existingID])
		if c.Status == CommitmentFulfilled || c.Status == CommitmentWithdrawn {
			h.restorePersistentLocked(snap)
			h.mu.Unlock()
			return CommitmentUpsertResult{}, fmt.Errorf("%w: commitment %s is %s", ErrMemoryConflict, c.ID, c.Status)
		}

		// Duplicate event or duplicate evidence replay is strictly idempotent.
		if ev != nil && commitmentHasDuplicateEvidence(c.Evidence, *ev) {
			h.restorePersistentLocked(snap)
			h.mu.Unlock()
			return CommitmentUpsertResult{
				Commitment:   c,
				Deduplicated: true,
			}, nil
		}

		conflicted := false
		if ev != nil {
			supersededAny := markSupersededEvidence(&c.Evidence, *ev, req.IsCorrection)
			hasPriorDifferentDue := false
			if ev.ProposedDue != nil {
				for _, prev := range c.Evidence {
					if prev.Superseded || prev.ProposedDue == nil {
						continue
					}
					if !prev.ProposedDue.Equal(*ev.ProposedDue) {
						hasPriorDifferentDue = true
						break
					}
				}
			}
			c.Evidence = append(c.Evidence, *ev)
			if supersededAny || req.IsCorrection {
				if ev.ProposedDue != nil {
					c.Due = cloneTimePtr(ev.ProposedDue)
				}
				if title != "" {
					c.Title = title
				}
			} else if hasPriorDifferentDue {
				// Conflicting un-superseded evidence returns a commitment to proposed and flags ambiguity.
				conflicted = true
				c.Status = CommitmentProposed
				c.Ambiguous = true
			} else if c.Due == nil && ev.ProposedDue != nil {
				c.Due = cloneTimePtr(ev.ProposedDue)
			}
		}

		if req.OwnerConfirmed {
			t := now
			c.OwnerConfirmed = true
			c.OwnerConfirmedAt = &t
			if !conflicted && !req.Ambiguous {
				c.Status = CommitmentConfirmed
			}
		}
		if req.Urgency != "" {
			c.Urgency = urgency
		}
		c.Scope = memoryStrictestScope(c.Scope, scope)
		c.SourceVersions = h.computeCommitmentSourceVersionsLocked(c.Evidence)

		if req.Ambiguous {
			c.Status = CommitmentProposed
			c.Ambiguous = true
			if strings.TrimSpace(req.AmbiguityReason) != "" {
				c.AmbiguityReason = strings.TrimSpace(req.AmbiguityReason)
			}
		} else {
			recomputeCommitmentAmbiguity(&c)
			if c.Ambiguous {
				conflicted = true
				c.Status = CommitmentProposed
			}
		}

		c.Revision++
		c.ChangeSeq++
		c.UpdatedAt = now
		h.commitments[c.ID] = cloneCommitment(c)

		if err := h.persistLocked(); err != nil {
			h.restorePersistentLocked(snap)
			h.mu.Unlock()
			return CommitmentUpsertResult{}, err
		}
		ps := h.policyStore
		cb := h.onSourceChanged
		h.mu.Unlock()
		h.notifySourceChanges(ps, cb, sourceChanges)

		return CommitmentUpsertResult{
			Commitment: c,
			Updated:    true,
			Conflicted: conflicted,
		}, nil
	}

	id := strings.TrimSpace(req.ID)
	if id == "" {
		var err error
		id, err = memoryID()
		if err != nil {
			h.restorePersistentLocked(snap)
			h.mu.Unlock()
			return CommitmentUpsertResult{}, err
		}
	}

	status := CommitmentProposed
	var ownerConfirmedAt *time.Time
	if req.OwnerConfirmed && !req.Ambiguous {
		status = CommitmentConfirmed
		t := now
		ownerConfirmedAt = &t
	} else if req.OwnerConfirmed {
		t := now
		ownerConfirmedAt = &t
	}

	var evList []CommitmentEvidence
	if ev != nil {
		evList = []CommitmentEvidence{*ev}
	}
	c := Commitment{
		ID:               id,
		Workspace:        ws,
		DedupeKey:        dedupeKey,
		Title:            title,
		Actor:            actor,
		Scope:            scope,
		Due:              cloneTimePtr(req.Due),
		Status:           status,
		Urgency:          urgency,
		OwnerConfirmed:   req.OwnerConfirmed,
		OwnerConfirmedAt: ownerConfirmedAt,
		Ambiguous:        req.Ambiguous,
		AmbiguityReason:  strings.TrimSpace(req.AmbiguityReason),
		Evidence:         evList,
		SourceVersions:   h.computeCommitmentSourceVersionsLocked(evList),
		Revision:         1,
		ChangeSeq:        1,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if c.Ambiguous && c.AmbiguityReason == "" {
		c.AmbiguityReason = "commitment details or due date require clarification"
	}

	h.commitments[id] = cloneCommitment(c)
	if err := h.persistLocked(); err != nil {
		h.restorePersistentLocked(snap)
		h.mu.Unlock()
		return CommitmentUpsertResult{}, err
	}

	ps := h.policyStore
	cb := h.onSourceChanged
	h.mu.Unlock()
	h.notifySourceChanges(ps, cb, sourceChanges)

	return CommitmentUpsertResult{
		Commitment: c,
		Created:    true,
	}, nil
}

// CorrectCommitment updates a commitment's due date or title while preserving its identity and citation trail.
func (h *memoryHandler) CorrectCommitment(id string, rev int64, req CommitmentCorrection) (Commitment, error) {
	if rev < 1 {
		return Commitment{}, fmt.Errorf("%w: revision is required", ErrMemoryInvalid)
	}
	if memoryHasNUL(req.Title, req.Urgency, req.Source, req.Excerpt, req.EventID, req.SupersedesSource, req.SupersedesKey) {
		return Commitment{}, fmt.Errorf("%w: NUL byte not allowed", ErrMemoryInvalid)
	}

	h.mu.Lock()
	old, ok := h.commitments[strings.TrimSpace(id)]
	if !ok {
		h.mu.Unlock()
		return Commitment{}, ErrMemoryNotFound
	}
	if old.Status == CommitmentWithdrawn || old.Status == CommitmentFulfilled {
		h.mu.Unlock()
		return Commitment{}, fmt.Errorf("%w: cannot correct %s commitment", ErrMemoryConflict, old.Status)
	}
	if old.Revision != rev {
		h.mu.Unlock()
		return Commitment{}, ErrMemoryConflict
	}
	if len(req.ExpectedSourceVersions) > 0 {
		if err := h.checkSourceVersionsLocked(req.ExpectedSourceVersions); err != nil {
			h.mu.Unlock()
			return Commitment{}, err
		}
	}

	now := h.nowUTC()
	snap := h.snapshotPersistentLocked()
	next := cloneCommitment(old)
	var changes []memorySourceChange

	if strings.TrimSpace(req.Title) != "" {
		next.Title = strings.TrimSpace(req.Title)
	}
	if strings.TrimSpace(req.Urgency) != "" {
		u, err := normalizeCommitmentUrgency(req.Urgency)
		if err != nil {
			h.restorePersistentLocked(snap)
			h.mu.Unlock()
			return Commitment{}, err
		}
		next.Urgency = u
	}

	source := strings.TrimSpace(req.Source)
	entryID := strings.TrimSpace(req.EntryID)
	if entryID != "" || source != "" {
		var ev CommitmentEvidence
		if entryID != "" {
			e, exists := h.entries[entryID]
			if !exists || e.DeletedAt != nil || e.Workspace != next.Workspace {
				h.restorePersistentLocked(snap)
				h.mu.Unlock()
				return Commitment{}, fmt.Errorf("%w: entry %s is missing or forgotten", ErrStaleSource, entryID)
			}
			ek := memoryEntrySourceKey(entryID)
			er, exists := h.sources[ek]
			if !exists || er.Tombstoned {
				h.restorePersistentLocked(snap)
				h.mu.Unlock()
				return Commitment{}, fmt.Errorf("%w: %s", ErrStaleSource, ek)
			}
			if source == "" {
				source = e.Source
			}
			sk := memoryLogicalSourceKey(next.Workspace, source)
			if sr, okSrc := h.sources[sk]; okSrc && sr.Tombstoned {
				h.restorePersistentLocked(snap)
				h.mu.Unlock()
				return Commitment{}, fmt.Errorf("%w: source %q was forgotten", ErrStaleSource, source)
			}
			rec := h.ensureOrBumpLogicalSourceLocked(next.Workspace, source, now, false)
			ev = CommitmentEvidence{
				EntryID:          entryID,
				SourceKey:        sk,
				Source:           source,
				SourceVersion:    er.Version,
				Excerpt:          strings.TrimSpace(req.Excerpt),
				ProposedDue:      cloneTimePtr(req.Due),
				ObservedAt:       now,
				EventID:          strings.TrimSpace(req.EventID),
				SupersedesKey:    strings.TrimSpace(req.SupersedesKey),
				SupersedesSource: strings.TrimSpace(req.SupersedesSource),
			}
			if ev.Excerpt == "" {
				ev.Excerpt = e.Text
			}
			changes = append(changes, memorySourceChange{Key: rec.Key, Workspace: next.Workspace, Source: source, Version: rec.Version})
		} else {
			sk := memoryLogicalSourceKey(next.Workspace, source)
			if sr, okSrc := h.sources[sk]; okSrc && sr.Tombstoned {
				h.restorePersistentLocked(snap)
				h.mu.Unlock()
				return Commitment{}, fmt.Errorf("%w: source %q was forgotten", ErrStaleSource, source)
			}
			rec := h.ensureOrBumpLogicalSourceLocked(next.Workspace, source, now, true)
			ev = CommitmentEvidence{
				SourceKey:        sk,
				Source:           source,
				SourceVersion:    rec.Version,
				Excerpt:          strings.TrimSpace(req.Excerpt),
				ProposedDue:      cloneTimePtr(req.Due),
				ObservedAt:       now,
				EventID:          strings.TrimSpace(req.EventID),
				SupersedesKey:    strings.TrimSpace(req.SupersedesKey),
				SupersedesSource: strings.TrimSpace(req.SupersedesSource),
			}
			changes = append(changes, memorySourceChange{Key: rec.Key, Workspace: next.Workspace, Source: source, Version: rec.Version})
		}
		markSupersededEvidence(&next.Evidence, ev, true)
		next.Evidence = append(next.Evidence, ev)
	}

	if req.HasDue || req.Due != nil {
		next.Due = cloneTimePtr(req.Due)
	}
	if req.OwnerOverride {
		for i := range next.Evidence {
			if next.Due != nil && next.Evidence[i].ProposedDue != nil && !next.Evidence[i].ProposedDue.Equal(*next.Due) {
				next.Evidence[i].Superseded = true
			}
		}
		next.Ambiguous = false
		next.AmbiguityReason = ""
	} else {
		recomputeCommitmentAmbiguity(&next)
	}

	next.SourceVersions = h.computeCommitmentSourceVersionsLocked(next.Evidence)
	next.Revision++
	next.ChangeSeq++
	next.UpdatedAt = now
	h.commitments[next.ID] = cloneCommitment(next)

	if err := h.persistLocked(); err != nil {
		h.restorePersistentLocked(snap)
		h.mu.Unlock()
		return Commitment{}, err
	}

	ps := h.policyStore
	cb := h.onSourceChanged
	h.mu.Unlock()
	h.notifySourceChanges(ps, cb, changes)
	return next, nil
}

// ConfirmCommitment confirms a proposed commitment; independentSupport allows it to survive even if external evidence is later forgotten.
func (h *memoryHandler) ConfirmCommitment(id string, rev int64, independentSupport bool) (Commitment, error) {
	if rev < 1 {
		return Commitment{}, fmt.Errorf("%w: revision is required", ErrMemoryInvalid)
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	old, ok := h.commitments[strings.TrimSpace(id)]
	if !ok {
		return Commitment{}, ErrMemoryNotFound
	}
	if old.Revision != rev {
		return Commitment{}, ErrMemoryConflict
	}
	if old.Status == CommitmentFulfilled || old.Status == CommitmentWithdrawn {
		return Commitment{}, fmt.Errorf("%w: cannot confirm %s commitment", ErrMemoryConflict, old.Status)
	}
	if !independentSupport && !hasActiveEvidence(old.Evidence) && !old.OwnerConfirmed {
		return Commitment{}, fmt.Errorf("%w: commitment has no active supporting evidence", ErrStaleSource)
	}

	snap := h.snapshotPersistentLocked()
	now := h.nowUTC()
	next := cloneCommitment(old)
	next.Status = CommitmentConfirmed
	next.Ambiguous = false
	next.AmbiguityReason = ""
	if independentSupport {
		t := now
		next.OwnerConfirmed = true
		next.OwnerConfirmedAt = &t
	}
	next.Revision++
	next.ChangeSeq++
	next.UpdatedAt = now
	h.commitments[next.ID] = cloneCommitment(next)

	if err := h.persistLocked(); err != nil {
		h.restorePersistentLocked(snap)
		return Commitment{}, err
	}
	return next, nil
}

// FulfillCommitment marks an active commitment as fulfilled.
func (h *memoryHandler) FulfillCommitment(id string, rev int64) (Commitment, error) {
	if rev < 1 {
		return Commitment{}, fmt.Errorf("%w: revision is required", ErrMemoryInvalid)
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	old, ok := h.commitments[strings.TrimSpace(id)]
	if !ok {
		return Commitment{}, ErrMemoryNotFound
	}
	if old.Revision != rev {
		return Commitment{}, ErrMemoryConflict
	}
	if old.Status == CommitmentWithdrawn {
		return Commitment{}, fmt.Errorf("%w: cannot fulfill withdrawn commitment", ErrMemoryConflict)
	}
	if old.Status == CommitmentFulfilled {
		return cloneCommitment(old), nil
	}

	snap := h.snapshotPersistentLocked()
	now := h.nowUTC()
	t := now
	next := cloneCommitment(old)
	next.Status = CommitmentFulfilled
	next.FulfilledAt = &t
	next.Ambiguous = false
	next.AmbiguityReason = ""
	next.Revision++
	next.ChangeSeq++
	next.UpdatedAt = now
	h.commitments[next.ID] = cloneCommitment(next)

	if err := h.persistLocked(); err != nil {
		h.restorePersistentLocked(snap)
		return Commitment{}, err
	}
	return next, nil
}

// WithdrawCommitment marks an active commitment as withdrawn.
func (h *memoryHandler) WithdrawCommitment(id string, rev int64, reason string) (Commitment, error) {
	if rev < 1 {
		return Commitment{}, fmt.Errorf("%w: revision is required", ErrMemoryInvalid)
	}
	if memoryHasNUL(reason) {
		return Commitment{}, fmt.Errorf("%w: NUL byte not allowed", ErrMemoryInvalid)
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	old, ok := h.commitments[strings.TrimSpace(id)]
	if !ok {
		return Commitment{}, ErrMemoryNotFound
	}
	if old.Revision != rev {
		return Commitment{}, ErrMemoryConflict
	}
	if old.Status == CommitmentFulfilled {
		return Commitment{}, fmt.Errorf("%w: cannot withdraw fulfilled commitment", ErrMemoryConflict)
	}
	if old.Status == CommitmentWithdrawn {
		return cloneCommitment(old), nil
	}

	snap := h.snapshotPersistentLocked()
	now := h.nowUTC()
	t := now
	next := cloneCommitment(old)
	next.Status = CommitmentWithdrawn
	next.WithdrawnAt = &t
	next.WithdrawnReason = strings.TrimSpace(reason)
	if next.WithdrawnReason == "" {
		next.WithdrawnReason = "withdrawn by owner"
	}
	next.Ambiguous = false
	next.AmbiguityReason = ""
	next.Revision++
	next.ChangeSeq++
	next.UpdatedAt = now
	h.commitments[next.ID] = cloneCommitment(next)

	if err := h.persistLocked(); err != nil {
		h.restorePersistentLocked(snap)
		return Commitment{}, err
	}
	return next, nil
}

// GetCommitment retrieves a commitment by ID.
func (h *memoryHandler) GetCommitment(id string) (Commitment, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	c, ok := h.commitments[strings.TrimSpace(id)]
	if !ok {
		return Commitment{}, false
	}
	out := cloneCommitment(c)
	if !out.OwnerConfirmed && len(out.Evidence) > 0 && !h.hasNonForgottenActiveEvidenceLocked(out.Evidence) {
		scrubForgottenCommitment(&out, h.nowUTC())
	}
	return out, true
}

// ListCommitments returns commitments in workspace; when activeOnly is true, only non-withdrawn, non-fulfilled commitments with fresh supporting evidence (or owner confirmation) are returned.
func (h *memoryHandler) ListCommitments(workspace string, activeOnly bool) []Commitment {
	ws := strings.TrimSpace(workspace)
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Commitment, 0)
	for _, c := range h.commitments {
		if ws != "" && c.Workspace != ws {
			continue
		}
		if activeOnly && !h.commitmentIsActiveFreshLocked(c) {
			continue
		}
		cp := cloneCommitment(c)
		if !cp.OwnerConfirmed && len(cp.Evidence) > 0 && !h.hasNonForgottenActiveEvidenceLocked(cp.Evidence) {
			scrubForgottenCommitment(&cp, h.nowUTC())
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return compareCommitmentsForDisplay(out[i], out[j])
	})
	return out
}

func (h *memoryHandler) commitmentIsActiveFreshLocked(c Commitment) bool {
	if c.Status != CommitmentProposed && c.Status != CommitmentConfirmed {
		return false
	}
	if c.OwnerConfirmed {
		// Owner-confirmed commitments remain active even if external sources are gone,
		// unless they still carry a stale un-stripped source version.
		if len(c.SourceVersions) > 0 && h.checkSourceVersionsLocked(c.SourceVersions) != nil {
			return false
		}
		return true
	}
	if !hasActiveEvidence(c.Evidence) {
		return false
	}
	if len(c.SourceVersions) == 0 {
		return false
	}
	return h.checkSourceVersionsLocked(c.SourceVersions) == nil
}

func (h *memoryHandler) cascadeCommitmentsForForgetLocked(workspace string, forgottenKeys, bumpedKeys map[string]struct{}, now time.Time) []string {
	withdrawn := make([]string, 0)
	for id, c := range h.commitments {
		if c.Workspace != workspace {
			continue
		}
		removedAny := false
		versionChanged := false
		keptEv := make([]CommitmentEvidence, 0, len(c.Evidence))
		for _, ev := range c.Evidence {
			_, srcForgotten := forgottenKeys[ev.SourceKey]
			entryForgotten := false
			if ev.EntryID != "" {
				_, entryForgotten = forgottenKeys[memoryEntrySourceKey(ev.EntryID)]
			}
			if srcForgotten || entryForgotten || h.evidenceForgottenLocked(ev) {
				removedAny = true
				continue
			}
			if _, bumped := bumpedKeys[ev.SourceKey]; bumped {
				versionChanged = true
			}
			if ev.EntryID != "" {
				if _, bumped := bumpedKeys[memoryEntrySourceKey(ev.EntryID)]; bumped {
					versionChanged = true
				}
			}
			if h.scrubForgottenSupersedesLocked(workspace, &ev, forgottenKeys) {
				versionChanged = true
			}
			keptEv = append(keptEv, ev)
		}
		if !removedAny && !versionChanged {
			continue
		}
		c.Evidence = keptEv
		c.SourceVersions = h.computeCommitmentSourceVersionsLocked(keptEv)

		wasActive := c.Status == CommitmentProposed || c.Status == CommitmentConfirmed
		if !hasActiveEvidence(keptEv) && !c.OwnerConfirmed {
			scrubForgottenCommitment(&c, now)
			if wasActive {
				withdrawn = append(withdrawn, id)
			}
		} else {
			recomputeCommitmentAmbiguity(&c)
		}
		c.Revision++
		c.ChangeSeq++
		c.UpdatedAt = now
		h.commitments[id] = c
	}
	sort.Strings(withdrawn)
	return withdrawn
}

func scrubForgottenCommitment(c *Commitment, now time.Time) {
	c.Status = CommitmentWithdrawn
	c.Title = ""
	c.Actor = ""
	c.DedupeKey = ""
	c.Due = nil
	c.Evidence = nil
	c.SourceVersions = nil
	c.Ambiguous = false
	c.AmbiguityReason = ""
	if c.WithdrawnAt == nil {
		t := now.UTC()
		c.WithdrawnAt = &t
	}
	c.WithdrawnReason = "supporting source forgotten"
}

func (h *memoryHandler) hasNonForgottenActiveEvidenceLocked(evs []CommitmentEvidence) bool {
	for _, ev := range evs {
		if !ev.Superseded && !h.evidenceForgottenLocked(ev) {
			return true
		}
	}
	return false
}

func (h *memoryHandler) evidenceForgottenLocked(ev CommitmentEvidence) bool {
	if ev.SourceKey != "" {
		if rec, ok := h.sources[ev.SourceKey]; ok && rec.Tombstoned {
			return true
		}
	}
	if ev.EntryID != "" {
		ek := memoryEntrySourceKey(ev.EntryID)
		if rec, ok := h.sources[ek]; ok && rec.Tombstoned {
			return true
		}
		if e, ok := h.entries[ev.EntryID]; !ok || e.DeletedAt != nil {
			return true
		}
	}
	return false
}

func (h *memoryHandler) sourceKeyForgottenLocked(key string, forgottenKeys map[string]struct{}) bool {
	if key == "" {
		return false
	}
	if len(forgottenKeys) > 0 {
		if _, ok := forgottenKeys[key]; ok {
			return true
		}
	}
	if rec, ok := h.sources[key]; ok && rec.Tombstoned {
		return true
	}
	return false
}

func (h *memoryHandler) scrubForgottenSupersedesLocked(workspace string, ev *CommitmentEvidence, forgottenKeys map[string]struct{}) bool {
	if ev == nil || (ev.SupersedesKey == "" && ev.SupersedesSource == "") {
		return false
	}
	forgotten := false
	if ev.SupersedesKey != "" && h.sourceKeyForgottenLocked(ev.SupersedesKey, forgottenKeys) {
		forgotten = true
	}
	if !forgotten && ev.SupersedesSource != "" {
		supSK := memoryLogicalSourceKey(workspace, ev.SupersedesSource)
		if h.sourceKeyForgottenLocked(supSK, forgottenKeys) {
			forgotten = true
		}
	}
	if !forgotten {
		return false
	}
	ev.SupersedesKey = ""
	ev.SupersedesSource = ""
	return true
}

func (h *memoryHandler) computeCommitmentSourceVersionsLocked(evs []CommitmentEvidence) map[string]uint64 {
	sv := make(map[string]uint64)
	for _, ev := range evs {
		if ev.Superseded {
			continue
		}
		if ev.SourceKey != "" {
			if rec, ok := h.sources[ev.SourceKey]; ok && !rec.Tombstoned && rec.Version > 0 {
				sv[ev.SourceKey] = rec.Version
			}
		}
		if ev.EntryID != "" {
			ek := memoryEntrySourceKey(ev.EntryID)
			if rec, ok := h.sources[ek]; ok && !rec.Tombstoned && rec.Version > 0 {
				sv[ek] = rec.Version
			}
		}
	}
	if len(sv) == 0 {
		return nil
	}
	return sv
}

func hasActiveEvidence(evs []CommitmentEvidence) bool {
	for _, ev := range evs {
		if !ev.Superseded {
			return true
		}
	}
	return false
}

func (h *memoryHandler) syncCommitmentsForEntryUpdateLocked(updated memoryEntry, entryVersion uint64, now time.Time) {
	for id, c := range h.commitments {
		if c.Workspace != updated.Workspace || (c.Status != CommitmentProposed && c.Status != CommitmentConfirmed) {
			continue
		}
		matched := false
		activeCount := 0
		for i := range c.Evidence {
			ev := &c.Evidence[i]
			if !ev.Superseded {
				activeCount++
			}
			if ev.EntryID == updated.ID && !ev.Superseded {
				ev.Source = updated.Source
				ev.SourceKey = memoryLogicalSourceKey(updated.Workspace, updated.Source)
				ev.SourceVersion = entryVersion
				ev.Excerpt = updated.Text
				ev.ProposedDue = cloneTimePtr(updated.Due)
				ev.ObservedAt = now
				matched = true
			}
		}
		if !matched {
			continue
		}
		if activeCount == 1 && updated.Due != nil {
			c.Due = cloneTimePtr(updated.Due)
		}
		c.SourceVersions = h.computeCommitmentSourceVersionsLocked(c.Evidence)
		recomputeCommitmentAmbiguity(&c)
		if c.Ambiguous {
			c.Status = CommitmentProposed
		}
		c.Revision++
		c.ChangeSeq++
		c.UpdatedAt = now
		h.commitments[id] = c
	}
}

func commitmentHasDuplicateEvidence(existing []CommitmentEvidence, cand CommitmentEvidence) bool {
	for _, ev := range existing {
		if cand.EventID != "" && ev.EventID == cand.EventID {
			return true
		}
		sameDue := (ev.ProposedDue == nil && cand.ProposedDue == nil) ||
			(ev.ProposedDue != nil && cand.ProposedDue != nil && ev.ProposedDue.Equal(*cand.ProposedDue))
		if !ev.Superseded && ev.SourceKey == cand.SourceKey && sameDue && ev.Excerpt == cand.Excerpt {
			return true
		}
	}
	return false
}

func markSupersededEvidence(existing *[]CommitmentEvidence, next CommitmentEvidence, isCorrection bool) bool {
	supersededAny := false
	for i := range *existing {
		ev := &(*existing)[i]
		if ev.Superseded {
			continue
		}
		if next.SupersedesKey != "" && ev.SourceKey == next.SupersedesKey {
			ev.Superseded = true
			supersededAny = true
			continue
		}
		if next.SupersedesSource != "" && strings.EqualFold(ev.Source, next.SupersedesSource) {
			ev.Superseded = true
			supersededAny = true
			continue
		}
		if isCorrection && (next.SupersedesKey == "" && next.SupersedesSource == "") {
			ev.Superseded = true
			supersededAny = true
			continue
		}
		// Newer version of the exact same source supersedes the older version from that source.
		if ev.SourceKey == next.SourceKey && next.SourceVersion > ev.SourceVersion {
			ev.Superseded = true
			supersededAny = true
		}
	}
	return supersededAny
}

const commitmentConflictAmbiguityPrefix = "conflicting due dates across active evidence:"

func recomputeCommitmentAmbiguity(c *Commitment) {
	seenDates := make(map[string]string)
	ordered := make([]string, 0)
	for _, ev := range c.Evidence {
		if ev.Superseded || ev.ProposedDue == nil {
			continue
		}
		d := ev.ProposedDue.UTC().Format(time.RFC3339)
		if _, ok := seenDates[d]; !ok {
			seenDates[d] = ev.Source
			ordered = append(ordered, d)
		}
	}
	if len(ordered) > 1 {
		sort.Strings(ordered)
		parts := make([]string, 0, len(ordered))
		for _, d := range ordered {
			parts = append(parts, fmt.Sprintf("%s (%s)", d, seenDates[d]))
		}
		c.Ambiguous = true
		c.AmbiguityReason = commitmentConflictAmbiguityPrefix + " " + strings.Join(parts, " vs ")
		return
	}
	if strings.HasPrefix(c.AmbiguityReason, commitmentConflictAmbiguityPrefix) {
		c.Ambiguous = false
		c.AmbiguityReason = ""
		return
	}
	if len(ordered) == 1 && !strings.Contains(strings.ToLower(c.AmbiguityReason), "vague") && !strings.Contains(strings.ToLower(c.AmbiguityReason), "unclear") {
		c.Ambiguous = false
		c.AmbiguityReason = ""
	}
}

func commitmentDefaultDedupeKey(workspace, actor, title string) string {
	tokens := memoryTokenize(title)
	filtered := make([]string, 0, len(tokens))
	for _, t := range tokens {
		if _, stop := memoryStopWords[t]; stop {
			continue
		}
		filtered = append(filtered, memoryStem(t))
	}
	if len(filtered) == 0 {
		filtered = tokens
	}
	return strings.ToLower(strings.TrimSpace(workspace)) + "|" + strings.ToLower(strings.TrimSpace(actor)) + "|" + strings.Join(filtered, "-")
}

func normalizeCommitmentUrgency(raw string) (string, error) {
	u := strings.ToLower(strings.TrimSpace(raw))
	if u == "" {
		return string(UrgencyNormal), nil
	}
	switch Urgency(u) {
	case UrgencyCritical, UrgencyImportant, UrgencyNormal, UrgencyBackground:
		return u, nil
	default:
		return "", fmt.Errorf("%w: unsupported urgency %q", ErrMemoryInvalid, raw)
	}
}

func compareCommitmentsForDisplay(a, b Commitment) bool {
	if a.Due != nil && b.Due != nil && !a.Due.Equal(*b.Due) {
		return a.Due.Before(*b.Due)
	}
	if (a.Due != nil) != (b.Due != nil) {
		return a.Due != nil
	}
	if !a.CreatedAt.Equal(b.CreatedAt) {
		return a.CreatedAt.Before(b.CreatedAt)
	}
	return a.ID < b.ID
}

func cloneCommitment(c Commitment) Commitment {
	out := c
	out.Due = cloneTimePtr(c.Due)
	out.OwnerConfirmedAt = cloneTimePtr(c.OwnerConfirmedAt)
	out.FulfilledAt = cloneTimePtr(c.FulfilledAt)
	out.WithdrawnAt = cloneTimePtr(c.WithdrawnAt)
	out.SourceVersions = cloneSourceVersionMap(c.SourceVersions)
	if c.Evidence != nil {
		out.Evidence = make([]CommitmentEvidence, len(c.Evidence))
		for i, ev := range c.Evidence {
			out.Evidence[i] = ev
			out.Evidence[i].ProposedDue = cloneTimePtr(ev.ProposedDue)
		}
	}
	return out
}

func (h *memoryHandler) handleCommitmentsHTTP(w http.ResponseWriter, r *http.Request, sub []string) {
	if len(sub) == 0 {
		switch r.Method {
		case http.MethodGet:
			ws := strings.TrimSpace(r.URL.Query().Get("workspace"))
			activeOnly := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("active_only")), "true") || strings.TrimSpace(r.URL.Query().Get("active_only")) == "1"
			statusFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
			items := h.ListCommitments(ws, activeOnly)
			if statusFilter != "" {
				filtered := make([]Commitment, 0, len(items))
				for _, c := range items {
					if string(c.Status) == statusFilter {
						filtered = append(filtered, c)
					}
				}
				items = filtered
			}
			coordWriteJSON(w, http.StatusOK, items)
		case http.MethodPost:
			var req struct {
				ID                     string            `json:"id"`
				Workspace              string            `json:"workspace"`
				DedupeKey              string            `json:"dedupe_key"`
				Title                  string            `json:"title"`
				Actor                  string            `json:"actor"`
				Scope                  string            `json:"scope"`
				Urgency                string            `json:"urgency"`
				Due                    *string           `json:"due"`
				EntryID                string            `json:"entry_id"`
				Source                 string            `json:"source"`
				Excerpt                string            `json:"excerpt"`
				EventID                string            `json:"event_id"`
				SupersedesSource       string            `json:"supersedes_source"`
				SupersedesKey          string            `json:"supersedes_key"`
				IsCorrection           bool              `json:"is_correction"`
				OwnerConfirmed         bool              `json:"owner_confirmed"`
				Ambiguous              bool              `json:"ambiguous"`
				AmbiguityReason        string            `json:"ambiguity_reason"`
				Confidence             float64           `json:"confidence"`
				ObservedAt             *string           `json:"observed_at"`
				ExpectedSourceVersions map[string]uint64 `json:"expected_source_versions"`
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
			res, err := h.UpsertCommitment(CommitmentInput{
				ID:                     req.ID,
				Workspace:              req.Workspace,
				DedupeKey:              req.DedupeKey,
				Title:                  req.Title,
				Actor:                  req.Actor,
				Scope:                  req.Scope,
				Urgency:                req.Urgency,
				Due:                    due,
				EntryID:                req.EntryID,
				Source:                 req.Source,
				Excerpt:                req.Excerpt,
				EventID:                req.EventID,
				SupersedesSource:       req.SupersedesSource,
				SupersedesKey:          req.SupersedesKey,
				IsCorrection:           req.IsCorrection,
				OwnerConfirmed:         req.OwnerConfirmed,
				Ambiguous:              req.Ambiguous,
				AmbiguityReason:        req.AmbiguityReason,
				Confidence:             req.Confidence,
				ObservedAt:             obsAt,
				ExpectedSourceVersions: req.ExpectedSourceVersions,
			})
			if err != nil {
				h.writeMemoryError(w, err)
				return
			}
			status := http.StatusOK
			if res.Created {
				status = http.StatusCreated
			}
			coordWriteJSON(w, status, res)
		default:
			w.Header().Set("Allow", "GET, POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return
	}

	if len(sub) == 1 {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		c, ok := h.GetCommitment(sub[0])
		if !ok {
			coordWriteJSONError(w, http.StatusNotFound, ErrMemoryNotFound.Error())
			return
		}
		coordWriteJSON(w, http.StatusOK, c)
		return
	}

	if len(sub) != 2 || sub[0] == "" {
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	id, action := sub[0], sub[1]
	switch action {
	case "correct":
		var req struct {
			Revision               int64             `json:"revision"`
			Title                  string            `json:"title"`
			Due                    *string           `json:"due"`
			Urgency                string            `json:"urgency"`
			EntryID                string            `json:"entry_id"`
			Source                 string            `json:"source"`
			Excerpt                string            `json:"excerpt"`
			EventID                string            `json:"event_id"`
			SupersedesSource       string            `json:"supersedes_source"`
			SupersedesKey          string            `json:"supersedes_key"`
			OwnerOverride          bool              `json:"owner_override"`
			ExpectedSourceVersions map[string]uint64 `json:"expected_source_versions"`
		}
		if err := coordDecodeJSONBody(w, r, memoryMaxBody, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		var due *time.Time
		hasDue := req.Due != nil
		if hasDue {
			var err error
			due, err = memoryDue(req.Due)
			if err != nil {
				coordWriteJSONError(w, http.StatusBadRequest, "due must be RFC3339")
				return
			}
		}
		c, err := h.CorrectCommitment(id, req.Revision, CommitmentCorrection{
			Title:                  req.Title,
			Due:                    due,
			HasDue:                 hasDue,
			Urgency:                req.Urgency,
			EntryID:                req.EntryID,
			Source:                 req.Source,
			Excerpt:                req.Excerpt,
			EventID:                req.EventID,
			SupersedesSource:       req.SupersedesSource,
			SupersedesKey:          req.SupersedesKey,
			OwnerOverride:          req.OwnerOverride,
			ExpectedSourceVersions: req.ExpectedSourceVersions,
		})
		if err != nil {
			h.writeMemoryError(w, err)
			return
		}
		coordWriteJSON(w, http.StatusOK, c)
	case "confirm":
		var req struct {
			Revision           int64 `json:"revision"`
			IndependentSupport bool  `json:"independent_support"`
		}
		if err := coordDecodeJSONBody(w, r, memoryMaxBody, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		c, err := h.ConfirmCommitment(id, req.Revision, req.IndependentSupport)
		if err != nil {
			h.writeMemoryError(w, err)
			return
		}
		coordWriteJSON(w, http.StatusOK, c)
	case "fulfill":
		var req struct {
			Revision int64 `json:"revision"`
		}
		if err := coordDecodeJSONBody(w, r, memoryMaxBody, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		c, err := h.FulfillCommitment(id, req.Revision)
		if err != nil {
			h.writeMemoryError(w, err)
			return
		}
		coordWriteJSON(w, http.StatusOK, c)
	case "withdraw":
		var req struct {
			Revision int64  `json:"revision"`
			Reason   string `json:"reason"`
		}
		if err := coordDecodeJSONBody(w, r, memoryMaxBody, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		c, err := h.WithdrawCommitment(id, req.Revision, req.Reason)
		if err != nil {
			h.writeMemoryError(w, err)
			return
		}
		coordWriteJSON(w, http.StatusOK, c)
	default:
		coordWriteJSONError(w, http.StatusNotFound, "not found")
	}
}
