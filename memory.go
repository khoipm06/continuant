package main

import (
	"crypto/rand"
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
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/khoipm06/continuant/policy"
)

const (
	memoryFileLimit      = 16 << 20
	memoryMaxBody        = 32 * 1024
	memoryDefaultMaxCtx  = 8 * 1024
	memoryDefaultMaxHits = 20

	memoryKindNote         = "note"
	memoryKindEpisode      = "episode"
	memoryKindFact         = "fact"
	memoryKindProcedure    = "procedure"
	memoryKindRelationship = "relationship"

	memoryScopeWorkspace = "workspace"
	memoryScopePrivate   = "private"
	memoryScopeShared    = "shared"
	memoryScopeTemporary = "temporary"

	memoryTrustOwner     = "owner"
	memoryTrustTrusted   = "trusted"
	memoryTrustExternal  = "external"
	memoryTrustUntrusted = "untrusted"
)

var (
	ErrMemoryNotFound  = errors.New("memory record not found")
	ErrMemoryConflict  = errors.New("memory revision changed")
	ErrStaleSource     = errors.New("source version is stale or forgotten")
	ErrRetrievalDenied = errors.New("assistant memory retrieval requires an explicit workspace grant")
	ErrMemoryInvalid   = errors.New("invalid memory request")
)

type memoryLink struct {
	Relation   string `json:"relation"`
	TargetType string `json:"target_type,omitempty"`
	TargetID   string `json:"target_id,omitempty"`
	Label      string `json:"label,omitempty"`
}

type memoryProvenance struct {
	Source        string     `json:"source"`
	SourceVersion string     `json:"source_version,omitempty"`
	SourceSeq     uint64     `json:"source_seq,omitempty"`
	Text          string     `json:"text,omitempty"`
	Due           *time.Time `json:"due,omitempty"`
	Revision      int64      `json:"revision"`
	RecordedAt    time.Time  `json:"recorded_at"`
}

type memoryEntry struct {
	ID            string             `json:"id"`
	Workspace     string             `json:"workspace"`
	Kind          string             `json:"kind,omitempty"`
	Scope         string             `json:"scope,omitempty"`
	Trust         string             `json:"trust,omitempty"`
	SessionID     string             `json:"session_id,omitempty"`
	Text          string             `json:"text"`
	Source        string             `json:"source"`
	SourceVersion string             `json:"source_version,omitempty"`
	SourceSeq     uint64             `json:"source_seq,omitempty"`
	Due           *time.Time         `json:"due,omitempty"`
	ObservedAt    *time.Time         `json:"observed_at,omitempty"`
	ValidFrom     *time.Time         `json:"valid_from,omitempty"`
	ValidUntil    *time.Time         `json:"valid_until,omitempty"`
	Confidence    float64            `json:"confidence,omitempty"`
	Entities      []string           `json:"entities,omitempty"`
	Tags          []string           `json:"tags,omitempty"`
	Links         []memoryLink       `json:"links,omitempty"`
	Supersedes    string             `json:"supersedes,omitempty"`
	SupersededBy  string             `json:"superseded_by,omitempty"`
	PriorSources  []memoryProvenance `json:"prior_sources,omitempty"`
	Revision      int64              `json:"revision"`
	CreatedAt     time.Time          `json:"created_at"`
	UpdatedAt     time.Time          `json:"updated_at"`
	DeletedAt     *time.Time         `json:"deleted_at,omitempty"`
}

type MemorySourceRecord struct {
	Key        string     `json:"key"`
	Workspace  string     `json:"workspace,omitempty"`
	Source     string     `json:"source,omitempty"`
	Version    uint64     `json:"version"`
	Tombstoned bool       `json:"tombstoned,omitempty"`
	UpdatedAt  time.Time  `json:"updated_at"`
	DeletedAt  *time.Time `json:"deleted_at,omitempty"`
}

type MemoryProvenanceChain struct {
	EntryID        string             `json:"entry_id"`
	Workspace      string             `json:"workspace"`
	CurrentSource  string             `json:"current_source"`
	SourceVersion  string             `json:"source_version,omitempty"`
	SourceSeq      uint64             `json:"source_seq"`
	CurrentText    string             `json:"current_text"`
	CurrentDue     *time.Time         `json:"current_due,omitempty"`
	Revision       int64              `json:"revision"`
	Supersedes     string             `json:"supersedes,omitempty"`
	SupersededBy   string             `json:"superseded_by,omitempty"`
	PriorSources   []memoryProvenance `json:"prior_sources"`
	SourceVersions map[string]uint64  `json:"source_versions"`
}

type MemoryEntryInput struct {
	Workspace     string       `json:"workspace"`
	Kind          string       `json:"kind,omitempty"`
	Scope         string       `json:"scope,omitempty"`
	Trust         string       `json:"trust,omitempty"`
	SessionID     string       `json:"session_id,omitempty"`
	Temporary     bool         `json:"temporary,omitempty"`
	Text          string       `json:"text"`
	Source        string       `json:"source"`
	SourceVersion string       `json:"source_version,omitempty"`
	Due           *time.Time   `json:"due,omitempty"`
	ObservedAt    *time.Time   `json:"observed_at,omitempty"`
	ValidFrom     *time.Time   `json:"valid_from,omitempty"`
	ValidUntil    *time.Time   `json:"valid_until,omitempty"`
	Confidence    float64      `json:"confidence,omitempty"`
	Entities      []string     `json:"entities,omitempty"`
	Tags          []string     `json:"tags,omitempty"`
	Links         []memoryLink `json:"links,omitempty"`
	Supersedes    string       `json:"supersedes,omitempty"`
}

type MemoryEntryUpdate struct {
	Text          string       `json:"text"`
	Source        string       `json:"source,omitempty"`
	SourceVersion string       `json:"source_version,omitempty"`
	Kind          string       `json:"kind,omitempty"`
	Scope         string       `json:"scope,omitempty"`
	Trust         string       `json:"trust,omitempty"`
	HasDue        bool         `json:"-"`
	Due           *time.Time   `json:"due,omitempty"`
	HasValidFrom  bool         `json:"-"`
	ValidFrom     *time.Time   `json:"valid_from,omitempty"`
	HasValidUntil bool         `json:"-"`
	ValidUntil    *time.Time   `json:"valid_until,omitempty"`
	HasConfidence bool         `json:"-"`
	Confidence    float64      `json:"confidence,omitempty"`
	Entities      []string     `json:"entities,omitempty"`
	Tags          []string     `json:"tags,omitempty"`
	Links         []memoryLink `json:"links,omitempty"`
}

type MemorySearchQuery struct {
	Workspace      string
	Query          string
	Kind           string
	Source         string
	Entity         string
	Tag            string
	SessionID      string
	At             *time.Time
	From           *time.Time
	To             *time.Time
	DueOnly        bool
	IncludeExpired bool
}

type ForgetReport struct {
	Workspace            string   `json:"workspace"`
	Source               string   `json:"source,omitempty"`
	SourceKey            string   `json:"source_key"`
	NewVersion           uint64   `json:"new_version"`
	ForgottenEntries     []string `json:"forgotten_entries"`
	InvalidatedDerived   []string `json:"invalidated_derived"`
	WithdrawnCommitments []string `json:"withdrawn_commitments"`
}

type MemoryRebuildReport struct {
	IndexedEntries      int `json:"indexed_entries"`
	IndexedDerived      int `json:"indexed_derived"`
	PurgedDerived       int `json:"purged_derived"`
	PurgedTombstones    int `json:"purged_tombstones"`
	ActiveCommitments   int `json:"active_commitments"`
	PreservedSourceKeys int `json:"preserved_source_keys"`
}

type memorySourceChange struct {
	Key       string
	Workspace string
	Source    string
	Version   uint64
	Forgotten bool
}

type memoryDisk struct {
	Version     int                           `json:"version,omitempty"`
	Entries     []memoryEntry                 `json:"entries"`
	Sources     map[string]MemorySourceRecord `json:"sources,omitempty"`
	Derived     []MemoryDerived               `json:"derived,omitempty"`
	Commitments []Commitment                  `json:"commitments,omitempty"`
	Grants      []MemoryRetrievalGrant        `json:"grants,omitempty"`
}

type memoryIndex struct {
	entryTokens   map[string]map[string]struct{}
	derivedTokens map[string]map[string]struct{}
	tombstoned    map[string]struct{}
}

type memorySnapshotState struct {
	entries     map[string]memoryEntry
	sources     map[string]MemorySourceRecord
	derived     map[string]MemoryDerived
	commitments map[string]Commitment
	grants      map[string]MemoryRetrievalGrant
}

type memoryHandler struct {
	mu          sync.Mutex
	dir         string
	path        string
	now         func() time.Time
	entries     map[string]memoryEntry
	tempEntries map[string]map[string]memoryEntry
	sources     map[string]MemorySourceRecord
	derived     map[string]MemoryDerived
	commitments map[string]Commitment
	grants      map[string]MemoryRetrievalGrant
	index       memoryIndex

	policyStore     *policy.Store
	initiative      *InitiativeEngine
	onSourceChanged func(changes []memorySourceChange)
}

// newMemoryHandler creates an isolated, durable memory API under dir.
func newMemoryHandler(dir string) (http.Handler, error) {
	return openMemoryHandler(dir, nil)
}

// openMemoryHandler creates the concrete durable memory handler with an optional clock.
func openMemoryHandler(dir string, now func() time.Time) (*memoryHandler, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("memory directory is required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve memory directory: %w", err)
	}
	if err := coordPrepareDataDir(abs); err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	h := &memoryHandler{
		dir:         abs,
		path:        filepath.Join(abs, "memory.json"),
		now:         now,
		entries:     make(map[string]memoryEntry),
		tempEntries: make(map[string]map[string]memoryEntry),
		sources:     make(map[string]MemorySourceRecord),
		derived:     make(map[string]MemoryDerived),
		commitments: make(map[string]Commitment),
		grants:      make(map[string]MemoryRetrievalGrant),
		index:       newMemoryIndex(),
	}
	fi, err := os.Lstat(h.path)
	if err == nil {
		if err := coordCheckOwnedRegularFile(fi, "memory file"); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(h.path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return nil, fmt.Errorf("open memory file: %w", err)
		}
		defer f.Close()
		opened, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if err := coordCheckOwnedRegularFile(opened, "memory file"); err != nil {
			return nil, err
		}
		dec := json.NewDecoder(io.LimitReader(f, memoryFileLimit+1))
		var disk memoryDisk
		if err := dec.Decode(&disk); err != nil {
			return nil, fmt.Errorf("decode memory file: %w", err)
		}
		if opened.Size() > memoryFileLimit || dec.Decode(new(any)) != io.EOF {
			return nil, errors.New("invalid memory file size or trailing data")
		}
		migrated := false
		for k, s := range disk.Sources {
			if k == "" || s.Key == "" {
				continue
			}
			targetKey := k
			if hashed, ws, _, ok := migrateLegacyLogicalSourceKey(k, s.Workspace, s.Source); ok {
				migrated = true
				targetKey = hashed
				s.Key = hashed
				if s.Workspace == "" {
					s.Workspace = ws
				}
			}
			if s.Tombstoned && s.Source != "" {
				s.Source = ""
				migrated = true
			}
			mergeMemorySourceRecord(h.sources, targetKey, s)
		}
		for _, e := range disk.Entries {
			if _, ok := h.entries[e.ID]; ok {
				return nil, errors.New("duplicate memory id")
			}
			if e.ID == "" || e.Workspace == "" {
				return nil, errors.New("memory file contains invalid entry")
			}
			h.entries[e.ID] = cloneMemoryEntry(e)
			h.ensureLegacyEntrySourcesLocked(e)
		}
		for _, d := range disk.Derived {
			if d.ID == "" || d.Workspace == "" {
				return nil, errors.New("memory file contains invalid derived record")
			}
			if _, ok := h.derived[d.ID]; ok {
				return nil, errors.New("duplicate derived id")
			}
			cloned := cloneMemoryDerived(d)
			if newSV, changed := migrateSourceVersionMap(cloned.SourceVersions, cloned.Workspace); changed {
				cloned.SourceVersions = newSV
				migrated = true
			}
			h.derived[d.ID] = cloned
		}
		for _, c := range disk.Commitments {
			if c.ID == "" || c.Workspace == "" {
				return nil, errors.New("memory file contains invalid commitment")
			}
			if _, ok := h.commitments[c.ID]; ok {
				return nil, errors.New("duplicate commitment id")
			}
			cloned := cloneCommitment(c)
			for i := range cloned.Evidence {
				ev := &cloned.Evidence[i]
				if hashed, _, _, ok := migrateLegacyLogicalSourceKey(ev.SourceKey, cloned.Workspace, ev.Source); ok {
					ev.SourceKey = hashed
					migrated = true
				}
				if hashed, _, _, ok := migrateLegacyLogicalSourceKey(ev.SupersedesKey, cloned.Workspace, ev.SupersedesSource); ok {
					ev.SupersedesKey = hashed
					migrated = true
				}
			}
			if newSV, changed := migrateSourceVersionMap(cloned.SourceVersions, cloned.Workspace); changed {
				cloned.SourceVersions = newSV
				migrated = true
			}
			h.commitments[c.ID] = cloned
		}
		for _, g := range disk.Grants {
			if g.ID == "" || g.Workspace == "" {
				return nil, errors.New("memory file contains invalid retrieval grant")
			}
			if _, ok := h.grants[g.ID]; ok {
				return nil, errors.New("duplicate retrieval grant id")
			}
			h.grants[g.ID] = cloneMemoryGrant(g)
		}
		if migrated {
			h.rebuildIndexMemoryLocked()
			if err := h.persistLocked(); err != nil {
				return nil, fmt.Errorf("persist migrated memory file: %w", err)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat memory file: %w", err)
	}
	h.rebuildIndexMemoryLocked()

	initEngine, err := newInitiativeEngine(abs, h, nil, now)
	if err != nil {
		return nil, err
	}
	h.initiative = initEngine
	h.onSourceChanged = initEngine.handleMemorySourceChanges
	return h, nil
}

// addSourceChangedHook chains fn onto h.onSourceChanged so every source change
// (including forgets via any HTTP path variant or programmatic call) invokes fn
// strictly after h.mu is released.
func (h *memoryHandler) addSourceChangedHook(fn func(changes []memorySourceChange)) {
	if h == nil || fn == nil {
		return
	}
	h.mu.Lock()
	prev := h.onSourceChanged
	h.onSourceChanged = func(changes []memorySourceChange) {
		if prev != nil {
			prev(changes)
		}
		fn(changes)
	}
	h.mu.Unlock()
}

// memoryHandlerFromHTTP extracts the concrete *memoryHandler when callers hold http.Handler.
func memoryHandlerFromHTTP(h http.Handler) (*memoryHandler, bool) {
	mh, ok := h.(*memoryHandler)
	return mh, ok
}

// memoryAttachPolicyStore wires a policy.Store into a memory http.Handler and its initiative engine.
func memoryAttachPolicyStore(h http.Handler, ps *policy.Store) error {
	mh, ok := memoryHandlerFromHTTP(h)
	if !ok {
		return errors.New("unsupported memory handler")
	}
	mh.AttachPolicyStore(ps)
	return nil
}

// memoryInitiative returns the InitiativeEngine bound to a memory http.Handler.
func memoryInitiative(h http.Handler) (*InitiativeEngine, bool) {
	mh, ok := memoryHandlerFromHTTP(h)
	if !ok || mh.initiative == nil {
		return nil, false
	}
	return mh.initiative, true
}

func (h *memoryHandler) SetClock(now func() time.Time) {
	if now == nil {
		now = time.Now
	}
	h.mu.Lock()
	h.now = now
	initEngine := h.initiative
	h.mu.Unlock()
	if initEngine != nil {
		initEngine.SetClock(now)
	}
}

func (h *memoryHandler) AttachPolicyStore(ps *policy.Store) {
	h.mu.Lock()
	h.policyStore = ps
	sources := make([]MemorySourceRecord, 0, len(h.sources))
	for _, s := range h.sources {
		sources = append(sources, s)
	}
	initEngine := h.initiative
	h.mu.Unlock()

	if ps != nil {
		for _, s := range sources {
			if s.Version > 0 {
				_ = ps.SetSourceVersion(s.Key, s.Version)
			}
		}
	}
	if initEngine != nil {
		initEngine.AttachPolicyStore(ps)
	}
}

func (h *memoryHandler) Initiative() *InitiativeEngine {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.initiative
}

func (h *memoryHandler) nowUTC() time.Time {
	if h.now != nil {
		return h.now().UTC()
	}
	return time.Now().UTC()
}

func (h *memoryHandler) ensureLegacyEntrySourcesLocked(e memoryEntry) {
	ek := memoryEntrySourceKey(e.ID)
	if _, ok := h.sources[ek]; !ok {
		ver := uint64(e.Revision)
		if ver == 0 {
			ver = 1
		}
		src := e.Source
		if e.DeletedAt != nil {
			src = ""
		}
		h.sources[ek] = MemorySourceRecord{
			Key:        ek,
			Workspace:  e.Workspace,
			Source:     src,
			Version:    ver,
			Tombstoned: e.DeletedAt != nil,
			UpdatedAt:  e.UpdatedAt,
			DeletedAt:  cloneTimePtr(e.DeletedAt),
		}
	}
	if e.DeletedAt == nil && e.Source != "" {
		sk := memoryLogicalSourceKey(e.Workspace, e.Source)
		if _, ok := h.sources[sk]; !ok {
			ver := e.SourceSeq
			if ver == 0 {
				ver = 1
			}
			h.sources[sk] = MemorySourceRecord{
				Key:       sk,
				Workspace: e.Workspace,
				Source:    e.Source,
				Version:   ver,
				UpdatedAt: e.UpdatedAt,
			}
		}
	}
}

func (h *memoryHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if p == "/api/memory" || p == "/api/memory/" {
		switch r.Method {
		case http.MethodGet:
			h.list(w, r)
		case http.MethodPost:
			h.create(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return
	}

	if p == "/api/memory/initiative" || strings.HasPrefix(p, "/api/memory/initiative/") {
		if h.initiative == nil {
			coordWriteJSONError(w, http.StatusNotFound, "not found")
			return
		}
		h.initiative.ServeHTTP(w, r)
		return
	}

	rest := strings.Trim(strings.TrimPrefix(p, "/api/memory/"), "/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || parts[0] == "" {
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}

	switch parts[0] {
	case "sources":
		h.handleSourcesHTTP(w, r, parts[1:])
		return
	case "rebuild":
		h.handleRebuildHTTP(w, r, parts[1:])
		return
	case "sessions":
		h.handleSessionsHTTP(w, r, parts[1:])
		return
	case "derived":
		h.handleDerivedHTTP(w, r, parts[1:])
		return
	case "snapshot":
		h.handleSnapshotHTTP(w, r, parts[1:])
		return
	case "grants":
		h.handleGrantsHTTP(w, r, parts[1:])
		return
	case "retrieve":
		h.handleRetrieveHTTP(w, r, parts[1:])
		return
	case "commitments":
		h.handleCommitmentsHTTP(w, r, parts[1:])
		return
	}

	if len(parts) != 2 {
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	switch parts[1] {
	case "provenance":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handleProvenanceHTTP(w, r, parts[0])
	case "update":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.update(w, r, parts[0])
	case "delete":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.delete(w, r, parts[0])
	default:
		coordWriteJSONError(w, http.StatusNotFound, "not found")
	}
}

func (h *memoryHandler) list(w http.ResponseWriter, r *http.Request) {
	qVals := r.URL.Query()
	workspace := strings.TrimSpace(qVals.Get("workspace"))
	if workspace == "" {
		coordWriteJSONError(w, http.StatusBadRequest, "workspace is required")
		return
	}
	var atPtr, fromPtr, toPtr *time.Time
	if raw := strings.TrimSpace(qVals.Get("at")); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			coordWriteJSONError(w, http.StatusBadRequest, "at must be RFC3339")
			return
		}
		tu := t.UTC()
		atPtr = &tu
	}
	if raw := strings.TrimSpace(qVals.Get("from")); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			coordWriteJSONError(w, http.StatusBadRequest, "from must be RFC3339")
			return
		}
		tu := t.UTC()
		fromPtr = &tu
	}
	if raw := strings.TrimSpace(qVals.Get("to")); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			coordWriteJSONError(w, http.StatusBadRequest, "to must be RFC3339")
			return
		}
		tu := t.UTC()
		toPtr = &tu
	}
	dueOnly := strings.EqualFold(strings.TrimSpace(qVals.Get("due_only")), "true") || strings.TrimSpace(qVals.Get("due_only")) == "1"
	includeExpired := strings.EqualFold(strings.TrimSpace(qVals.Get("include_expired")), "true") || strings.TrimSpace(qVals.Get("include_expired")) == "1"

	items, _, err := h.Search(MemorySearchQuery{
		Workspace:      workspace,
		Query:          qVals.Get("q"),
		Kind:           qVals.Get("kind"),
		Source:         qVals.Get("source"),
		Entity:         qVals.Get("entity"),
		Tag:            qVals.Get("tag"),
		SessionID:      qVals.Get("session"),
		At:             atPtr,
		From:           fromPtr,
		To:             toPtr,
		DueOnly:        dueOnly,
		IncludeExpired: includeExpired,
	})
	if err != nil {
		h.writeMemoryError(w, err)
		return
	}
	coordWriteJSON(w, http.StatusOK, items)
}

type memoryRequest struct {
	Workspace     string       `json:"workspace"`
	Kind          string       `json:"kind"`
	Scope         string       `json:"scope"`
	Trust         string       `json:"trust"`
	SessionID     string       `json:"session_id"`
	Temporary     bool         `json:"temporary"`
	Text          string       `json:"text"`
	Source        string       `json:"source"`
	SourceVersion string       `json:"source_version"`
	Due           *string      `json:"due"`
	ObservedAt    *string      `json:"observed_at"`
	ValidFrom     *string      `json:"valid_from"`
	ValidUntil    *string      `json:"valid_until"`
	Confidence    *float64     `json:"confidence"`
	Entities      []string     `json:"entities"`
	Tags          []string     `json:"tags"`
	Links         []memoryLink `json:"links"`
	Supersedes    string       `json:"supersedes"`
	Revision      int64        `json:"revision"`
}

func (h *memoryHandler) create(w http.ResponseWriter, r *http.Request) {
	var req memoryRequest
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
	validFrom, err := memoryDue(req.ValidFrom)
	if err != nil {
		coordWriteJSONError(w, http.StatusBadRequest, "valid_from must be RFC3339")
		return
	}
	validUntil, err := memoryDue(req.ValidUntil)
	if err != nil {
		coordWriteJSONError(w, http.StatusBadRequest, "valid_until must be RFC3339")
		return
	}
	conf := 0.0
	if req.Confidence != nil {
		conf = *req.Confidence
	}
	entry, err := h.CreateEntry(MemoryEntryInput{
		Workspace:     req.Workspace,
		Kind:          req.Kind,
		Scope:         req.Scope,
		Trust:         req.Trust,
		SessionID:     req.SessionID,
		Temporary:     req.Temporary,
		Text:          req.Text,
		Source:        req.Source,
		SourceVersion: req.SourceVersion,
		Due:           due,
		ObservedAt:    obsAt,
		ValidFrom:     validFrom,
		ValidUntil:    validUntil,
		Confidence:    conf,
		Entities:      req.Entities,
		Tags:          req.Tags,
		Links:         req.Links,
		Supersedes:    req.Supersedes,
	})
	if err != nil {
		h.writeMemoryError(w, err)
		return
	}
	coordWriteJSON(w, http.StatusCreated, entry)
}

func (h *memoryHandler) update(w http.ResponseWriter, r *http.Request, id string) {
	var req memoryRequest
	if err := coordDecodeJSONBody(w, r, memoryMaxBody, &req); err != nil {
		coordWriteDecodeError(w, err)
		return
	}
	if req.Revision < 1 {
		coordWriteJSONError(w, http.StatusBadRequest, "revision is required")
		return
	}
	upd := MemoryEntryUpdate{
		Text:          req.Text,
		Source:        req.Source,
		SourceVersion: req.SourceVersion,
		Kind:          req.Kind,
		Scope:         req.Scope,
		Trust:         req.Trust,
		Entities:      req.Entities,
		Tags:          req.Tags,
		Links:         req.Links,
	}
	if req.Due != nil {
		due, err := memoryDue(req.Due)
		if err != nil {
			coordWriteJSONError(w, http.StatusBadRequest, "due must be RFC3339")
			return
		}
		upd.HasDue = true
		upd.Due = due
	}
	if req.ValidFrom != nil {
		vf, err := memoryDue(req.ValidFrom)
		if err != nil {
			coordWriteJSONError(w, http.StatusBadRequest, "valid_from must be RFC3339")
			return
		}
		upd.HasValidFrom = true
		upd.ValidFrom = vf
	}
	if req.ValidUntil != nil {
		vu, err := memoryDue(req.ValidUntil)
		if err != nil {
			coordWriteJSONError(w, http.StatusBadRequest, "valid_until must be RFC3339")
			return
		}
		upd.HasValidUntil = true
		upd.ValidUntil = vu
	}
	if req.Confidence != nil {
		upd.HasConfidence = true
		upd.Confidence = *req.Confidence
	}
	entry, err := h.UpdateEntry(id, req.Revision, upd)
	if err != nil {
		h.writeMemoryError(w, err)
		return
	}
	coordWriteJSON(w, http.StatusOK, entry)
}

func (h *memoryHandler) delete(w http.ResponseWriter, r *http.Request, id string) {
	var req memoryRequest
	if err := coordDecodeJSONBody(w, r, memoryMaxBody, &req); err != nil {
		coordWriteDecodeError(w, err)
		return
	}
	if req.Revision < 1 {
		coordWriteJSONError(w, http.StatusBadRequest, "revision is required")
		return
	}
	if err := h.ForgetEntry(id, req.Revision); err != nil {
		h.writeMemoryError(w, err)
		return
	}
	coordWriteJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (h *memoryHandler) handleProvenanceHTTP(w http.ResponseWriter, r *http.Request, id string) {
	chain, err := h.EntryProvenance(id)
	if err != nil {
		h.writeMemoryError(w, err)
		return
	}
	coordWriteJSON(w, http.StatusOK, chain)
}

func (h *memoryHandler) handleSourcesHTTP(w http.ResponseWriter, r *http.Request, sub []string) {
	if len(sub) == 0 {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		ws := strings.TrimSpace(r.URL.Query().Get("workspace"))
		coordWriteJSON(w, http.StatusOK, h.ListSources(ws))
		return
	}
	if len(sub) == 1 && sub[0] == "forget" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var req struct {
			Workspace string `json:"workspace"`
			Source    string `json:"source"`
		}
		if err := coordDecodeJSONBody(w, r, memoryMaxBody, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		rep, err := h.ForgetSource(req.Workspace, req.Source)
		if err != nil {
			h.writeMemoryError(w, err)
			return
		}
		coordWriteJSON(w, http.StatusOK, rep)
		return
	}
	coordWriteJSONError(w, http.StatusNotFound, "not found")
}

func (h *memoryHandler) handleRebuildHTTP(w http.ResponseWriter, r *http.Request, sub []string) {
	if len(sub) != 0 {
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	rep, err := h.RebuildIndex()
	if err != nil {
		h.writeMemoryError(w, err)
		return
	}
	coordWriteJSON(w, http.StatusOK, rep)
}

func (h *memoryHandler) handleSessionsHTTP(w http.ResponseWriter, r *http.Request, sub []string) {
	if len(sub) != 2 || sub[0] == "" || sub[1] != "clear" {
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	cleared := h.EndTemporarySession(sub[0])
	coordWriteJSON(w, http.StatusOK, map[string]any{"cleared": cleared, "session_id": sub[0]})
}

func (h *memoryHandler) writeMemoryError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrMemoryNotFound):
		coordWriteJSONError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrMemoryConflict), errors.Is(err, ErrStaleSource):
		coordWriteJSONError(w, http.StatusConflict, err.Error())
	case errors.Is(err, ErrRetrievalDenied):
		coordWriteJSONError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrMemoryInvalid):
		coordWriteJSONError(w, http.StatusBadRequest, err.Error())
	default:
		coordWriteJSONError(w, http.StatusInternalServerError, "could not save memory")
	}
}

// CreateEntry creates a durable or temporary-session memory entry with source-version tracking.
func (h *memoryHandler) CreateEntry(req MemoryEntryInput) (memoryEntry, error) {
	ws := strings.TrimSpace(req.Workspace)
	text := strings.TrimSpace(req.Text)
	source := strings.TrimSpace(req.Source)
	if ws == "" || text == "" || source == "" {
		return memoryEntry{}, fmt.Errorf("%w: workspace, text, and source are required", ErrMemoryInvalid)
	}
	if memoryHasNUL(ws, text, source, req.SourceVersion, req.SessionID, req.Supersedes) {
		return memoryEntry{}, fmt.Errorf("%w: NUL byte not allowed", ErrMemoryInvalid)
	}
	kind, err := memoryNormalizeKind(req.Kind)
	if err != nil {
		return memoryEntry{}, err
	}
	scope, err := memoryNormalizeScope(req.Scope)
	if err != nil {
		return memoryEntry{}, err
	}
	trust, err := memoryNormalizeTrust(req.Trust)
	if err != nil {
		return memoryEntry{}, err
	}
	sessionID := strings.TrimSpace(req.SessionID)
	if req.Temporary || scope == memoryScopeTemporary {
		scope = memoryScopeTemporary
		if sessionID == "" {
			return memoryEntry{}, fmt.Errorf("%w: session_id is required for temporary memory", ErrMemoryInvalid)
		}
	}
	if req.ValidFrom != nil && req.ValidUntil != nil && req.ValidUntil.Before(*req.ValidFrom) {
		return memoryEntry{}, fmt.Errorf("%w: valid_until cannot precede valid_from", ErrMemoryInvalid)
	}
	if req.Confidence < 0 || req.Confidence > 1 {
		return memoryEntry{}, fmt.Errorf("%w: confidence must be between 0 and 1", ErrMemoryInvalid)
	}

	id, err := memoryID()
	if err != nil {
		return memoryEntry{}, err
	}

	h.mu.Lock()
	now := h.nowUTC()
	sk := memoryLogicalSourceKey(ws, source)
	if existingSrc, ok := h.sources[sk]; ok && existingSrc.Tombstoned {
		h.mu.Unlock()
		return memoryEntry{}, fmt.Errorf("%w: source %q was forgotten", ErrStaleSource, source)
	}

	e := memoryEntry{
		ID:            id,
		Workspace:     ws,
		Kind:          kind,
		Scope:         scope,
		Trust:         trust,
		SessionID:     sessionID,
		Text:          text,
		Source:        source,
		SourceVersion: strings.TrimSpace(req.SourceVersion),
		Due:           cloneTimePtr(req.Due),
		ObservedAt:    cloneTimePtr(req.ObservedAt),
		ValidFrom:     cloneTimePtr(req.ValidFrom),
		ValidUntil:    cloneTimePtr(req.ValidUntil),
		Confidence:    req.Confidence,
		Entities:      memoryCleanStringSlice(req.Entities),
		Tags:          memoryCleanStringSlice(req.Tags),
		Links:         memoryCleanLinks(req.Links),
		Supersedes:    strings.TrimSpace(req.Supersedes),
		Revision:      1,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if e.ObservedAt == nil {
		t := now
		e.ObservedAt = &t
	}

	// Temporary session entries stay purely in memory and never touch durable state.
	if scope == memoryScopeTemporary {
		if h.tempEntries[sessionID] == nil {
			h.tempEntries[sessionID] = make(map[string]memoryEntry)
		}
		h.tempEntries[sessionID][id] = cloneMemoryEntry(e)
		h.mu.Unlock()
		return e, nil
	}

	snap := h.snapshotPersistentLocked()

	if e.Supersedes != "" {
		prev, ok := h.entries[e.Supersedes]
		if !ok || prev.DeletedAt != nil || prev.Workspace != ws {
			h.mu.Unlock()
			return memoryEntry{}, fmt.Errorf("%w: superseded entry not found in workspace", ErrMemoryInvalid)
		}
		prev.SupersededBy = id
		prev.UpdatedAt = now
		prev.Revision++
		h.entries[prev.ID] = prev
		h.bumpSourceLocked(memoryEntrySourceKey(prev.ID), ws, prev.Source, now, false)
	}

	srcRec := h.ensureOrBumpLogicalSourceLocked(ws, source, now, false)
	e.SourceSeq = srcRec.Version
	ek := memoryEntrySourceKey(id)
	entrySrc := h.bumpSourceLocked(ek, ws, source, now, false)

	h.entries[id] = cloneMemoryEntry(e)
	h.indexEntryLocked(e)

	if err := h.persistLocked(); err != nil {
		h.restorePersistentLocked(snap)
		h.mu.Unlock()
		return memoryEntry{}, err
	}

	changes := []memorySourceChange{
		{Key: ek, Workspace: ws, Source: source, Version: entrySrc.Version},
		{Key: sk, Workspace: ws, Source: source, Version: srcRec.Version},
	}
	ps := h.policyStore
	cb := h.onSourceChanged
	h.mu.Unlock()

	h.notifySourceChanges(ps, cb, changes)
	return e, nil
}

// UpdateEntry corrects or updates an existing memory entry while recording prior provenance.
func (h *memoryHandler) UpdateEntry(id string, rev int64, req MemoryEntryUpdate) (memoryEntry, error) {
	if rev < 1 {
		return memoryEntry{}, fmt.Errorf("%w: revision is required", ErrMemoryInvalid)
	}
	text := strings.TrimSpace(req.Text)
	if text == "" {
		return memoryEntry{}, fmt.Errorf("%w: text is required", ErrMemoryInvalid)
	}
	if memoryHasNUL(text, req.Source, req.SourceVersion, req.Kind, req.Scope, req.Trust) {
		return memoryEntry{}, fmt.Errorf("%w: NUL byte not allowed", ErrMemoryInvalid)
	}

	h.mu.Lock()
	old, ok := h.entries[id]
	if !ok || old.DeletedAt != nil {
		h.mu.Unlock()
		return memoryEntry{}, ErrMemoryNotFound
	}
	if old.Revision != rev {
		h.mu.Unlock()
		return memoryEntry{}, ErrMemoryConflict
	}

	next := cloneMemoryEntry(old)
	if req.Kind != "" {
		k, err := memoryNormalizeKind(req.Kind)
		if err != nil {
			h.mu.Unlock()
			return memoryEntry{}, err
		}
		next.Kind = k
	}
	if req.Scope != "" {
		sc, err := memoryNormalizeScope(req.Scope)
		if err != nil {
			h.mu.Unlock()
			return memoryEntry{}, err
		}
		if sc == memoryScopeTemporary {
			h.mu.Unlock()
			return memoryEntry{}, fmt.Errorf("%w: cannot convert persistent entry to temporary", ErrMemoryInvalid)
		}
		next.Scope = sc
	}
	if req.Trust != "" {
		tr, err := memoryNormalizeTrust(req.Trust)
		if err != nil {
			h.mu.Unlock()
			return memoryEntry{}, err
		}
		next.Trust = tr
	}

	now := h.nowUTC()
	newSource := strings.TrimSpace(req.Source)
	if newSource != "" {
		newSK := memoryLogicalSourceKey(old.Workspace, newSource)
		if existingSrc, exists := h.sources[newSK]; exists && existingSrc.Tombstoned {
			h.mu.Unlock()
			return memoryEntry{}, fmt.Errorf("%w: source %q was forgotten", ErrStaleSource, newSource)
		}
	}

	// Preserve prior provenance so SC-5 can locate the prior source before forgetting.
	next.PriorSources = append(next.PriorSources, memoryProvenance{
		Source:        old.Source,
		SourceVersion: old.SourceVersion,
		SourceSeq:     old.SourceSeq,
		Text:          old.Text,
		Due:           cloneTimePtr(old.Due),
		Revision:      old.Revision,
		RecordedAt:    old.UpdatedAt,
	})

	next.Text = text
	if newSource != "" {
		next.Source = newSource
	}
	if req.SourceVersion != "" {
		next.SourceVersion = strings.TrimSpace(req.SourceVersion)
	}
	if req.HasDue {
		next.Due = cloneTimePtr(req.Due)
	}
	if req.HasValidFrom {
		next.ValidFrom = cloneTimePtr(req.ValidFrom)
	}
	if req.HasValidUntil {
		next.ValidUntil = cloneTimePtr(req.ValidUntil)
	}
	if next.ValidFrom != nil && next.ValidUntil != nil && next.ValidUntil.Before(*next.ValidFrom) {
		h.mu.Unlock()
		return memoryEntry{}, fmt.Errorf("%w: valid_until cannot precede valid_from", ErrMemoryInvalid)
	}
	if req.HasConfidence {
		if req.Confidence < 0 || req.Confidence > 1 {
			h.mu.Unlock()
			return memoryEntry{}, fmt.Errorf("%w: confidence must be between 0 and 1", ErrMemoryInvalid)
		}
		next.Confidence = req.Confidence
	}
	if req.Entities != nil {
		next.Entities = memoryCleanStringSlice(req.Entities)
	}
	if req.Tags != nil {
		next.Tags = memoryCleanStringSlice(req.Tags)
	}
	if req.Links != nil {
		next.Links = memoryCleanLinks(req.Links)
	}

	snap := h.snapshotPersistentLocked()

	next.Revision++
	next.UpdatedAt = now
	ek := memoryEntrySourceKey(id)
	entrySrc := h.bumpSourceLocked(ek, next.Workspace, next.Source, now, false)
	oldSK := memoryLogicalSourceKey(old.Workspace, old.Source)
	newSK := memoryLogicalSourceKey(next.Workspace, next.Source)
	changes := []memorySourceChange{
		{Key: ek, Workspace: next.Workspace, Source: next.Source, Version: entrySrc.Version},
	}
	if newSK == oldSK {
		srcRec := h.bumpSourceLocked(newSK, next.Workspace, next.Source, now, false)
		next.SourceSeq = srcRec.Version
		changes = append(changes, memorySourceChange{Key: newSK, Workspace: next.Workspace, Source: next.Source, Version: srcRec.Version})
	} else {
		oldRec := h.bumpSourceLocked(oldSK, old.Workspace, old.Source, now, false)
		newRec := h.ensureOrBumpLogicalSourceLocked(next.Workspace, next.Source, now, true)
		next.SourceSeq = newRec.Version
		changes = append(changes,
			memorySourceChange{Key: oldSK, Workspace: old.Workspace, Source: old.Source, Version: oldRec.Version},
			memorySourceChange{Key: newSK, Workspace: next.Workspace, Source: next.Source, Version: newRec.Version},
		)
	}

	h.entries[id] = cloneMemoryEntry(next)
	h.removeEntryFromIndexLocked(id)
	h.indexEntryLocked(next)
	h.syncCommitmentsForEntryUpdateLocked(next, entrySrc.Version, now)

	if err := h.persistLocked(); err != nil {
		h.restorePersistentLocked(snap)
		h.mu.Unlock()
		return memoryEntry{}, err
	}

	ps := h.policyStore
	cb := h.onSourceChanged
	h.mu.Unlock()

	h.notifySourceChanges(ps, cb, changes)
	return next, nil
}

// GetEntry retrieves an active (non-deleted) entry by ID.
func (h *memoryHandler) GetEntry(id string) (memoryEntry, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	e, ok := h.entries[id]
	if !ok || e.DeletedAt != nil {
		return memoryEntry{}, false
	}
	return cloneMemoryEntry(e), true
}

// EntryProvenance returns the current and prior provenance history for an active entry.
func (h *memoryHandler) EntryProvenance(id string) (MemoryProvenanceChain, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	e, ok := h.entries[id]
	if !ok || e.DeletedAt != nil {
		return MemoryProvenanceChain{}, ErrMemoryNotFound
	}
	ek := memoryEntrySourceKey(e.ID)
	sk := memoryLogicalSourceKey(e.Workspace, e.Source)
	sv := make(map[string]uint64, 2)
	if rec, exists := h.sources[ek]; exists {
		sv[ek] = rec.Version
	}
	if rec, exists := h.sources[sk]; exists {
		sv[sk] = rec.Version
	}
	priors := make([]memoryProvenance, len(e.PriorSources))
	for i, p := range e.PriorSources {
		priors[i] = p
		priors[i].Due = cloneTimePtr(p.Due)
	}
	return MemoryProvenanceChain{
		EntryID:        e.ID,
		Workspace:      e.Workspace,
		CurrentSource:  e.Source,
		SourceVersion:  e.SourceVersion,
		SourceSeq:      e.SourceSeq,
		CurrentText:    e.Text,
		CurrentDue:     cloneTimePtr(e.Due),
		Revision:       e.Revision,
		Supersedes:     e.Supersedes,
		SupersededBy:   e.SupersededBy,
		PriorSources:   priors,
		SourceVersions: sv,
	}, nil
}

// ForgetEntry forgets a specific entry, tombstones its source version and indexes, invalidates derived records, and withdraws unsupported commitments.
func (h *memoryHandler) ForgetEntry(id string, rev int64) error {
	if rev < 1 {
		return fmt.Errorf("%w: revision is required", ErrMemoryInvalid)
	}
	h.mu.Lock()
	old, ok := h.entries[id]
	if !ok || old.DeletedAt != nil {
		h.mu.Unlock()
		return ErrMemoryNotFound
	}
	if old.Revision != rev {
		h.mu.Unlock()
		return ErrMemoryConflict
	}

	snap := h.snapshotPersistentLocked()
	now := h.nowUTC()

	ek := memoryEntrySourceKey(id)
	sk := memoryLogicalSourceKey(old.Workspace, old.Source)

	scrubbed := old
	scrubbed.Text = ""
	scrubbed.Source = ""
	scrubbed.SourceVersion = ""
	scrubbed.Due = nil
	scrubbed.Entities = nil
	scrubbed.Tags = nil
	scrubbed.Links = nil
	scrubbed.PriorSources = nil
	scrubbed.Supersedes = ""
	scrubbed.SupersededBy = ""
	scrubbed.DeletedAt = &now
	scrubbed.Revision++
	scrubbed.UpdatedAt = now
	h.entries[id] = scrubbed

	// Tombstone index before purge.
	h.tombstoneEntryIndexLocked(id)

	entryRec := h.bumpSourceLocked(ek, old.Workspace, "", now, true)
	otherActive := h.hasOtherActiveEntryWithSourceLocked(old.Workspace, old.Source, id)
	logicalSourceForRec := old.Source
	if !otherActive {
		logicalSourceForRec = ""
	}
	// Bump logical source version so derived results referencing it become stale.
	logicalRec := h.bumpSourceLocked(sk, old.Workspace, logicalSourceForRec, now, false)
	if !otherActive {
		h.scrubSourceRecordPlaintextLocked(sk)
	}

	forgottenKeys := map[string]struct{}{ek: {}}
	bumpedKeys := map[string]struct{}{ek: {}, sk: {}}
	changes := []memorySourceChange{
		{Key: ek, Workspace: old.Workspace, Source: old.Source, Version: entryRec.Version, Forgotten: true},
		{Key: sk, Workspace: old.Workspace, Source: old.Source, Version: logicalRec.Version, Forgotten: true},
	}

	// If no other active entry uses the same logical source, also strip commitments citing only that source.
	if !otherActive {
		forgottenKeys[sk] = struct{}{}
	}
	seenPrior := map[string]struct{}{sk: {}}
	h.cascadePriorSourcesForForgetLocked(old.Workspace, id, old.PriorSources, now, seenPrior, forgottenKeys, bumpedKeys, &changes)

	h.invalidateDerivedForKeysLocked(bumpedKeys, now)
	h.cascadeCommitmentsForForgetLocked(old.Workspace, forgottenKeys, bumpedKeys, now)

	if err := h.persistLocked(); err != nil {
		h.restorePersistentLocked(snap)
		h.mu.Unlock()
		return err
	}

	ps := h.policyStore
	cb := h.onSourceChanged
	h.mu.Unlock()

	h.notifySourceChanges(ps, cb, changes)
	return nil
}

// ForgetSource tombstones an entire logical source in workspace, scrubs all matching entries, invalidates derived results, and withdraws unsupported commitments.
func (h *memoryHandler) ForgetSource(workspace, source string) (ForgetReport, error) {
	ws := strings.TrimSpace(workspace)
	src := strings.TrimSpace(source)
	if ws == "" || src == "" {
		return ForgetReport{}, fmt.Errorf("%w: workspace and source are required", ErrMemoryInvalid)
	}
	if memoryHasNUL(ws, src) {
		return ForgetReport{}, fmt.Errorf("%w: NUL byte not allowed", ErrMemoryInvalid)
	}

	h.mu.Lock()
	snap := h.snapshotPersistentLocked()
	now := h.nowUTC()

	sk := memoryLogicalSourceKey(ws, src)
	logicalRec := h.bumpSourceLocked(sk, ws, "", now, true)

	forgottenKeys := map[string]struct{}{sk: {}}
	bumpedKeys := map[string]struct{}{sk: {}}
	changes := []memorySourceChange{
		{Key: sk, Workspace: ws, Source: src, Version: logicalRec.Version, Forgotten: true},
	}
	forgottenEntries := make([]string, 0)
	seenPrior := map[string]struct{}{sk: {}}
	var forgottenPriorSources []memoryProvenance

	for id, e := range h.entries {
		if e.DeletedAt != nil || e.Workspace != ws {
			continue
		}
		if e.Source == src {
			ek := memoryEntrySourceKey(id)
			scrubbed := e
			scrubbed.Text = ""
			scrubbed.Source = ""
			scrubbed.SourceVersion = ""
			scrubbed.Due = nil
			scrubbed.Entities = nil
			scrubbed.Tags = nil
			scrubbed.Links = nil
			scrubbed.PriorSources = nil
			scrubbed.Supersedes = ""
			scrubbed.SupersededBy = ""
			scrubbed.DeletedAt = &now
			scrubbed.Revision++
			scrubbed.UpdatedAt = now
			h.entries[id] = scrubbed
			h.tombstoneEntryIndexLocked(id)

			er := h.bumpSourceLocked(ek, ws, "", now, true)
			forgottenKeys[ek] = struct{}{}
			bumpedKeys[ek] = struct{}{}
			forgottenEntries = append(forgottenEntries, id)
			changes = append(changes, memorySourceChange{Key: ek, Workspace: ws, Source: src, Version: er.Version, Forgotten: true})
			forgottenPriorSources = append(forgottenPriorSources, e.PriorSources...)
			continue
		}
		// Scrub forgotten source from prior provenance of surviving entries.
		if len(e.PriorSources) > 0 {
			filtered := make([]memoryProvenance, 0, len(e.PriorSources))
			changed := false
			for _, p := range e.PriorSources {
				if p.Source == src {
					changed = true
					continue
				}
				filtered = append(filtered, p)
			}
			if changed {
				e.PriorSources = filtered
				e.Revision++
				e.UpdatedAt = now
				h.entries[id] = e
			}
		}
	}
	sort.Strings(forgottenEntries)
	h.cascadePriorSourcesForForgetLocked(ws, "", forgottenPriorSources, now, seenPrior, forgottenKeys, bumpedKeys, &changes)

	invalidatedDerived := h.invalidateDerivedForKeysLocked(bumpedKeys, now)
	withdrawnCommitments := h.cascadeCommitmentsForForgetLocked(ws, forgottenKeys, bumpedKeys, now)

	if err := h.persistLocked(); err != nil {
		h.restorePersistentLocked(snap)
		h.mu.Unlock()
		return ForgetReport{}, err
	}

	ps := h.policyStore
	cb := h.onSourceChanged
	h.mu.Unlock()

	h.notifySourceChanges(ps, cb, changes)
	return ForgetReport{
		Workspace:            ws,
		Source:               src,
		SourceKey:            sk,
		NewVersion:           logicalRec.Version,
		ForgottenEntries:     forgottenEntries,
		InvalidatedDerived:   invalidatedDerived,
		WithdrawnCommitments: withdrawnCommitments,
	}, nil
}

// EndTemporarySession discards all ephemeral entries belonging to sessionID.
func (h *memoryHandler) EndTemporarySession(sessionID string) int {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	m, ok := h.tempEntries[sid]
	if !ok {
		return 0
	}
	n := len(m)
	delete(h.tempEntries, sid)
	return n
}

// SourceVersion returns the durable version/tombstone record for a source key.
func (h *memoryHandler) SourceVersion(key string) (MemorySourceRecord, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	rec, ok := h.sources[key]
	if !ok {
		return MemorySourceRecord{}, false
	}
	rec.DeletedAt = cloneTimePtr(rec.DeletedAt)
	return rec, true
}

// IsSourceTombstoned reports whether a logical source in workspace has been forgotten.
func (h *memoryHandler) IsSourceTombstoned(workspace, source string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	rec, ok := h.sources[memoryLogicalSourceKey(strings.TrimSpace(workspace), strings.TrimSpace(source))]
	return ok && rec.Tombstoned
}

// ListSources returns durable source version records (optionally filtered by workspace).
func (h *memoryHandler) ListSources(workspace string) []MemorySourceRecord {
	ws := strings.TrimSpace(workspace)
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]MemorySourceRecord, 0, len(h.sources))
	for _, s := range h.sources {
		if ws != "" && s.Workspace != ws {
			continue
		}
		s.DeletedAt = cloneTimePtr(s.DeletedAt)
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// CheckSourceVersions validates that every key in versions is known, non-tombstoned, and matches the current durable version.
func (h *memoryHandler) CheckSourceVersions(versions map[string]uint64) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.checkSourceVersionsLocked(versions)
}

func (h *memoryHandler) checkSourceVersionsLocked(versions map[string]uint64) error {
	if len(versions) == 0 {
		return fmt.Errorf("%w: source_versions must not be empty", ErrStaleSource)
	}
	for k, want := range versions {
		if want == 0 {
			return fmt.Errorf("%w: invalid version 0 for %s", ErrStaleSource, k)
		}
		rec, ok := h.sources[k]
		if !ok || rec.Tombstoned || rec.Version != want {
			return fmt.Errorf("%w: %s", ErrStaleSource, k)
		}
		if strings.HasPrefix(k, "entry:") {
			entryID := strings.TrimPrefix(k, "entry:")
			if e, exists := h.entries[entryID]; !exists || e.DeletedAt != nil {
				return fmt.Errorf("%w: %s", ErrStaleSource, k)
			}
		}
	}
	return nil
}

// Search searches active memory entries by meaning, keyword, time, kind, entity, tag, and provenance.
func (h *memoryHandler) Search(q MemorySearchQuery) ([]memoryEntry, map[string]uint64, error) {
	ws := strings.TrimSpace(q.Workspace)
	if ws == "" {
		return nil, nil, fmt.Errorf("%w: workspace is required", ErrMemoryInvalid)
	}
	kind := ""
	if strings.TrimSpace(q.Kind) != "" {
		var err error
		kind, err = memoryNormalizeKind(q.Kind)
		if err != nil {
			return nil, nil, err
		}
	}
	queryText := strings.TrimSpace(q.Query)
	sourceFilter := strings.TrimSpace(q.Source)
	entityFilter := strings.ToLower(strings.TrimSpace(q.Entity))
	tagFilter := strings.ToLower(strings.TrimSpace(q.Tag))
	sessionID := strings.TrimSpace(q.SessionID)

	h.mu.Lock()
	defer h.mu.Unlock()

	at := h.nowUTC()
	if q.At != nil {
		at = q.At.UTC()
	}

	items := make([]memoryEntry, 0)
	sv := make(map[string]uint64)

	consider := func(e memoryEntry, isTemp bool) {
		if e.DeletedAt != nil || e.Workspace != ws {
			return
		}
		if !isTemp {
			if _, tomb := h.index.tombstoned[e.ID]; tomb {
				return
			}
		}
		if kind != "" && memoryEffectiveKind(e.Kind) != kind {
			return
		}
		if sourceFilter != "" && !strings.EqualFold(e.Source, sourceFilter) && !strings.Contains(strings.ToLower(e.Source), strings.ToLower(sourceFilter)) {
			return
		}
		if !q.IncludeExpired && !memoryTemporallyValid(e, at) {
			return
		}
		if q.DueOnly && e.Due == nil {
			return
		}
		if q.From != nil || q.To != nil {
			if !memoryMatchesTimeWindow(e, q.From, q.To) {
				return
			}
		}
		if entityFilter != "" && !memorySliceContainsFold(e.Entities, entityFilter) {
			return
		}
		if tagFilter != "" && !memorySliceContainsFold(e.Tags, tagFilter) {
			return
		}
		if queryText != "" && !memoryEntryMatchesQuery(e, queryText) {
			return
		}
		items = append(items, cloneMemoryEntry(e))
		if !isTemp {
			ek := memoryEntrySourceKey(e.ID)
			if rec, ok := h.sources[ek]; ok && !rec.Tombstoned {
				sv[ek] = rec.Version
			}
			sk := memoryLogicalSourceKey(e.Workspace, e.Source)
			if rec, ok := h.sources[sk]; ok && !rec.Tombstoned {
				sv[sk] = rec.Version
			}
		}
	}

	for _, e := range h.entries {
		consider(e, false)
	}
	if sessionID != "" {
		for _, e := range h.tempEntries[sessionID] {
			consider(e, true)
		}
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].CreatedAt.Equal(items[j].CreatedAt) {
			return items[i].ID < items[j].ID
		}
		return items[i].CreatedAt.Before(items[j].CreatedAt)
	})
	return items, sv, nil
}

// RebuildIndex purges stale/tombstoned derived records and rebuilds search indexes from active records while preserving durable source tombstones.
func (h *memoryHandler) RebuildIndex() (MemoryRebuildReport, error) {
	h.mu.Lock()
	snap := h.snapshotPersistentLocked()

	purgedTombstones := len(h.index.tombstoned)
	purgedDerived := h.purgeStaleDerivedLocked()

	// Ensure commitments without fresh evidence are withdrawn and scrubbed cleanly as well.
	now := h.nowUTC()
	for id, c := range h.commitments {
		changed := false
		keptEv := make([]CommitmentEvidence, 0, len(c.Evidence))
		for _, ev := range c.Evidence {
			if h.evidenceForgottenLocked(ev) {
				changed = true
				continue
			}
			if h.scrubForgottenSupersedesLocked(c.Workspace, &ev, nil) {
				changed = true
			}
			keptEv = append(keptEv, ev)
		}
		if changed {
			c.Evidence = keptEv
			c.SourceVersions = h.computeCommitmentSourceVersionsLocked(keptEv)
			if !hasActiveEvidence(keptEv) && !c.OwnerConfirmed {
				scrubForgottenCommitment(&c, now)
			} else {
				recomputeCommitmentAmbiguity(&c)
			}
			c.Revision++
			c.ChangeSeq++
			c.UpdatedAt = now
			h.commitments[id] = c
			continue
		}
		if c.Status == CommitmentWithdrawn && c.WithdrawnReason == "supporting source forgotten" &&
			(c.Title != "" || c.Actor != "" || c.DedupeKey != "" || c.Due != nil || len(c.Evidence) > 0 || len(c.SourceVersions) > 0 || c.AmbiguityReason != "") {
			scrubForgottenCommitment(&c, now)
			c.Revision++
			c.ChangeSeq++
			c.UpdatedAt = now
			h.commitments[id] = c
		}
	}

	// Build set of logical source keys still referenced by active entries or non-withdrawn commitments.
	activeLogicalSources := make(map[string]struct{})
	for _, e := range h.entries {
		if e.DeletedAt == nil && e.Source != "" {
			activeLogicalSources[memoryLogicalSourceKey(e.Workspace, e.Source)] = struct{}{}
		}
	}
	for _, c := range h.commitments {
		if c.Status == CommitmentWithdrawn {
			continue
		}
		for _, ev := range c.Evidence {
			if ev.SourceKey != "" {
				activeLogicalSources[ev.SourceKey] = struct{}{}
			}
		}
	}

	// Scrub any surviving source plaintext on tombstoned, deleted-entry, or orphaned logical source records.
	for k, rec := range h.sources {
		if rec.Source == "" {
			continue
		}
		if rec.Tombstoned {
			rec.Source = ""
			h.sources[k] = rec
			continue
		}
		if entryID, ok := strings.CutPrefix(k, "entry:"); ok {
			if e, exists := h.entries[entryID]; !exists || e.DeletedAt != nil {
				rec.Source = ""
				h.sources[k] = rec
			}
			continue
		}
		if strings.HasPrefix(k, "src:") {
			if _, active := activeLogicalSources[k]; !active {
				rec.Source = ""
				h.sources[k] = rec
			}
		}
	}

	h.rebuildIndexMemoryLocked()

	if err := h.persistLocked(); err != nil {
		h.restorePersistentLocked(snap)
		h.mu.Unlock()
		return MemoryRebuildReport{}, err
	}

	activeEntries := 0
	for _, e := range h.entries {
		if e.DeletedAt == nil {
			activeEntries++
		}
	}
	activeDerived := 0
	for _, d := range h.derived {
		if !d.Tombstoned && d.InvalidatedAt == nil {
			activeDerived++
		}
	}
	activeCommitments := 0
	for _, c := range h.commitments {
		if c.Status == CommitmentProposed || c.Status == CommitmentConfirmed {
			activeCommitments++
		}
	}
	preservedSources := len(h.sources)
	h.mu.Unlock()

	return MemoryRebuildReport{
		IndexedEntries:      activeEntries,
		IndexedDerived:      activeDerived,
		PurgedDerived:       purgedDerived,
		PurgedTombstones:    purgedTombstones,
		ActiveCommitments:   activeCommitments,
		PreservedSourceKeys: preservedSources,
	}, nil
}

func (h *memoryHandler) bumpSourceLocked(key, workspace, source string, now time.Time, tombstone bool) MemorySourceRecord {
	rec := h.sources[key]
	rec.Key = key
	if workspace != "" {
		rec.Workspace = workspace
	}
	if tombstone {
		rec.Source = ""
		rec.Tombstoned = true
		t := now
		rec.DeletedAt = &t
	} else if source != "" {
		rec.Source = source
	}
	rec.Version++
	rec.UpdatedAt = now
	h.sources[key] = rec
	return rec
}

func (h *memoryHandler) scrubSourceRecordPlaintextLocked(key string) {
	if rec, ok := h.sources[key]; ok && rec.Source != "" {
		rec.Source = ""
		h.sources[key] = rec
	}
}

func (h *memoryHandler) cascadePriorSourcesForForgetLocked(workspace, excludeID string, priorSources []memoryProvenance, now time.Time, seen, forgottenKeys, bumpedKeys map[string]struct{}, changes *[]memorySourceChange) {
	for _, p := range priorSources {
		if p.Source == "" {
			continue
		}
		psk := memoryLogicalSourceKey(workspace, p.Source)
		if _, dup := seen[psk]; dup {
			continue
		}
		seen[psk] = struct{}{}
		otherActive := h.hasOtherActiveEntryWithSourceLocked(workspace, p.Source, excludeID)
		srcForRec := p.Source
		if !otherActive {
			srcForRec = ""
		}
		priorRec := h.bumpSourceLocked(psk, workspace, srcForRec, now, false)
		if !otherActive {
			h.scrubSourceRecordPlaintextLocked(psk)
			forgottenKeys[psk] = struct{}{}
		}
		bumpedKeys[psk] = struct{}{}
		*changes = append(*changes, memorySourceChange{
			Key:       psk,
			Workspace: workspace,
			Source:    p.Source,
			Version:   priorRec.Version,
			Forgotten: true,
		})
	}
}

func (h *memoryHandler) ensureOrBumpLogicalSourceLocked(workspace, source string, now time.Time, bumpIfExists bool) MemorySourceRecord {
	sk := memoryLogicalSourceKey(workspace, source)
	rec, ok := h.sources[sk]
	if !ok {
		rec = MemorySourceRecord{
			Key:       sk,
			Workspace: workspace,
			Source:    source,
			Version:   1,
			UpdatedAt: now,
		}
		h.sources[sk] = rec
		return rec
	}
	if !rec.Tombstoned && rec.Source == "" && source != "" {
		rec.Source = source
		h.sources[sk] = rec
	}
	if bumpIfExists || rec.Version == 0 {
		rec.Version++
		rec.UpdatedAt = now
		h.sources[sk] = rec
	}
	return rec
}

func (h *memoryHandler) hasOtherActiveEntryWithSourceLocked(workspace, source, excludeID string) bool {
	for id, e := range h.entries {
		if id == excludeID || e.DeletedAt != nil {
			continue
		}
		if e.Workspace == workspace && e.Source == source {
			return true
		}
	}
	return false
}

func (h *memoryHandler) notifySourceChanges(ps *policy.Store, cb func([]memorySourceChange), changes []memorySourceChange) {
	if ps != nil {
		for _, ch := range changes {
			if ch.Forgotten {
				_ = ps.ForgetOwner(ch.Key)
			}
			if ch.Version > 0 {
				_ = ps.SetSourceVersion(ch.Key, ch.Version)
			}
		}
	}
	if cb != nil && len(changes) > 0 {
		cb(changes)
	}
}

func (h *memoryHandler) snapshotPersistentLocked() memorySnapshotState {
	entries := make(map[string]memoryEntry, len(h.entries))
	for k, v := range h.entries {
		entries[k] = cloneMemoryEntry(v)
	}
	sources := make(map[string]MemorySourceRecord, len(h.sources))
	for k, v := range h.sources {
		v.DeletedAt = cloneTimePtr(v.DeletedAt)
		sources[k] = v
	}
	derived := make(map[string]MemoryDerived, len(h.derived))
	for k, v := range h.derived {
		derived[k] = cloneMemoryDerived(v)
	}
	commitments := make(map[string]Commitment, len(h.commitments))
	for k, v := range h.commitments {
		commitments[k] = cloneCommitment(v)
	}
	grants := make(map[string]MemoryRetrievalGrant, len(h.grants))
	for k, v := range h.grants {
		grants[k] = cloneMemoryGrant(v)
	}
	return memorySnapshotState{
		entries:     entries,
		sources:     sources,
		derived:     derived,
		commitments: commitments,
		grants:      grants,
	}
}

func (h *memoryHandler) restorePersistentLocked(snap memorySnapshotState) {
	h.entries = snap.entries
	h.sources = snap.sources
	h.derived = snap.derived
	h.commitments = snap.commitments
	h.grants = snap.grants
	h.rebuildIndexMemoryLocked()
}

func (h *memoryHandler) persistLocked() error {
	entries := make([]memoryEntry, 0, len(h.entries))
	for _, e := range h.entries {
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })

	derived := make([]MemoryDerived, 0, len(h.derived))
	for _, d := range h.derived {
		derived = append(derived, d)
	}
	sort.Slice(derived, func(i, j int) bool { return derived[i].ID < derived[j].ID })

	commitments := make([]Commitment, 0, len(h.commitments))
	for _, c := range h.commitments {
		commitments = append(commitments, c)
	}
	sort.Slice(commitments, func(i, j int) bool { return commitments[i].ID < commitments[j].ID })

	grants := make([]MemoryRetrievalGrant, 0, len(h.grants))
	for _, g := range h.grants {
		grants = append(grants, g)
	}
	sort.Slice(grants, func(i, j int) bool { return grants[i].ID < grants[j].ID })

	disk := memoryDisk{
		Version:     2,
		Entries:     entries,
		Sources:     h.sources,
		Derived:     derived,
		Commitments: commitments,
		Grants:      grants,
	}
	b, err := json.Marshal(disk)
	if err != nil {
		return err
	}
	if len(b)+1 > memoryFileLimit {
		return errors.New("memory storage limit reached")
	}
	return memoryWriteFileAtomic(h.path, append(b, '\n'), ".memory-*.tmp")
}

func memoryWriteFileAtomic(targetPath string, data []byte, pattern string) error {
	dir := filepath.Dir(targetPath)
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err = f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(name, targetPath); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func newMemoryIndex() memoryIndex {
	return memoryIndex{
		entryTokens:   make(map[string]map[string]struct{}),
		derivedTokens: make(map[string]map[string]struct{}),
		tombstoned:    make(map[string]struct{}),
	}
}

func (h *memoryHandler) rebuildIndexMemoryLocked() {
	h.index = newMemoryIndex()
	for _, e := range h.entries {
		if e.DeletedAt != nil {
			continue
		}
		h.indexEntryLocked(e)
	}
	for _, d := range h.derived {
		if d.Tombstoned || d.InvalidatedAt != nil {
			continue
		}
		if h.checkSourceVersionsLocked(d.SourceVersions) != nil {
			continue
		}
		h.indexDerivedLocked(d)
	}
}

func (h *memoryHandler) indexEntryLocked(e memoryEntry) {
	delete(h.index.tombstoned, e.ID)
	for tok := range memoryEntryTokenSet(e) {
		if h.index.entryTokens[tok] == nil {
			h.index.entryTokens[tok] = make(map[string]struct{})
		}
		h.index.entryTokens[tok][e.ID] = struct{}{}
	}
}

func (h *memoryHandler) removeEntryFromIndexLocked(id string) {
	for tok, set := range h.index.entryTokens {
		delete(set, id)
		if len(set) == 0 {
			delete(h.index.entryTokens, tok)
		}
	}
}

func (h *memoryHandler) tombstoneEntryIndexLocked(id string) {
	h.index.tombstoned[id] = struct{}{}
	h.removeEntryFromIndexLocked(id)
}

func (h *memoryHandler) indexDerivedLocked(d MemoryDerived) {
	delete(h.index.tombstoned, "derived:"+d.ID)
	for tok := range memoryTextTokenSet(d.Title + " " + d.Text + " " + d.Kind) {
		if h.index.derivedTokens[tok] == nil {
			h.index.derivedTokens[tok] = make(map[string]struct{})
		}
		h.index.derivedTokens[tok][d.ID] = struct{}{}
	}
}

func (h *memoryHandler) tombstoneDerivedIndexLocked(id string) {
	h.index.tombstoned["derived:"+id] = struct{}{}
	for tok, set := range h.index.derivedTokens {
		delete(set, id)
		if len(set) == 0 {
			delete(h.index.derivedTokens, tok)
		}
	}
}

func memoryEntrySourceKey(entryID string) string {
	return "entry:" + entryID
}

func memoryLogicalSourceKey(workspace, source string) string {
	sum := sha256.Sum256([]byte(workspace + "\x00" + source))
	return fmt.Sprintf("src:%x", sum)
}

func memoryLegacyLogicalSourceKey(workspace, source string) string {
	return "src:" + workspace + ":" + source
}

func isHashedLogicalSourceKey(k string) bool {
	hexPart, ok := strings.CutPrefix(k, "src:")
	if !ok || len(hexPart) != 64 {
		return false
	}
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func migrateLegacyLogicalSourceKey(k, fallbackWorkspace, fallbackSource string) (hashedKey, workspace, source string, migrated bool) {
	rest, ok := strings.CutPrefix(k, "src:")
	if !ok || isHashedLogicalSourceKey(k) {
		return k, "", "", false
	}
	ws := ""
	src := ""
	if fallbackWorkspace != "" && strings.HasPrefix(rest, fallbackWorkspace+":") {
		ws = fallbackWorkspace
		src = strings.TrimPrefix(rest, fallbackWorkspace+":")
	} else if w, s, cut := strings.Cut(rest, ":"); cut && w != "" && s != "" {
		ws = w
		src = s
	} else if fallbackWorkspace != "" && fallbackSource != "" {
		ws = fallbackWorkspace
		src = fallbackSource
	}
	if ws == "" || src == "" {
		return k, "", "", false
	}
	return memoryLogicalSourceKey(ws, src), ws, src, true
}

func migrateSourceVersionMap(sv map[string]uint64, fallbackWorkspace string) (map[string]uint64, bool) {
	if len(sv) == 0 {
		return sv, false
	}
	changed := false
	out := make(map[string]uint64, len(sv))
	for k, v := range sv {
		nk := k
		if hashed, _, _, ok := migrateLegacyLogicalSourceKey(k, fallbackWorkspace, ""); ok {
			nk = hashed
			changed = true
		}
		if v > out[nk] {
			out[nk] = v
		}
	}
	if !changed {
		return sv, false
	}
	return out, true
}

func mergeMemorySourceRecord(dst map[string]MemorySourceRecord, key string, rec MemorySourceRecord) {
	rec.Key = key
	if rec.Tombstoned {
		rec.Source = ""
	}
	existing, ok := dst[key]
	if !ok {
		dst[key] = rec
		return
	}
	if rec.Version > existing.Version {
		existing.Version = rec.Version
	}
	if existing.Workspace == "" && rec.Workspace != "" {
		existing.Workspace = rec.Workspace
	}
	if rec.UpdatedAt.After(existing.UpdatedAt) {
		existing.UpdatedAt = rec.UpdatedAt
	}
	if existing.Tombstoned || rec.Tombstoned {
		existing.Tombstoned = true
		existing.Source = ""
		if existing.DeletedAt == nil && rec.DeletedAt != nil {
			existing.DeletedAt = cloneTimePtr(rec.DeletedAt)
		} else if existing.DeletedAt != nil && rec.DeletedAt != nil && rec.DeletedAt.After(*existing.DeletedAt) {
			existing.DeletedAt = cloneTimePtr(rec.DeletedAt)
		}
	} else if existing.Source == "" && rec.Source != "" {
		existing.Source = rec.Source
	}
	dst[key] = existing
}

func memoryNormalizeKind(kind string) (string, error) {
	k := strings.ToLower(strings.TrimSpace(kind))
	if k == "" {
		return memoryKindNote, nil
	}
	switch k {
	case memoryKindNote, memoryKindEpisode, memoryKindFact, memoryKindProcedure, memoryKindRelationship:
		return k, nil
	default:
		return "", fmt.Errorf("%w: unsupported kind %q", ErrMemoryInvalid, kind)
	}
}

func memoryEffectiveKind(kind string) string {
	if kind == "" {
		return memoryKindNote
	}
	return kind
}

func memoryNormalizeScope(scope string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(scope))
	if s == "" {
		return memoryScopeWorkspace, nil
	}
	switch s {
	case memoryScopeWorkspace, memoryScopePrivate, memoryScopeShared, memoryScopeTemporary:
		return s, nil
	default:
		return "", fmt.Errorf("%w: unsupported scope %q", ErrMemoryInvalid, scope)
	}
}

func memoryEffectiveScope(scope string) string {
	if scope == "" {
		return memoryScopeWorkspace
	}
	return scope
}

func memoryScopeRank(scope string) int {
	switch memoryEffectiveScope(scope) {
	case memoryScopeTemporary:
		return 4
	case memoryScopePrivate:
		return 3
	case memoryScopeWorkspace:
		return 2
	case memoryScopeShared:
		return 1
	default:
		return 2
	}
}

func memoryStrictestScope(a, b string) string {
	if memoryScopeRank(a) >= memoryScopeRank(b) {
		return memoryEffectiveScope(a)
	}
	return memoryEffectiveScope(b)
}

func memoryNormalizeTrust(trust string) (string, error) {
	t := strings.ToLower(strings.TrimSpace(trust))
	if t == "" {
		return memoryTrustOwner, nil
	}
	switch t {
	case memoryTrustOwner, memoryTrustTrusted, memoryTrustExternal, memoryTrustUntrusted:
		return t, nil
	default:
		return "", fmt.Errorf("%w: unsupported trust %q", ErrMemoryInvalid, trust)
	}
}

func memoryDue(value *string) (*time.Time, error) {
	if value == nil {
		return nil, nil
	}
	s := *value
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil, err
	}
	t = t.UTC()
	return &t, nil
}

func memoryID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func memoryHasNUL(vals ...string) bool {
	for _, v := range vals {
		if strings.ContainsRune(v, '\x00') {
			return true
		}
	}
	return false
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := t.UTC()
	return &v
}

func cloneMemoryEntry(e memoryEntry) memoryEntry {
	out := e
	out.Due = cloneTimePtr(e.Due)
	out.ObservedAt = cloneTimePtr(e.ObservedAt)
	out.ValidFrom = cloneTimePtr(e.ValidFrom)
	out.ValidUntil = cloneTimePtr(e.ValidUntil)
	out.DeletedAt = cloneTimePtr(e.DeletedAt)
	if e.Entities != nil {
		out.Entities = slices.Clone(e.Entities)
	}
	if e.Tags != nil {
		out.Tags = slices.Clone(e.Tags)
	}
	if e.Links != nil {
		out.Links = slices.Clone(e.Links)
	}
	if e.PriorSources != nil {
		out.PriorSources = make([]memoryProvenance, len(e.PriorSources))
		for i, p := range e.PriorSources {
			out.PriorSources[i] = p
			out.PriorSources[i].Due = cloneTimePtr(p.Due)
		}
	}
	return out
}

func memoryCleanStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		s := strings.TrimSpace(v)
		if s == "" || strings.ContainsRune(s, '\x00') {
			continue
		}
		low := strings.ToLower(s)
		if _, dup := seen[low]; dup {
			continue
		}
		seen[low] = struct{}{}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func memoryCleanLinks(in []memoryLink) []memoryLink {
	if len(in) == 0 {
		return nil
	}
	out := make([]memoryLink, 0, len(in))
	for _, l := range in {
		l.Relation = strings.TrimSpace(l.Relation)
		l.TargetType = strings.TrimSpace(l.TargetType)
		l.TargetID = strings.TrimSpace(l.TargetID)
		l.Label = strings.TrimSpace(l.Label)
		if l.Relation == "" || (l.TargetID == "" && l.Label == "") {
			continue
		}
		if memoryHasNUL(l.Relation, l.TargetType, l.TargetID, l.Label) {
			continue
		}
		out = append(out, l)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func memoryTemporallyValid(e memoryEntry, at time.Time) bool {
	if e.ValidFrom != nil && at.Before(*e.ValidFrom) {
		return false
	}
	if e.ValidUntil != nil && at.After(*e.ValidUntil) {
		return false
	}
	return true
}

func memoryMatchesTimeWindow(e memoryEntry, from, to *time.Time) bool {
	points := []time.Time{e.CreatedAt}
	if e.ObservedAt != nil {
		points = append(points, *e.ObservedAt)
	}
	if e.Due != nil {
		points = append(points, *e.Due)
	}
	for _, pt := range points {
		if from != nil && pt.Before(*from) {
			continue
		}
		if to != nil && pt.After(*to) {
			continue
		}
		return true
	}
	return false
}

func memorySliceContainsFold(vals []string, needleLower string) bool {
	for _, v := range vals {
		if strings.Contains(strings.ToLower(v), needleLower) {
			return true
		}
	}
	return false
}

var memoryStopWords = map[string]struct{}{
	"a": {}, "an": {}, "the": {}, "to": {}, "of": {}, "in": {}, "on": {},
	"for": {}, "at": {}, "is": {}, "it": {}, "by": {}, "be": {}, "or": {},
	"and": {}, "as": {}, "with": {}, "from": {}, "this": {}, "that": {},
}

var memoryConceptGroups = map[string]string{
	"deadline":    "concept:deadline",
	"due":         "concept:deadline",
	"duedate":     "concept:deadline",
	"cutoff":      "concept:deadline",
	"schedule":    "concept:deadline",
	"scheduled":   "concept:deadline",
	"promise":     "concept:commitment",
	"promised":    "concept:commitment",
	"promising":   "concept:commitment",
	"commit":      "concept:commitment",
	"committed":   "concept:commitment",
	"committing":  "concept:commitment",
	"commitment":  "concept:commitment",
	"obligation":  "concept:commitment",
	"pledge":      "concept:commitment",
	"pledged":     "concept:commitment",
	"deliverable": "concept:commitment",
	"owe":         "concept:commitment",
	"owed":        "concept:commitment",
	"meeting":     "concept:meeting",
	"sync":        "concept:meeting",
	"call":        "concept:meeting",
	"standup":     "concept:meeting",
	"appointment": "concept:meeting",
	"routine":     "concept:routine",
	"habit":       "concept:routine",
	"recurring":   "concept:routine",
	"cadence":     "concept:routine",
	"email":       "concept:message",
	"mail":        "concept:message",
	"inbox":       "concept:message",
	"message":     "concept:message",
	"reply":       "concept:message",
	"project":     "concept:project",
	"milestone":   "concept:project",
	"roadmap":     "concept:project",
	"expense":     "concept:finance",
	"budget":      "concept:finance",
	"invoice":     "concept:finance",
	"payment":     "concept:finance",
	"travel":      "concept:travel",
	"flight":      "concept:travel",
	"hotel":       "concept:travel",
	"itinerary":   "concept:travel",
}

func memoryStem(tok string) string {
	if len(tok) <= 4 {
		return tok
	}
	switch {
	case strings.HasSuffix(tok, "ies") && len(tok) > 5:
		return tok[:len(tok)-3] + "y"
	case strings.HasSuffix(tok, "ing") && len(tok) > 5:
		return tok[:len(tok)-3]
	case strings.HasSuffix(tok, "ed") && len(tok) > 4:
		return tok[:len(tok)-2]
	case strings.HasSuffix(tok, "es") && len(tok) > 4:
		return tok[:len(tok)-2]
	case strings.HasSuffix(tok, "s") && !strings.HasSuffix(tok, "ss") && len(tok) > 4:
		return tok[:len(tok)-1]
	default:
		return tok
	}
}

func memoryTokenize(text string) []string {
	var raw []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			raw = append(raw, cur.String())
			cur.Reset()
		}
	}
	for _, r := range strings.ToLower(text) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return raw
}

func memoryTextTokenSet(text string) map[string]struct{} {
	set := make(map[string]struct{})
	for _, tok := range memoryTokenize(text) {
		set[tok] = struct{}{}
		stem := memoryStem(tok)
		set[stem] = struct{}{}
		if c, ok := memoryConceptGroups[tok]; ok {
			set[c] = struct{}{}
		}
		if c, ok := memoryConceptGroups[stem]; ok {
			set[c] = struct{}{}
		}
	}
	return set
}

func memoryEntrySearchBlob(e memoryEntry) string {
	var b strings.Builder
	b.WriteString(e.Text)
	b.WriteByte(' ')
	b.WriteString(e.Source)
	if e.Kind != "" {
		b.WriteByte(' ')
		b.WriteString(e.Kind)
	}
	for _, ent := range e.Entities {
		b.WriteByte(' ')
		b.WriteString(ent)
	}
	for _, tag := range e.Tags {
		b.WriteByte(' ')
		b.WriteString(tag)
	}
	for _, l := range e.Links {
		b.WriteByte(' ')
		b.WriteString(l.Relation)
		b.WriteByte(' ')
		b.WriteString(l.Label)
		b.WriteByte(' ')
		b.WriteString(l.TargetID)
	}
	if e.Due != nil {
		b.WriteByte(' ')
		b.WriteString(e.Due.UTC().Format(time.RFC3339))
	}
	return b.String()
}

func memoryEntryTokenSet(e memoryEntry) map[string]struct{} {
	set := memoryTextTokenSet(memoryEntrySearchBlob(e))
	if e.Due != nil {
		set["concept:deadline"] = struct{}{}
	}
	return set
}

func memoryTextMatchesQuery(blob string, tokenSet map[string]struct{}, query string) (bool, int) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return true, 1
	}
	lowerBlob := strings.ToLower(blob)
	if strings.Contains(lowerBlob, q) {
		return true, 100
	}
	terms := memoryTokenize(q)
	if len(terms) == 0 {
		return false, 0
	}
	meaningful := make([]string, 0, len(terms))
	for _, t := range terms {
		if _, stop := memoryStopWords[t]; stop {
			continue
		}
		meaningful = append(meaningful, t)
	}
	if len(meaningful) == 0 {
		meaningful = terms
	}
	score := 0
	for _, term := range meaningful {
		stem := memoryStem(term)
		if _, ok := tokenSet[term]; ok {
			score += 20
			continue
		}
		if _, ok := tokenSet[stem]; ok {
			score += 15
			continue
		}
		if c, ok := memoryConceptGroups[term]; ok {
			if _, hit := tokenSet[c]; hit {
				score += 10
				continue
			}
		}
		if c, ok := memoryConceptGroups[stem]; ok {
			if _, hit := tokenSet[c]; hit {
				score += 10
				continue
			}
		}
		if strings.Contains(lowerBlob, term) {
			score += 12
			continue
		}
		return false, 0
	}
	return score > 0, score
}

func memoryEntryMatchesQuery(e memoryEntry, query string) bool {
	ok, _ := memoryTextMatchesQuery(memoryEntrySearchBlob(e), memoryEntryTokenSet(e), query)
	return ok
}

func memoryEntryMatchScore(e memoryEntry, query string) (bool, int) {
	return memoryTextMatchesQuery(memoryEntrySearchBlob(e), memoryEntryTokenSet(e), query)
}

func cloneSourceVersionMap(m map[string]uint64) map[string]uint64 {
	if len(m) == 0 {
		return nil
	}
	return maps.Clone(m)
}

func mergeSourceVersionMaps(dst map[string]uint64, src map[string]uint64) map[string]uint64 {
	if dst == nil {
		dst = make(map[string]uint64, len(src))
	}
	for k, v := range src {
		if v > dst[k] {
			dst[k] = v
		}
	}
	return dst
}
