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
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	coordStateReady     = "ready"
	coordStateRunning   = "running"
	coordStateWaiting   = "waiting"
	coordStatePaused    = "paused"
	coordStateFailed    = "failed"
	coordStateCompleted = "completed"

	coordMaxGoals                = 100
	coordMaxHistoryEntries       = 50
	coordMaxHistoryBytesPerGoal  = 96 * 1024
	coordMaxMessages             = 60
	coordMaxMessagesBytesPerGoal = 96 * 1024
	coordMaxProfileBytes         = 4096
	coordMaxMessageBytes         = 4096
	coordMaxStateFileBytes       = 128 * 1024 * 1024
	coordMaxResultBytes          = 16 * 1024
	coordMaxErrorBytes           = 1024

	coordMaxInferenceRetries      = 3
	coordInferenceRetryBaseDelay  = time.Minute
	coordInferenceRetryMaxDelay   = 5 * time.Minute
	coordDefaultMaxSpecialists    = 2
	coordMaxSpecialistsPerAttempt = 8
	coordMaxLeases                = 512
	coordMaxRevokedRevisions      = 1024
)

var (
	errGoalNotFound      = errors.New("goal not found")
	errGoalLimit         = errors.New("maximum number of goals reached")
	errStoreLocked       = errors.New("data directory is locked by another continuant instance")
	errStateTooLarge     = errors.New("state file exceeds maximum size")
	errDeviceNotAllowed  = errors.New("device access is not enabled for this goal")
	errLeaseActive       = errors.New("durable lease is currently active")
	errLeaseRevoked      = errors.New("durable lease was revoked or superseded")
	errLeaseExpired      = errors.New("durable lease deadline expired")
	errLeaseNotFound     = errors.New("durable lease not found")
	errLeaseConflict     = errors.New("durable lease dispatch key conflict")
	errLeaseLimit        = errors.New("maximum number of active leases reached")
	errBudgetExhausted   = errors.New("parent attempt budget exhausted")
	errSpecialistLimit   = errors.New("maximum concurrent specialists reached")
	errConnectionRevoked = errors.New("connection grant revoked or replaced")
)

type HistoryEntry struct {
	Time           string            `json:"time"`
	Text           string            `json:"text"`
	SourceVersions map[string]uint64 `json:"source_versions,omitempty"`
}

type GoalMessage struct {
	Role           string            `json:"role"`
	Text           string            `json:"text"`
	Time           string            `json:"time"`
	SourceVersions map[string]uint64 `json:"source_versions,omitempty"`
}

type GoalOptions struct {
	BrowserBinding    string
	BrowserGeneration uint64
	Workspace         string
	MaxSteps          int
	MaxSpecialists    int
	Deadline          time.Time
	Once              bool
	Device            bool
	Browser           bool
	OpenPage          bool
}

type GoalView struct {
	ID              string         `json:"id"`
	Workspace       string         `json:"workspace,omitempty"`
	Goal            string         `json:"goal"`
	URL             string         `json:"url"`
	Interval        int            `json:"interval"`
	Device          bool           `json:"device"`
	Once            bool           `json:"once"`
	Browser         bool           `json:"browser"`
	OpenPage        bool           `json:"open_page,omitempty"`
	State           string         `json:"state"`
	Revision        int64          `json:"revision,omitempty"`
	StepsUsed       int            `json:"steps_used,omitempty"`
	MaxSteps        int            `json:"max_steps,omitempty"`
	RemainingBudget int            `json:"remaining_budget,omitempty"`
	AttemptDeadline string         `json:"attempt_deadline,omitempty"`
	Updated         string         `json:"updated"`
	Pending         string         `json:"pending,omitempty"`
	Next            string         `json:"next,omitempty"`
	Result          string         `json:"result"`
	Error           string         `json:"error"`
	History         []HistoryEntry `json:"history"`
	Messages        []GoalMessage  `json:"messages"`
}

type ReviewSession struct {
	Completed            []Decision        `json:"completed,omitempty"`
	Steps                int               `json:"steps"`
	InferenceRetries     int               `json:"inference_retries,omitempty"`
	Evidence             string            `json:"evidence"`
	InitialFetched       bool              `json:"initial_fetched"`
	BrowserFetched       bool              `json:"browser_fetched,omitempty"`
	LocalEvidence        bool              `json:"local_evidence,omitempty"`
	PrivateEvidence      bool              `json:"private_evidence,omitempty"`
	MemorySourceVersions map[string]uint64 `json:"memory_source_versions,omitempty"`
}

type SpecialistAttempt struct {
	ID           string     `json:"id"`
	ParentID     string     `json:"parent_id"`
	Name         string     `json:"name"`
	Revision     int64      `json:"revision"`
	State        string     `json:"state"`
	Budget       int        `json:"budget"`
	UsedSteps    int        `json:"used_steps"`
	StartedAt    time.Time  `json:"started_at"`
	Deadline     time.Time  `json:"deadline,omitempty"`
	CompletedAt  *time.Time `json:"completed_at,omitempty"`
	CancelReason string     `json:"cancel_reason,omitempty"`
	Summary      string     `json:"summary,omitempty"`
	Error        string     `json:"error,omitempty"`
}

type AttemptRecord struct {
	ID              string               `json:"id"`
	ParentID        string               `json:"parent_id,omitempty"`
	Workspace       string               `json:"workspace,omitempty"`
	Revision        int64                `json:"revision"`
	State           string               `json:"state"`
	StartedAt       time.Time            `json:"started_at"`
	Deadline        time.Time            `json:"deadline,omitempty"`
	OverallDeadline time.Time            `json:"overall_deadline,omitempty"`
	LeaseUntil      *time.Time           `json:"lease_until,omitempty"`
	MaxSteps        int                  `json:"max_steps"`
	UsedSteps       int                  `json:"used_steps"`
	RemainingBudget int                  `json:"remaining_budget"`
	MaxSpecialists  int                  `json:"max_specialists,omitempty"`
	Cancelled       bool                 `json:"cancelled,omitempty"`
	CancelReason    string               `json:"cancel_reason,omitempty"`
	Specialists     []*SpecialistAttempt `json:"specialists,omitempty"`
}

// DurableLease persists a non-read execution or resource lease across restarts.
// Idempotent device reads clear their poll lease on Recover for immediate read recovery,
// while durable leases strictly remain held until LeaseUntil or explicit release/revocation.
type DurableLease struct {
	ID           string    `json:"id"`
	Kind         string    `json:"kind"`
	GoalID       string    `json:"goal_id,omitempty"`
	DispatchKey  string    `json:"dispatch_key"`
	Holder       string    `json:"holder"`
	Revision     int64     `json:"revision"`
	AcquiredAt   time.Time `json:"acquired_at"`
	LeaseUntil   time.Time `json:"lease_until"`
	Deadline     time.Time `json:"deadline,omitempty"`
	Revoked      bool      `json:"revoked,omitempty"`
	RevokeReason string    `json:"revoke_reason,omitempty"`
}

type ConnectionRecord struct {
	Name       string     `json:"name"`
	Account    string     `json:"account"`
	Label      string     `json:"label,omitempty"`
	Device     string     `json:"device,omitempty"`
	Origin     string     `json:"origin,omitempty"`
	Generation uint64     `json:"generation"`
	Revoked    bool       `json:"revoked,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

type PendingJob struct {
	ID          string     `json:"id"`
	DispatchKey string     `json:"dispatch_key,omitempty"`
	Path        string     `json:"path"`
	Revision    int64      `json:"revision"`
	CreatedAt   time.Time  `json:"created_at"`
	LeasedAt    *time.Time `json:"leased_at,omitempty"`
	LeaseUntil  *time.Time `json:"lease_until,omitempty"`
	Deadline    *time.Time `json:"deadline,omitempty"`
	LeaseCount  int        `json:"lease_count,omitempty"`
	Effectful   bool       `json:"effectful,omitempty"`
}

type GoalRecord struct {
	BrowserBinding       string            `json:"browser_binding,omitempty"`
	BrowserGeneration    uint64            `json:"browser_generation,omitempty"`
	Workspace            string            `json:"workspace,omitempty"`
	ReportEvidence       string            `json:"report_evidence,omitempty"`
	ID                   string            `json:"id"`
	Goal                 string            `json:"goal"`
	URL                  string            `json:"url"`
	Interval             int               `json:"interval"`
	Device               bool              `json:"device"`
	Once                 bool              `json:"once,omitempty"`
	Browser              bool              `json:"browser,omitempty"`
	OpenPage             bool              `json:"open_page,omitempty"`
	MaxSteps             int               `json:"max_steps,omitempty"`
	MaxSpecialists       int               `json:"max_specialists,omitempty"`
	OverallDeadline      time.Time         `json:"overall_deadline,omitempty"`
	State                string            `json:"state"`
	CreatedAt            time.Time         `json:"created_at"`
	UpdatedAt            time.Time         `json:"updated_at"`
	NextRun              time.Time         `json:"next_run"`
	Result               string            `json:"result"`
	ResultSourceVersions map[string]uint64 `json:"result_source_versions,omitempty"`
	Error                string            `json:"error"`
	History              []HistoryEntry    `json:"history"`
	Messages             []GoalMessage     `json:"messages,omitempty"`
	Revision             int64             `json:"revision"`
	Session              *ReviewSession    `json:"session,omitempty"`
	Attempt              *AttemptRecord    `json:"attempt,omitempty"`
	PendingJob           *PendingJob       `json:"pending_job,omitempty"`
}

type persistedState struct {
	Version          int                          `json:"version"`
	Profile          string                       `json:"profile,omitempty"`
	Paused           bool                         `json:"paused,omitempty"`
	Goals            []*GoalRecord                `json:"goals"`
	RevokedRevisions map[string]int64             `json:"revoked_revisions,omitempty"`
	Leases           map[string]*DurableLease     `json:"leases,omitempty"`
	Connections      map[string]*ConnectionRecord `json:"connections,omitempty"`
}

type Store struct {
	mu               sync.Mutex
	dir              string
	statePath        string
	lockFile         *os.File
	now              func() time.Time
	maxStateBytes    int
	profile          string
	paused           bool
	goals            map[string]*GoalRecord
	revokedRevisions map[string]int64
	leases           map[string]*DurableLease
	connections      map[string]*ConnectionRecord
	dispatchedAt     map[string]time.Time // jobID -> last dispatch time (mirror of active read lease)
}

func openStore(dir string, now func() time.Time) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("data directory is required")
	}
	if now == nil {
		now = time.Now
	}

	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve data directory: %w", err)
	}
	if err := coordPrepareDataDir(absDir); err != nil {
		return nil, err
	}

	lockPath := filepath.Join(absDir, "continuant.lock")
	if fi, err := os.Lstat(lockPath); err == nil {
		if err := coordCheckOwnedRegularFile(fi, "store lock file"); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat store lock: %w", err)
	}

	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open store lock: %w", err)
	}
	if fi, err := lockFile.Stat(); err != nil {
		_ = lockFile.Close()
		return nil, fmt.Errorf("stat open store lock: %w", err)
	} else if err := coordCheckOwnedRegularFile(fi, "store lock file"); err != nil {
		_ = lockFile.Close()
		return nil, err
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lockFile.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, errStoreLocked
		}
		return nil, fmt.Errorf("lock store: %w", err)
	}

	s := &Store{
		dir:              absDir,
		statePath:        filepath.Join(absDir, "state.json"),
		lockFile:         lockFile,
		now:              now,
		maxStateBytes:    coordMaxStateFileBytes,
		goals:            make(map[string]*GoalRecord),
		revokedRevisions: make(map[string]int64),
		leases:           make(map[string]*DurableLease),
		connections:      make(map[string]*ConnectionRecord),
		dispatchedAt:     make(map[string]time.Time),
	}

	if err := s.loadLocked(); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lockFile == nil {
		return nil
	}
	f := s.lockFile
	s.lockFile = nil
	unlockErr := syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	closeErr := f.Close()
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}

func (s *Store) loadLocked() error {
	fi, err := os.Lstat(s.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat state file: %w", err)
	}
	if err := coordCheckOwnedRegularFile(fi, "state file"); err != nil {
		return err
	}

	f, err := os.OpenFile(s.statePath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open state file: %w", err)
	}
	defer f.Close()

	openInfo, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat open state file: %w", err)
	}
	if err := coordCheckOwnedRegularFile(openInfo, "state file"); err != nil {
		return err
	}

	maxBytes := s.stateByteLimit()
	data, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if err != nil {
		return fmt.Errorf("read state file: %w", err)
	}
	if len(data) > maxBytes {
		return fmt.Errorf("%w: %d bytes exceeds %d byte limit", errStateTooLarge, len(data), maxBytes)
	}
	if len(data) == 0 {
		return errors.New("decode state file: empty file")
	}

	var ps persistedState
	if err := json.Unmarshal(data, &ps); err != nil {
		return fmt.Errorf("decode state file: %w", err)
	}
	if ps.Version != 1 {
		return fmt.Errorf("decode state file: unsupported version %d", ps.Version)
	}

	loaded := make(map[string]*GoalRecord, len(ps.Goals))
	for _, g := range ps.Goals {
		if g == nil || g.ID == "" {
			return errors.New("decode state file: invalid goal record")
		}
		if _, dup := loaded[g.ID]; dup {
			return fmt.Errorf("decode state file: duplicate goal id %q", g.ID)
		}
		if g.History == nil {
			g.History = []HistoryEntry{}
		}
		if g.Once {
			g.Interval = 0
		}
		if len(g.Messages) == 0 {
			g.Messages = coordDefaultMessages(g)
		} else {
			g.Messages = coordBoundMessages(g.Messages)
		}
		loaded[g.ID] = g
	}
	s.profile = ps.Profile
	s.paused = ps.Paused
	s.goals = loaded
	s.revokedRevisions = make(map[string]int64, len(ps.RevokedRevisions))
	for id, rev := range ps.RevokedRevisions {
		if id != "" && rev > 0 {
			s.revokedRevisions[id] = rev
		}
	}
	s.leases = make(map[string]*DurableLease, len(ps.Leases))
	for id, l := range ps.Leases {
		if id != "" && l != nil && l.ID != "" {
			cp := *l
			s.leases[id] = &cp
		}
	}
	s.connections = make(map[string]*ConnectionRecord, len(ps.Connections))
	for name, c := range ps.Connections {
		if name != "" && c != nil && c.Name != "" {
			cp := *c
			if c.RevokedAt != nil {
				t := *c.RevokedAt
				cp.RevokedAt = &t
			}
			s.connections[name] = &cp
		}
	}
	return nil
}

func (s *Store) saveLocked() error {
	if err := coordVerifyDataDir(s.dir); err != nil {
		return err
	}
	if fi, err := os.Lstat(s.statePath); err == nil {
		if err := coordCheckOwnedRegularFile(fi, "state file"); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat state file: %w", err)
	}

	goals := make([]*GoalRecord, 0, len(s.goals))
	for _, g := range s.goals {
		goals = append(goals, g)
	}
	sort.Slice(goals, func(i, j int) bool {
		if !goals[i].CreatedAt.Equal(goals[j].CreatedAt) {
			return goals[i].CreatedAt.Before(goals[j].CreatedAt)
		}
		return goals[i].ID < goals[j].ID
	})

	payload, err := json.Marshal(persistedState{
		Version:          1,
		Profile:          s.profile,
		Paused:           s.paused,
		Goals:            goals,
		RevokedRevisions: s.revokedRevisions,
		Leases:           s.leases,
		Connections:      s.connections,
	})
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	payload = append(payload, '\n')
	maxBytes := s.stateByteLimit()
	if len(payload) > maxBytes {
		return fmt.Errorf("%w: %d bytes exceeds %d byte limit", errStateTooLarge, len(payload), maxBytes)
	}

	tmp, err := os.CreateTemp(s.dir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp state file: %w", err)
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
		return fmt.Errorf("chmod temp state file: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp state file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp state file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp state file: %w", err)
	}
	if err := os.Rename(tmpPath, s.statePath); err != nil {
		return fmt.Errorf("rename state file: %w", err)
	}
	cleanup = false

	if dirFD, err := syscall.Open(s.dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0); err == nil {
		_ = syscall.Fsync(dirFD)
		_ = syscall.Close(dirFD)
	}
	return nil
}

func (s *Store) Recover(hasDevice bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	changed := false
	deviceRevoked := s.isConnectionRevokedLocked("device")
	for _, g := range s.goals {
		switch g.State {
		case coordStateRunning:
			// An in-flight worker died with the previous process; preserve revision floor,
			// collected session evidence, and step budget while enforcing attempt deadlines.
			g.Revision++
			s.recordRevokedRevLocked(g.ID, g.Revision)
			s.revokeGoalLeasesLocked(g.ID, g.Revision, "worker restarted")
			g.PendingJob = nil
			g.UpdatedAt = now
			deadlineExpired := (!g.OverallDeadline.IsZero() && !g.OverallDeadline.After(now)) ||
				(g.Attempt != nil && !g.Attempt.Deadline.IsZero() && !g.Attempt.Deadline.After(now))
			if deadlineExpired && !s.paused {
				g.State = coordStateFailed
				g.Error = "review attempt deadline expired across restart"
				g.NextRun = time.Time{}
				g.Session = nil
				s.cancelAttemptLocked(g, "deadline expired across restart", now)
			} else {
				g.State = coordStateReady
				g.NextRun = now
				if s.paused {
					g.Session = nil
					s.cancelAttemptLocked(g, "globally paused", now)
				} else if g.Attempt != nil {
					g.Attempt.State = coordStateReady
					g.Attempt.LeaseUntil = nil
					g.Attempt.Revision = g.Revision
					// Cancel orphaned in-flight specialists from the dead process and return their unconsumed reserved budget.
					for _, sp := range g.Attempt.Specialists {
						if sp.State == coordStateRunning {
							sp.State = "cancelled"
							sp.CancelReason = "coordinator restarted"
							doneAt := now
							sp.CompletedAt = &doneAt
							unconsumed := sp.Budget - sp.UsedSteps
							if unconsumed > 0 {
								g.Attempt.RemainingBudget += unconsumed
							}
						}
					}
				}
			}
			changed = true
		case coordStateWaiting:
			if g.PendingJob != nil {
				if g.PendingJob.DispatchKey == "" && g.PendingJob.ID != "" {
					g.PendingJob.DispatchKey = g.PendingJob.ID
					changed = true
				}
				if s.paused || g.PendingJob.ID == "" || g.PendingJob.Revision != g.Revision {
					g.Revision++
					s.recordRevokedRevLocked(g.ID, g.Revision)
					s.revokeGoalLeasesLocked(g.ID, g.Revision, "pending job invalidated")
					g.State = coordStateReady
					g.NextRun = now
					g.UpdatedAt = now
					g.PendingJob = nil
					g.Session = nil
					s.cancelAttemptLocked(g, "pending job invalidated", now)
					changed = true
				} else if !g.Device {
					g.Revision++
					s.recordRevokedRevLocked(g.ID, g.Revision)
					g.State = coordStateFailed
					g.Error = "cannot read: " + errDeviceNotAllowed.Error()
					g.UpdatedAt = now
					g.PendingJob = nil
					g.Session = nil
					s.cancelAttemptLocked(g, "device not allowed", now)
					changed = true
				} else if deviceRevoked {
					g.Revision++
					s.recordRevokedRevLocked(g.ID, g.Revision)
					g.State = coordStateFailed
					g.Error = "cannot read: device connection revoked"
					g.UpdatedAt = now
					g.PendingJob = nil
					g.Session = nil
					s.cancelAttemptLocked(g, "device revoked", now)
					changed = true
				} else if !hasDevice {
					g.Revision++
					s.recordRevokedRevLocked(g.ID, g.Revision)
					g.State = coordStateFailed
					g.Error = "cannot read: no device token configured"
					g.UpdatedAt = now
					g.PendingJob = nil
					g.Session = nil
					s.cancelAttemptLocked(g, "no device token", now)
					changed = true
				} else if g.PendingJob.Deadline != nil && !g.PendingJob.Deadline.After(now) {
					g.Revision++
					s.recordRevokedRevLocked(g.ID, g.Revision)
					g.State = coordStateFailed
					g.Error = "device read deadline expired"
					g.UpdatedAt = now
					g.PendingJob = nil
					g.Session = nil
					s.cancelAttemptLocked(g, "device read deadline expired", now)
					changed = true
				} else if !g.PendingJob.Effectful && g.PendingJob.LeaseUntil != nil {
					// Idempotent device reads clear their active poll backoff lease on restart so a
					// reconnecting device recovers the same job ID immediately. Non-read effectful
					// jobs and DurableLease records preserve their LeaseUntil strictly across restarts.
					g.PendingJob.LeaseUntil = nil
					changed = true
				}
			} else if g.Once && g.NextRun.IsZero() {
				g.Revision++
				s.recordRevokedRevLocked(g.ID, g.Revision)
				hasUnansweredUser := len(g.Messages) > 0 && g.Messages[len(g.Messages)-1].Role == "user"
				if g.Result != "" && g.Session == nil && !hasUnansweredUser {
					g.State = coordStateCompleted
					g.NextRun = time.Time{}
				} else {
					g.State = coordStateReady
					g.NextRun = now
				}
				g.UpdatedAt = now
				changed = true
			} else if g.NextRun.IsZero() || !g.NextRun.After(now) {
				g.State = coordStateReady
				g.NextRun = now
				g.UpdatedAt = now
				changed = true
			}
		case coordStateReady:
			if g.PendingJob != nil {
				g.PendingJob = nil
				changed = true
			}
		case coordStatePaused, coordStateFailed, coordStateCompleted:
			if g.PendingJob != nil {
				g.PendingJob = nil
				changed = true
			}
			if g.Session != nil {
				g.Session = nil
				changed = true
			}
			if g.Attempt != nil && g.Attempt.State == coordStateRunning {
				s.cancelAttemptLocked(g, "goal inactive on recovery", now)
				changed = true
			}
			if g.State == coordStateCompleted && !g.NextRun.IsZero() {
				g.NextRun = time.Time{}
				changed = true
			}
		default:
			g.Revision++
			s.recordRevokedRevLocked(g.ID, g.Revision)
			g.State = coordStateReady
			g.NextRun = now
			g.UpdatedAt = now
			g.PendingJob = nil
			g.Session = nil
			s.cancelAttemptLocked(g, "invalid state recovered", now)
			changed = true
		}
	}
	// Preserve unexpired durable leases across restarts; revoke leases whose deadline or revision expired.
	for _, l := range s.leases {
		if l.Revoked {
			continue
		}
		if s.paused {
			l.Revoked = true
			l.RevokeReason = "globally paused"
			changed = true
			continue
		}
		if !l.Deadline.IsZero() && !l.Deadline.After(now) {
			l.Revoked = true
			l.RevokeReason = "deadline expired"
			changed = true
			continue
		}
		if l.GoalID != "" {
			if minRev, ok := s.revokedRevisions[l.GoalID]; ok && l.Revision < minRev {
				l.Revoked = true
				l.RevokeReason = "revision superseded"
				changed = true
			}
		}
	}
	s.dispatchedAt = make(map[string]time.Time)
	if !changed {
		return nil
	}
	return s.saveLocked()
}

func (s *Store) ListGoals() []GoalView {
	s.mu.Lock()
	defer s.mu.Unlock()

	records := make([]*GoalRecord, 0, len(s.goals))
	for _, g := range s.goals {
		records = append(records, g)
	}
	sort.Slice(records, func(i, j int) bool {
		if !records[i].CreatedAt.Equal(records[j].CreatedAt) {
			return records[i].CreatedAt.After(records[j].CreatedAt)
		}
		return records[i].ID < records[j].ID
	})

	out := make([]GoalView, 0, len(records))
	for _, g := range records {
		out = append(out, g.view())
	}
	return out
}

func (s *Store) Profile() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.profile
}

func (s *Store) Settings() (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.profile, s.paused
}

func (s *Store) UpdateSettings(profile *string, paused *bool) (map[string]int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	oldProfile := s.profile
	oldPaused := s.paused
	resumed := false
	changed := false

	if profile != nil && *profile != s.profile {
		s.profile = *profile
		changed = true
	}

	var prevGoals map[string]*GoalRecord
	var prevRevokedRevs map[string]int64
	var prevLeases map[string]*DurableLease
	var revokedRevs map[string]int64
	var revokedJobIDs []string

	if paused != nil && *paused != s.paused {
		s.paused = *paused
		changed = true
		if *paused {
			now := s.now().UTC()
			prevGoals = make(map[string]*GoalRecord)
			prevRevokedRevs = s.cloneRevokedRevsLocked()
			prevLeases = s.cloneLeasesLocked()
			revokedRevs = make(map[string]int64)
			for id, g := range s.goals {
				if g.State == coordStateRunning || g.PendingJob != nil {
					prevGoals[id] = g.clone()
					if g.PendingJob != nil {
						revokedJobIDs = append(revokedJobIDs, g.PendingJob.ID)
					}
					g.Revision++
					s.recordRevokedRevLocked(id, g.Revision)
					g.State = coordStateReady
					g.PendingJob = nil
					g.Session = nil
					s.cancelAttemptLocked(g, "globally paused", now)
					g.NextRun = now
					g.UpdatedAt = now
					revokedRevs[id] = g.Revision
				}
			}
			s.revokeAllLeasesLocked("globally paused")
		} else {
			resumed = true
		}
	}

	if !changed {
		return nil, false, nil
	}

	if err := s.saveLocked(); err != nil {
		s.profile = oldProfile
		s.paused = oldPaused
		for id, prev := range prevGoals {
			s.goals[id] = prev
		}
		if prevRevokedRevs != nil {
			s.revokedRevisions = prevRevokedRevs
		}
		if prevLeases != nil {
			s.leases = prevLeases
		}
		return nil, false, err
	}

	for _, jobID := range revokedJobIDs {
		delete(s.dispatchedAt, jobID)
	}
	return revokedRevs, resumed, nil
}

func (s *Store) CreateGoal(goalText, rawURL string, interval int, allowDevice bool) (GoalView, error) {
	return s.CreateGoalWithOptions(goalText, rawURL, interval, GoalOptions{Device: allowDevice})
}

func (s *Store) CreateGoalWithOptions(goalText, rawURL string, interval int, opts GoalOptions) (GoalView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.goals) >= coordMaxGoals {
		return GoalView{}, errGoalLimit
	}
	id, err := coordRandomID(12)
	if err != nil {
		return GoalView{}, fmt.Errorf("generate goal id: %w", err)
	}
	if opts.Once {
		interval = 0
	}

	now := s.now().UTC()
	rec := &GoalRecord{
		ID:                id,
		Workspace:         strings.TrimSpace(opts.Workspace),
		Goal:              goalText,
		URL:               rawURL,
		Interval:          interval,
		Device:            opts.Device,
		Once:              opts.Once,
		Browser:           opts.Browser,
		OpenPage:          opts.OpenPage,
		BrowserBinding:    opts.BrowserBinding,
		BrowserGeneration: opts.BrowserGeneration,
		MaxSteps:          opts.MaxSteps,
		MaxSpecialists:    opts.MaxSpecialists,
		OverallDeadline:   opts.Deadline.UTC(),
		State:             coordStateReady,
		CreatedAt:         now,
		UpdatedAt:         now,
		NextRun:           now,
		History:           []HistoryEntry{},
		Messages: []GoalMessage{{
			Role: "user",
			Text: goalText,
			Time: now.Format(time.RFC3339),
		}},
		Revision: 1,
	}
	if opts.Deadline.IsZero() {
		rec.OverallDeadline = time.Time{}
	}
	s.goals[id] = rec
	if err := s.saveLocked(); err != nil {
		delete(s.goals, id)
		return GoalView{}, err
	}
	return rec.view(), nil
}

func (s *Store) AddGoalMessage(id, text string) (GoalView, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	g, ok := s.goals[id]
	if !ok {
		return GoalView{}, 0, errGoalNotFound
	}
	prev := g.clone()
	prevRevoked := s.cloneRevokedRevsLocked()
	prevLeases := s.cloneLeasesLocked()
	oldJobID := ""
	if g.PendingJob != nil {
		oldJobID = g.PendingJob.ID
	}

	now := s.now().UTC()
	g.Messages = append(g.Messages, GoalMessage{
		Role: "user",
		Text: text,
		Time: now.Format(time.RFC3339),
	})
	g.Messages = coordBoundMessages(g.Messages)
	g.ReportEvidence = ""
	g.Revision++
	s.recordRevokedRevLocked(id, g.Revision)
	s.revokeGoalLeasesLocked(id, g.Revision, "superseded by follow-up message")
	g.State = coordStateReady
	g.Error = ""
	g.PendingJob = nil
	g.Session = nil
	s.cancelAttemptLocked(g, "superseded by follow-up message", now)
	g.NextRun = now
	g.UpdatedAt = now

	if err := s.saveLocked(); err != nil {
		s.goals[id] = prev
		s.revokedRevisions = prevRevoked
		s.leases = prevLeases
		return GoalView{}, 0, err
	}
	if oldJobID != "" {
		delete(s.dispatchedAt, oldJobID)
	}
	return g.view(), g.Revision, nil
}

func (s *Store) PauseGoal(id string) (GoalView, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	g, ok := s.goals[id]
	if !ok {
		return GoalView{}, 0, errGoalNotFound
	}
	prev := g.clone()
	prevRevoked := s.cloneRevokedRevsLocked()
	prevLeases := s.cloneLeasesLocked()
	oldJobID := ""
	if g.PendingJob != nil {
		oldJobID = g.PendingJob.ID
	}

	now := s.now().UTC()
	g.Revision++
	s.recordRevokedRevLocked(id, g.Revision)
	s.revokeGoalLeasesLocked(id, g.Revision, "goal paused")
	g.State = coordStatePaused
	g.UpdatedAt = now
	g.PendingJob = nil
	g.Session = nil
	s.cancelAttemptLocked(g, "goal paused", now)

	if err := s.saveLocked(); err != nil {
		s.goals[id] = prev
		s.revokedRevisions = prevRevoked
		s.leases = prevLeases
		return GoalView{}, 0, err
	}
	if oldJobID != "" {
		delete(s.dispatchedAt, oldJobID)
	}
	return g.view(), g.Revision, nil
}

func (s *Store) ResumeGoal(id string) (GoalView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	g, ok := s.goals[id]
	if !ok {
		return GoalView{}, errGoalNotFound
	}
	if g.State != coordStatePaused && g.State != coordStateFailed {
		return g.view(), nil
	}
	// Resume rechecks active connection grants before re-queuing work.
	if g.Device && s.isConnectionRevokedLocked("device") {
		return GoalView{}, errConnectionRevoked
	}
	if g.Browser && s.isConnectionRevokedLocked("browser") {
		return GoalView{}, errConnectionRevoked
	}
	if g.Browser && g.BrowserGeneration > 0 {
		if c, ok := s.connections["browser"]; ok && (c.Generation != g.BrowserGeneration || (g.BrowserBinding != "" && c.Account != "" && c.Account != g.BrowserBinding)) {
			return GoalView{}, errConnectionRevoked
		}
	}

	prev := g.clone()
	prevRevoked := s.cloneRevokedRevsLocked()
	now := s.now().UTC()
	wasFailed := g.State == coordStateFailed

	g.Revision++
	s.recordRevokedRevLocked(id, g.Revision)
	g.Error = ""
	g.PendingJob = nil
	g.Session = nil
	g.Attempt = nil
	g.UpdatedAt = now
	if g.Once || wasFailed || g.NextRun.IsZero() || !g.NextRun.After(now) {
		g.State = coordStateReady
		g.NextRun = now
	} else {
		g.State = coordStateWaiting
	}

	if err := s.saveLocked(); err != nil {
		s.goals[id] = prev
		s.revokedRevisions = prevRevoked
		return GoalView{}, err
	}
	return g.view(), nil
}

func (s *Store) TriggerRun(id string) (GoalView, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	g, ok := s.goals[id]
	if !ok {
		return GoalView{}, 0, errGoalNotFound
	}
	prev := g.clone()
	prevRevoked := s.cloneRevokedRevsLocked()
	prevLeases := s.cloneLeasesLocked()
	oldJobID := ""
	if g.PendingJob != nil {
		oldJobID = g.PendingJob.ID
	}

	now := s.now().UTC()
	g.Revision++
	s.recordRevokedRevLocked(id, g.Revision)
	s.revokeGoalLeasesLocked(id, g.Revision, "manual run triggered")
	g.State = coordStateReady
	g.Error = ""
	g.PendingJob = nil
	g.Session = nil
	s.cancelAttemptLocked(g, "manual run triggered", now)
	g.NextRun = now
	g.UpdatedAt = now

	if err := s.saveLocked(); err != nil {
		s.goals[id] = prev
		s.revokedRevisions = prevRevoked
		s.leases = prevLeases
		return GoalView{}, 0, err
	}
	if oldJobID != "" {
		delete(s.dispatchedAt, oldJobID)
	}
	return g.view(), g.Revision, nil
}

func (s *Store) DeleteGoal(id string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	g, ok := s.goals[id]
	if !ok {
		return 0, errGoalNotFound
	}
	prev := g.clone()
	prevRevoked := s.cloneRevokedRevsLocked()
	prevLeases := s.cloneLeasesLocked()
	lastRev := g.Revision
	oldJobID := ""
	if g.PendingJob != nil {
		oldJobID = g.PendingJob.ID
	}

	delete(s.goals, id)
	s.recordRevokedRevLocked(id, lastRev+1)
	s.revokeGoalLeasesLocked(id, lastRev+1, "goal deleted")
	if err := s.saveLocked(); err != nil {
		s.goals[id] = prev
		s.revokedRevisions = prevRevoked
		s.leases = prevLeases
		return 0, err
	}
	if oldJobID != "" {
		delete(s.dispatchedAt, oldJobID)
	}
	return lastRev, nil
}

func (s *Store) HasGoal(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.goals[id]
	return ok
}

func (s *Store) ClaimDueGoal() (GoalRecord, bool, error) {
	return s.ClaimDueGoalWithAttempt(coordDefaultReviewTimeout, coordDefaultJobLease)
}

func (s *Store) ClaimDueGoalWithAttempt(reviewTimeout, leaseDur time.Duration) (GoalRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.paused {
		return GoalRecord{}, false, nil
	}

	now := s.now().UTC()
	var chosen *GoalRecord
	expiredAny := false
	for _, g := range s.goals {
		scheduledWaiting := g.State == coordStateWaiting && g.PendingJob == nil
		if g.State != coordStateReady && !scheduledWaiting {
			continue
		}
		if g.NextRun.After(now) {
			continue
		}
		if !g.OverallDeadline.IsZero() && !g.OverallDeadline.After(now) {
			g.Revision++
			s.recordRevokedRevLocked(g.ID, g.Revision)
			g.State = coordStateFailed
			g.Error = "task deadline expired"
			g.NextRun = time.Time{}
			g.UpdatedAt = now
			g.Session = nil
			g.PendingJob = nil
			s.cancelAttemptLocked(g, "task deadline expired", now)
			expiredAny = true
			continue
		}
		if chosen == nil || g.NextRun.Before(chosen.NextRun) || (g.NextRun.Equal(chosen.NextRun) && g.ID < chosen.ID) {
			chosen = g
		}
	}
	if chosen == nil {
		if expiredAny {
			if err := s.saveLocked(); err != nil {
				return GoalRecord{}, false, err
			}
		}
		return GoalRecord{}, false, nil
	}

	prev := chosen.clone()
	// A device response can resume this goal before the previous worker exits.
	chosen.Revision++
	chosen.State = coordStateRunning
	chosen.UpdatedAt = now

	maxSteps := chosen.effectiveMaxSteps()
	usedSteps := 0
	if chosen.Session != nil {
		usedSteps = chosen.Session.Steps
	}
	remaining := maxSteps - usedSteps
	if remaining < 0 {
		remaining = 0
	}
	var attemptID string
	var deadline time.Time
	if chosen.Attempt != nil && !chosen.Attempt.Cancelled && chosen.Session != nil && chosen.Attempt.State == coordStateReady && !chosen.Attempt.Deadline.IsZero() && chosen.Attempt.Deadline.After(now) {
		attemptID = chosen.Attempt.ID
		deadline = chosen.Attempt.Deadline
	} else {
		var err error
		attemptID, err = coordRandomID(12)
		if err != nil {
			s.goals[chosen.ID] = prev
			return GoalRecord{}, false, fmt.Errorf("generate attempt id: %w", err)
		}
		if reviewTimeout > 0 {
			deadline = now.Add(reviewTimeout)
		}
	}
	if !chosen.OverallDeadline.IsZero() && (deadline.IsZero() || chosen.OverallDeadline.Before(deadline)) {
		deadline = chosen.OverallDeadline
	}
	var leaseUntil *time.Time
	if leaseDur > 0 {
		lu := now.Add(leaseDur)
		leaseUntil = &lu
	}
	maxSpec := chosen.MaxSpecialists
	if maxSpec <= 0 {
		maxSpec = coordDefaultMaxSpecialists
	}
	var priorSpecialists []*SpecialistAttempt
	if chosen.Attempt != nil && chosen.Attempt.ID == attemptID {
		priorSpecialists = chosen.Attempt.Specialists
	}
	chosen.Attempt = &AttemptRecord{
		ID:              attemptID,
		Workspace:       chosen.Workspace,
		Revision:        chosen.Revision,
		State:           coordStateRunning,
		StartedAt:       now,
		Deadline:        deadline,
		OverallDeadline: chosen.OverallDeadline,
		LeaseUntil:      leaseUntil,
		MaxSteps:        maxSteps,
		UsedSteps:       usedSteps,
		RemainingBudget: remaining,
		MaxSpecialists:  maxSpec,
		Specialists:     priorSpecialists,
	}

	if err := s.saveLocked(); err != nil {
		s.goals[chosen.ID] = prev
		return GoalRecord{}, false, err
	}
	return *chosen.clone(), true, nil
}

// CheckpointSession durably records intermediate review evidence and consumed step budget
// so a crash mid-review preserves progress and budget bounds across restarts.
func (s *Store) CheckpointSession(id string, rev int64, session ReviewSession) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.paused {
		return false, nil
	}
	g, ok := s.goals[id]
	if !ok || g.Revision != rev || g.State != coordStateRunning {
		return false, nil
	}
	prev := g.clone()
	now := s.now().UTC()
	sc := session
	sc.Completed = append([]Decision(nil), sc.Completed...)
	sc.Evidence = coordTruncateUTF8(sc.Evidence, coordMaxEvidenceBytes)
	sc.MemorySourceVersions = maps.Clone(sc.MemorySourceVersions)
	g.Session = &sc
	g.UpdatedAt = now
	if g.Attempt != nil {
		g.Attempt.UsedSteps = sc.Steps
		rem := g.Attempt.MaxSteps - sc.Steps
		if rem < 0 {
			rem = 0
		}
		g.Attempt.RemainingBudget = rem
	}
	if err := s.saveLocked(); err != nil {
		s.goals[id] = prev
		return false, err
	}
	return true, nil
}

func (s *Store) NextWakeTime() (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.paused {
		return time.Time{}, false
	}

	var earliest time.Time
	found := false
	for _, g := range s.goals {
		if g.State != coordStateReady && !(g.State == coordStateWaiting && g.PendingJob == nil) {
			continue
		}
		if !found || g.NextRun.Before(earliest) {
			earliest = g.NextRun
			found = true
		}
	}
	return earliest, found
}

// A failed write leaves the last durable claim on disk for restart recovery.
// Expose a retryable failure in memory instead of showing an exited worker as running.
func (s *Store) finishLocked(previous *GoalRecord) error {
	if err := s.saveLocked(); err != nil {
		previous.State = coordStateFailed
		previous.Session = nil
		previous.PendingJob = nil
		previous.UpdatedAt = s.now().UTC()
		previous.Error = "Could not save the review. Check storage space and permissions, then run again."
		if errors.Is(err, errStateTooLarge) {
			previous.Error = "State size limit reached. Delete an unused responsibility, then run again."
		}
		s.goals[previous.ID] = previous
		return err
	}
	return nil
}

func (s *Store) CommitReport(id string, rev int64, reportText, evidence string) (bool, error) {
	return s.CommitReportWithSources(id, rev, reportText, evidence, nil, nil)
}

func (s *Store) CommitReportWithSources(id string, rev int64, reportText, evidence string, sourceVersions map[string]uint64, validate func() error) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.paused {
		return false, nil
	}
	g, ok := s.goals[id]
	if !ok || g.Revision != rev || g.State != coordStateRunning {
		return false, nil
	}
	if validate != nil {
		if err := validate(); err != nil {
			return false, err
		}
	}

	prev := g.clone()
	now := s.now().UTC()
	ts := now.Format(time.RFC3339)
	clean := coordTruncateUTF8(strings.TrimSpace(reportText), coordMaxResultBytes)
	unansweredUser := len(g.Messages) > 0 && g.Messages[len(g.Messages)-1].Role == "user"
	duplicate := !unansweredUser && g.Result != "" && coordNormalizeReport(clean) == coordNormalizeReport(g.Result)
	svCopy := cloneSourceVersions(sourceVersions)

	// A model can paraphrase the same observation on every review.
	var digest string
	if evidence != "" {
		digest = fmt.Sprintf("%x", sha256.Sum256([]byte(evidence)))
		if !unansweredUser {
			duplicate = duplicate || digest == g.ReportEvidence
		}
	}
	if digest != "" || !duplicate {
		g.ReportEvidence = digest
	}
	if !duplicate {
		g.Result = clean
		g.ResultSourceVersions = cloneSourceVersions(svCopy)
		g.History = append(g.History, HistoryEntry{
			Time:           ts,
			Text:           clean,
			SourceVersions: cloneSourceVersions(svCopy),
		})
		g.History = coordBoundHistory(g.History)
		g.Messages = append(g.Messages, GoalMessage{
			Role:           "assistant",
			Text:           clean,
			Time:           ts,
			SourceVersions: cloneSourceVersions(svCopy),
		})
		g.Messages = coordBoundMessages(g.Messages)
	} else if len(svCopy) > 0 {
		g.ResultSourceVersions = mergeSourceVersions(g.ResultSourceVersions, svCopy)
		if n := len(g.History); n > 0 && coordNormalizeReport(g.History[n-1].Text) == coordNormalizeReport(g.Result) {
			g.History[n-1].SourceVersions = mergeSourceVersions(g.History[n-1].SourceVersions, svCopy)
		}
		if n := len(g.Messages); n > 0 && g.Messages[n-1].Role == "assistant" && coordNormalizeReport(g.Messages[n-1].Text) == coordNormalizeReport(g.Result) {
			g.Messages[n-1].SourceVersions = mergeSourceVersions(g.Messages[n-1].SourceVersions, svCopy)
		}
	}
	if g.Once {
		g.State = coordStateCompleted
		g.NextRun = time.Time{}
	} else {
		g.State = coordStateWaiting
		g.NextRun = now.Add(time.Duration(g.Interval) * time.Second)
	}
	g.Error = ""
	g.UpdatedAt = now
	g.Session = nil
	g.PendingJob = nil
	if g.Attempt != nil {
		g.Attempt.State = coordStateCompleted
		g.Attempt.LeaseUntil = nil
	}

	if err := s.finishLocked(prev); err != nil {
		return false, err
	}
	return true, nil
}

// ScrubMemorySources removes any persisted goal reports, history entries,
// assistant messages, and checkpointed review sessions that depended on any of
// the forgotten memory source keys, then durably rewrites state.json.
func (s *Store) ScrubMemorySources(forgottenKeys map[string]struct{}) (int, map[string]int64, error) {
	if len(forgottenKeys) == 0 {
		return 0, nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	prevGoals := make(map[string]*GoalRecord)
	prevRevokedRevs := s.cloneRevokedRevsLocked()
	prevLeases := s.cloneLeasesLocked()
	revokedGoals := make(map[string]int64)
	var revokedJobs []string
	scrubbedGoals := 0

	for id, g := range s.goals {
		goalChanged := false
		scrubResult := sourceVersionsMatchAny(g.ResultSourceVersions, forgottenKeys)

		var newHistory []HistoryEntry
		historyChanged := false
		for _, h := range g.History {
			if sourceVersionsMatchAny(h.SourceVersions, forgottenKeys) {
				historyChanged = true
				if g.Result != "" && coordNormalizeReport(h.Text) == coordNormalizeReport(g.Result) {
					scrubResult = true
				}
				continue
			}
			newHistory = append(newHistory, h)
		}

		var newMessages []GoalMessage
		messagesChanged := false
		for _, m := range g.Messages {
			if sourceVersionsMatchAny(m.SourceVersions, forgottenKeys) {
				messagesChanged = true
				if g.Result != "" && m.Role == "assistant" && coordNormalizeReport(m.Text) == coordNormalizeReport(g.Result) {
					scrubResult = true
				}
				continue
			}
			newMessages = append(newMessages, m)
		}

		scrubSession := g.Session != nil && sourceVersionsMatchAny(g.Session.MemorySourceVersions, forgottenKeys)

		if !scrubResult && !historyChanged && !messagesChanged && !scrubSession {
			continue
		}

		prevGoals[id] = g.clone()
		if scrubResult {
			g.Result = ""
			g.ResultSourceVersions = nil
			g.ReportEvidence = ""
			goalChanged = true
		}
		if historyChanged {
			if newHistory == nil {
				newHistory = []HistoryEntry{}
			}
			g.History = newHistory
			goalChanged = true
		}
		if messagesChanged {
			if newMessages == nil {
				newMessages = []GoalMessage{}
			}
			g.Messages = newMessages
			goalChanged = true
		}
		if scrubSession || (goalChanged && (g.State == coordStateRunning || g.Session != nil)) {
			hadPendingJob := g.PendingJob != nil
			if hadPendingJob {
				revokedJobs = append(revokedJobs, g.PendingJob.ID)
				g.PendingJob = nil
			}
			g.Session = nil
			g.Revision++
			s.recordRevokedRevLocked(g.ID, g.Revision)
			s.revokeGoalLeasesLocked(g.ID, g.Revision, "memory source forgotten")
			s.cancelAttemptLocked(g, "memory source forgotten", now)
			revokedGoals[g.ID] = g.Revision
			if g.State == coordStateRunning || (g.State == coordStateWaiting && hadPendingJob) {
				g.State = coordStateReady
				g.NextRun = now
			}
			goalChanged = true
		}
		if goalChanged {
			g.UpdatedAt = now
			scrubbedGoals++
		}
	}

	if scrubbedGoals == 0 {
		return 0, nil, nil
	}
	if err := s.saveLocked(); err != nil {
		for id, prev := range prevGoals {
			s.goals[id] = prev
		}
		s.revokedRevisions = prevRevokedRevs
		s.leases = prevLeases
		return 0, nil, err
	}
	for _, jobID := range revokedJobs {
		delete(s.dispatchedAt, jobID)
	}
	return scrubbedGoals, revokedGoals, nil
}

func cloneSourceVersions(in map[string]uint64) map[string]uint64 {
	if len(in) == 0 {
		return nil
	}
	return maps.Clone(in)
}

func mergeSourceVersions(dst, src map[string]uint64) map[string]uint64 {
	if len(src) == 0 {
		return dst
	}
	out := make(map[string]uint64, len(dst)+len(src))
	for k, v := range dst {
		out[k] = v
	}
	for k, v := range src {
		if cur, ok := out[k]; !ok || v > cur {
			out[k] = v
		}
	}
	return out
}

func sourceVersionsMatchAny(sv map[string]uint64, keys map[string]struct{}) bool {
	if len(sv) == 0 || len(keys) == 0 {
		return false
	}
	for k := range sv {
		if _, ok := keys[k]; ok {
			return true
		}
	}
	return false
}

func (s *Store) CommitWait(id string, rev int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.paused {
		return false, nil
	}
	g, ok := s.goals[id]
	if !ok || g.Revision != rev || g.State != coordStateRunning {
		return false, nil
	}

	prev := g.clone()
	now := s.now().UTC()
	if g.Once {
		g.State = coordStateCompleted
		g.NextRun = time.Time{}
	} else {
		g.State = coordStateWaiting
		g.NextRun = now.Add(time.Duration(g.Interval) * time.Second)
	}
	g.Error = ""
	g.UpdatedAt = now
	g.Session = nil
	g.PendingJob = nil
	if g.Attempt != nil {
		g.Attempt.State = coordStateCompleted
		g.Attempt.LeaseUntil = nil
	}

	if err := s.finishLocked(prev); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) CommitRetryWait(id string, rev int64, errMsg string) (bool, error) {
	return s.commitRetryAfter(id, rev, errMsg, 0)
}

func coordInferenceRetryDelay(retryNum int) time.Duration {
	if retryNum <= 1 {
		return coordInferenceRetryBaseDelay
	}
	delay := coordInferenceRetryBaseDelay
	for i := 1; i < retryNum && delay < coordInferenceRetryMaxDelay; i++ {
		delay *= 2
	}
	if delay > coordInferenceRetryMaxDelay {
		delay = coordInferenceRetryMaxDelay
	}
	return delay
}

// CommitInferenceRetry persists a bounded retry for a temporary inference outage,
// preserving the in-progress review session (collected evidence and step budget)
// across restarts unless the retry bound is exceeded.
func (s *Store) CommitInferenceRetry(id string, rev int64, session ReviewSession, errMsg string, delay time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.paused {
		return false, nil
	}
	g, ok := s.goals[id]
	if !ok || g.Revision != rev || g.State != coordStateRunning {
		return false, nil
	}

	prev := g.clone()
	now := s.now().UTC()
	if session.InferenceRetries <= 0 {
		session.InferenceRetries = 1
	}
	g.Error = coordTruncateUTF8(strings.TrimSpace(errMsg), coordMaxErrorBytes)
	g.UpdatedAt = now
	g.PendingJob = nil

	if session.InferenceRetries > coordMaxInferenceRetries {
		g.State = coordStateFailed
		g.NextRun = time.Time{}
		g.Session = nil
		s.cancelAttemptLocked(g, "inference retries exhausted", now)
		if g.Error == "" {
			g.Error = fmt.Sprintf("model temporarily unavailable after %d retries", coordMaxInferenceRetries)
		}
	} else {
		if delay <= 0 {
			delay = coordInferenceRetryDelay(session.InferenceRetries)
		}
		sessionCopy := session
		sessionCopy.Completed = append([]Decision(nil), sessionCopy.Completed...)
		sessionCopy.Evidence = coordTruncateUTF8(sessionCopy.Evidence, coordMaxEvidenceBytes)
		sessionCopy.MemorySourceVersions = cloneSourceVersions(sessionCopy.MemorySourceVersions)
		g.State = coordStateWaiting
		g.NextRun = now.Add(delay)
		g.Session = &sessionCopy
		if g.Attempt != nil {
			g.Attempt.State = coordStateWaiting
			g.Attempt.LeaseUntil = nil
			g.Attempt.UsedSteps = sessionCopy.Steps
			rem := g.Attempt.MaxSteps - sessionCopy.Steps
			if rem < 0 {
				rem = 0
			}
			g.Attempt.RemainingBudget = rem
		}
	}

	if err := s.finishLocked(prev); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) commitRetryAfter(id string, rev int64, errMsg string, delay time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.paused {
		return false, nil
	}
	g, ok := s.goals[id]
	if !ok || g.Revision != rev || g.State != coordStateRunning {
		return false, nil
	}

	prev := g.clone()
	now := s.now().UTC()
	g.Error = coordTruncateUTF8(strings.TrimSpace(errMsg), coordMaxErrorBytes)
	g.UpdatedAt = now
	g.Session = nil
	g.PendingJob = nil
	if g.Attempt != nil {
		g.Attempt.LeaseUntil = nil
	}
	if delay == 0 && !g.Once {
		delay = time.Duration(g.Interval) * time.Second
	}
	if delay <= 0 {
		g.State = coordStateFailed
		g.NextRun = time.Time{}
		s.cancelAttemptLocked(g, "retry exhausted", now)
	} else {
		g.State = coordStateWaiting
		g.NextRun = now.Add(delay)
		if g.Attempt != nil {
			g.Attempt.State = coordStateWaiting
		}
	}

	if err := s.finishLocked(prev); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) CommitWaitingJob(id string, rev int64, session ReviewSession, relPath string) (PendingJob, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.paused {
		return PendingJob{}, false, nil
	}
	if s.isConnectionRevokedLocked("device") {
		return PendingJob{}, false, errConnectionRevoked
	}
	g, ok := s.goals[id]
	if !ok || g.Revision != rev || g.State != coordStateRunning {
		return PendingJob{}, false, nil
	}
	if !g.Device {
		return PendingJob{}, false, errDeviceNotAllowed
	}

	jobID, err := coordRandomID(16)
	if err != nil {
		return PendingJob{}, false, fmt.Errorf("generate device job id: %w", err)
	}

	prev := g.clone()
	now := s.now().UTC()
	var jobDeadline *time.Time
	if !g.OverallDeadline.IsZero() {
		d := g.OverallDeadline
		jobDeadline = &d
	}
	job := &PendingJob{
		ID:          jobID,
		DispatchKey: jobID,
		Path:        relPath,
		Revision:    rev,
		CreatedAt:   now,
		Deadline:    jobDeadline,
	}
	sessionCopy := session
	sessionCopy.Completed = append([]Decision(nil), sessionCopy.Completed...)
	sessionCopy.Evidence = coordTruncateUTF8(sessionCopy.Evidence, coordMaxEvidenceBytes)
	sessionCopy.MemorySourceVersions = cloneSourceVersions(sessionCopy.MemorySourceVersions)

	g.State = coordStateWaiting
	g.Error = ""
	g.UpdatedAt = now
	g.Session = &sessionCopy
	g.PendingJob = job
	if g.Attempt != nil {
		g.Attempt.State = coordStateWaiting
		g.Attempt.LeaseUntil = nil
		g.Attempt.UsedSteps = sessionCopy.Steps
		rem := g.Attempt.MaxSteps - sessionCopy.Steps
		if rem < 0 {
			rem = 0
		}
		g.Attempt.RemainingBudget = rem
	}

	if err := s.finishLocked(prev); err != nil {
		return PendingJob{}, false, err
	}
	return *job, true, nil
}

func (s *Store) CommitFailure(id string, rev int64, errMsg string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.paused {
		return false, nil
	}
	g, ok := s.goals[id]
	if !ok || g.Revision != rev || g.State != coordStateRunning {
		return false, nil
	}

	prev := g.clone()
	now := s.now().UTC()
	g.State = coordStateFailed
	g.Error = coordTruncateUTF8(strings.TrimSpace(errMsg), coordMaxErrorBytes)
	g.UpdatedAt = now
	g.Session = nil
	g.PendingJob = nil
	s.cancelAttemptLocked(g, g.Error, now)

	if err := s.finishLocked(prev); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) LeaseDeviceJob(lease time.Duration) (string, string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.paused || s.isConnectionRevokedLocked("device") {
		return "", "", false
	}

	now := s.now().UTC()
	var chosenGoal *GoalRecord
	var chosen *PendingJob
	var chosenDispatched bool

	for _, g := range s.goals {
		if !g.Device || g.State != coordStateWaiting || g.PendingJob == nil {
			continue
		}
		job := g.PendingJob
		if job.Revision != g.Revision {
			continue
		}
		if job.Deadline != nil && !job.Deadline.After(now) {
			continue
		}
		if job.LeaseUntil != nil && job.LeaseUntil.After(now) {
			continue
		}
		lastDisp, hasDisp := s.dispatchedAt[job.ID]
		if hasDisp && now.Sub(lastDisp) < lease {
			continue
		}
		everDispatched := hasDisp || job.LeaseCount > 0

		// Prefer never-dispatched jobs first, then oldest job.
		if chosen == nil ||
			(!everDispatched && chosenDispatched) ||
			(everDispatched == chosenDispatched && (job.CreatedAt.Before(chosen.CreatedAt) || (job.CreatedAt.Equal(chosen.CreatedAt) && job.ID < chosen.ID))) {
			chosenGoal = g
			chosen = job
			chosenDispatched = everDispatched
		}
	}
	if chosen == nil {
		return "", "", false
	}

	prevGoal := chosenGoal.clone()
	leasedAt := now
	leaseUntil := now.Add(lease)
	chosen.LeasedAt = &leasedAt
	chosen.LeaseUntil = &leaseUntil
	chosen.LeaseCount++
	if chosen.DispatchKey == "" {
		chosen.DispatchKey = chosen.ID
	}
	if err := s.saveLocked(); err != nil {
		s.goals[chosenGoal.ID] = prevGoal
		return "", "", false
	}
	s.dispatchedAt[chosen.ID] = now
	return chosen.ID, chosen.Path, true
}

func (s *Store) CompleteDeviceJob(jobID, text, errText string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.paused || s.isConnectionRevokedLocked("device") {
		return false, nil
	}

	var target *GoalRecord
	for _, g := range s.goals {
		if g.Device && g.State == coordStateWaiting && g.PendingJob != nil && g.PendingJob.ID == jobID && g.PendingJob.Revision == g.Revision {
			target = g
			break
		}
	}
	if target == nil {
		return false, nil
	}

	prev := target.clone()
	now := s.now().UTC()
	path := target.PendingJob.Path

	var session ReviewSession
	if target.Session != nil {
		session = *target.Session
		session.Completed = append([]Decision(nil), target.Session.Completed...)
		session.MemorySourceVersions = cloneSourceVersions(target.Session.MemorySourceVersions)
	}
	label := fmt.Sprintf("device %s", path)
	var body string
	switch {
	case errText != "" && text != "":
		body = fmt.Sprintf("error: %s\n%s", errText, text)
	case errText != "":
		body = fmt.Sprintf("error: %s", errText)
	case text == "":
		body = "(empty)"
	default:
		body = text
	}
	session.Evidence = coordAppendEvidence(session.Evidence, label, body)
	session.LocalEvidence = true
	session.Completed = append(session.Completed, Decision{Action: "read", Text: path})

	target.PendingJob = nil
	target.Session = &session
	target.State = coordStateReady
	target.NextRun = now
	target.UpdatedAt = now
	if target.Attempt != nil {
		target.Attempt.State = coordStateReady
		target.Attempt.LeaseUntil = nil
	}

	if err := s.saveLocked(); err != nil {
		s.goals[target.ID] = prev
		return false, err
	}
	delete(s.dispatchedAt, jobID)
	return true, nil
}

func (g *GoalRecord) effectiveMaxSteps() int {
	if g.MaxSteps > 0 {
		return g.MaxSteps
	}
	return coordMaxDecisionsPerReview
}

func (g *GoalRecord) view() GoalView {
	hist := make([]HistoryEntry, len(g.History))
	for i, h := range g.History {
		hist[i] = HistoryEntry{Time: h.Time, Text: h.Text}
	}
	msgs := make([]GoalMessage, len(g.Messages))
	for i, m := range g.Messages {
		msgs[i] = GoalMessage{Role: m.Role, Text: m.Text, Time: m.Time}
	}
	if len(msgs) == 0 && g.Goal != "" {
		defaults := coordDefaultMessages(g)
		msgs = make([]GoalMessage, len(defaults))
		for i, m := range defaults {
			msgs[i] = GoalMessage{Role: m.Role, Text: m.Text, Time: m.Time}
		}
	}
	var pending, next, attemptDeadline string
	if g.State == coordStateWaiting {
		if g.PendingJob != nil {
			pending = g.PendingJob.Path
		} else if !g.NextRun.IsZero() {
			next = g.NextRun.UTC().Format(time.RFC3339)
		}
	}
	maxSteps := g.effectiveMaxSteps()
	stepsUsed := 0
	remBudget := maxSteps
	if g.Session != nil {
		stepsUsed = g.Session.Steps
		remBudget = maxSteps - stepsUsed
	}
	if g.Attempt != nil {
		if g.Attempt.MaxSteps > 0 {
			maxSteps = g.Attempt.MaxSteps
		}
		if g.Attempt.UsedSteps > stepsUsed {
			stepsUsed = g.Attempt.UsedSteps
		}
		remBudget = g.Attempt.RemainingBudget
		if !g.Attempt.Deadline.IsZero() {
			attemptDeadline = g.Attempt.Deadline.UTC().Format(time.RFC3339)
		}
	}
	if remBudget < 0 {
		remBudget = 0
	}
	return GoalView{
		ID:              g.ID,
		Workspace:       g.Workspace,
		Goal:            g.Goal,
		URL:             g.URL,
		Interval:        g.Interval,
		Device:          g.Device,
		Once:            g.Once,
		Browser:         g.Browser,
		OpenPage:        g.OpenPage,
		State:           g.State,
		Revision:        g.Revision,
		StepsUsed:       stepsUsed,
		MaxSteps:        maxSteps,
		RemainingBudget: remBudget,
		AttemptDeadline: attemptDeadline,
		Updated:         g.UpdatedAt.UTC().Format(time.RFC3339),
		Pending:         pending,
		Next:            next,
		Result:          g.Result,
		Error:           g.Error,
		History:         hist,
		Messages:        msgs,
	}
}

func (g *GoalRecord) clone() *GoalRecord {
	cp := *g
	cp.ResultSourceVersions = cloneSourceVersions(g.ResultSourceVersions)
	cp.History = make([]HistoryEntry, len(g.History))
	for i, h := range g.History {
		h.SourceVersions = cloneSourceVersions(h.SourceVersions)
		cp.History[i] = h
	}
	cp.Messages = make([]GoalMessage, len(g.Messages))
	for i, m := range g.Messages {
		m.SourceVersions = cloneSourceVersions(m.SourceVersions)
		cp.Messages[i] = m
	}
	if g.Session != nil {
		sc := *g.Session
		sc.Completed = append([]Decision(nil), sc.Completed...)
		sc.MemorySourceVersions = cloneSourceVersions(g.Session.MemorySourceVersions)
		cp.Session = &sc
	}
	if g.Attempt != nil {
		ac := *g.Attempt
		if g.Attempt.LeaseUntil != nil {
			t := *g.Attempt.LeaseUntil
			ac.LeaseUntil = &t
		}
		if len(g.Attempt.Specialists) > 0 {
			ac.Specialists = make([]*SpecialistAttempt, len(g.Attempt.Specialists))
			for i, sp := range g.Attempt.Specialists {
				if sp != nil {
					sc := *sp
					if sp.CompletedAt != nil {
						t := *sp.CompletedAt
						sc.CompletedAt = &t
					}
					ac.Specialists[i] = &sc
				}
			}
		}
		cp.Attempt = &ac
	}
	if g.PendingJob != nil {
		jc := *g.PendingJob
		if g.PendingJob.LeasedAt != nil {
			t := *g.PendingJob.LeasedAt
			jc.LeasedAt = &t
		}
		if g.PendingJob.LeaseUntil != nil {
			t := *g.PendingJob.LeaseUntil
			jc.LeaseUntil = &t
		}
		if g.PendingJob.Deadline != nil {
			t := *g.PendingJob.Deadline
			jc.Deadline = &t
		}
		cp.PendingJob = &jc
	}
	return &cp
}

func (s *Store) RevokedRevisions() map[string]int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.revokedRevisions)
}

func (s *Store) MinRevision(goalID string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revokedRevisions[goalID]
}

func (s *Store) GetGoalRecord(id string) (GoalRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.goals[id]
	if !ok {
		return GoalRecord{}, false
	}
	return *g.clone(), true
}

func (s *Store) SpawnSpecialist(goalID string, rev int64, name string, requestedBudget int, deadline time.Time) (SpecialistAttempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.paused {
		return SpecialistAttempt{}, errLeaseRevoked
	}
	g, ok := s.goals[goalID]
	if !ok {
		return SpecialistAttempt{}, errGoalNotFound
	}
	if g.Revision != rev || g.State != coordStateRunning || g.Attempt == nil || g.Attempt.Cancelled {
		return SpecialistAttempt{}, errLeaseRevoked
	}
	if requestedBudget <= 0 || requestedBudget > g.Attempt.RemainingBudget {
		return SpecialistAttempt{}, errBudgetExhausted
	}
	maxConc := g.Attempt.MaxSpecialists
	if maxConc <= 0 {
		maxConc = coordDefaultMaxSpecialists
	}
	active := 0
	for _, sp := range g.Attempt.Specialists {
		if sp.State == coordStateRunning {
			active++
		}
	}
	if active >= maxConc || len(g.Attempt.Specialists) >= coordMaxSpecialistsPerAttempt {
		return SpecialistAttempt{}, errSpecialistLimit
	}
	spID, err := coordRandomID(12)
	if err != nil {
		return SpecialistAttempt{}, fmt.Errorf("generate specialist id: %w", err)
	}
	now := s.now().UTC()
	effDeadline := deadline.UTC()
	if effDeadline.IsZero() || (!g.Attempt.Deadline.IsZero() && g.Attempt.Deadline.Before(effDeadline)) {
		effDeadline = g.Attempt.Deadline
	}
	if !effDeadline.IsZero() && !effDeadline.After(now) {
		return SpecialistAttempt{}, errLeaseExpired
	}
	prev := g.clone()
	sp := &SpecialistAttempt{
		ID:        spID,
		ParentID:  g.Attempt.ID,
		Name:      strings.TrimSpace(name),
		Revision:  rev,
		State:     coordStateRunning,
		Budget:    requestedBudget,
		StartedAt: now,
		Deadline:  effDeadline,
	}
	g.Attempt.RemainingBudget -= requestedBudget
	g.Attempt.Specialists = append(g.Attempt.Specialists, sp)
	g.UpdatedAt = now
	if err := s.saveLocked(); err != nil {
		s.goals[goalID] = prev
		return SpecialistAttempt{}, err
	}
	return *sp, nil
}

func (s *Store) CompleteSpecialist(goalID string, rev int64, specialistID string, usedSteps int, summary, errMsg string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.paused {
		return false, nil
	}
	g, ok := s.goals[goalID]
	if !ok || g.Revision != rev || g.State != coordStateRunning || g.Attempt == nil || g.Attempt.Cancelled {
		return false, nil
	}
	var target *SpecialistAttempt
	for _, sp := range g.Attempt.Specialists {
		if sp.ID == specialistID && sp.State == coordStateRunning && sp.Revision == rev {
			target = sp
			break
		}
	}
	if target == nil {
		return false, nil
	}
	prev := g.clone()
	now := s.now().UTC()
	if usedSteps < 0 {
		usedSteps = 0
	}
	if usedSteps > target.Budget {
		usedSteps = target.Budget
	}
	target.UsedSteps = usedSteps
	unconsumed := target.Budget - usedSteps
	if unconsumed > 0 {
		g.Attempt.RemainingBudget += unconsumed
	}
	g.Attempt.UsedSteps += usedSteps
	if g.Session != nil {
		g.Session.Steps += usedSteps
	}
	doneAt := now
	target.CompletedAt = &doneAt
	if strings.TrimSpace(errMsg) != "" {
		target.State = coordStateFailed
		target.Error = coordTruncateUTF8(strings.TrimSpace(errMsg), coordMaxErrorBytes)
	} else {
		target.State = coordStateCompleted
		target.Summary = coordTruncateUTF8(strings.TrimSpace(summary), coordMaxErrorBytes)
	}
	g.UpdatedAt = now
	if err := s.saveLocked(); err != nil {
		s.goals[goalID] = prev
		return false, err
	}
	return true, nil
}

// AcquireLease durably acquires or renews a non-read lease that survives restarts.
// It rejects re-issuance while unexpired by another holder, after revocation, or after deadline expiry.
func (s *Store) AcquireLease(id, kind, goalID, dispatchKey, holder string, rev int64, leaseDur time.Duration, deadline time.Time) (DurableLease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	id = strings.TrimSpace(id)
	holder = strings.TrimSpace(holder)
	if id == "" || holder == "" || leaseDur <= 0 {
		return DurableLease{}, errors.New("lease id, holder, and positive duration are required")
	}
	if s.paused {
		return DurableLease{}, errLeaseRevoked
	}
	if goalID != "" {
		if minRev, ok := s.revokedRevisions[goalID]; ok && rev < minRev {
			return DurableLease{}, errLeaseRevoked
		}
		if g, ok := s.goals[goalID]; ok && rev < g.Revision {
			return DurableLease{}, errLeaseRevoked
		}
	}
	now := s.now().UTC()
	prevLeases := s.cloneLeasesLocked()
	if existing, ok := s.leases[id]; ok {
		if existing.Revoked {
			return DurableLease{}, errLeaseRevoked
		}
		if !existing.Deadline.IsZero() && !existing.Deadline.After(now) {
			existing.Revoked = true
			existing.RevokeReason = "deadline expired"
			_ = s.saveLocked()
			return DurableLease{}, errLeaseExpired
		}
		if existing.LeaseUntil.After(now) && existing.Holder != holder {
			return DurableLease{}, errLeaseActive
		}
		if existing.DispatchKey != "" && dispatchKey != "" && existing.DispatchKey != dispatchKey {
			return DurableLease{}, errLeaseConflict
		}
		if dispatchKey == "" {
			dispatchKey = existing.DispatchKey
		}
		if deadline.IsZero() {
			deadline = existing.Deadline
		}
	} else {
		active := 0
		for _, l := range s.leases {
			if !l.Revoked {
				active++
			}
		}
		if active >= coordMaxLeases {
			return DurableLease{}, errLeaseLimit
		}
	}
	if dispatchKey == "" {
		dispatchKey = id
	}
	dl := deadline.UTC()
	if deadline.IsZero() {
		dl = time.Time{}
	}
	if !dl.IsZero() && !dl.After(now) {
		return DurableLease{}, errLeaseExpired
	}
	leaseUntil := now.Add(leaseDur)
	if !dl.IsZero() && dl.Before(leaseUntil) {
		leaseUntil = dl
	}
	rec := &DurableLease{
		ID:          id,
		Kind:        strings.TrimSpace(kind),
		GoalID:      goalID,
		DispatchKey: dispatchKey,
		Holder:      holder,
		Revision:    rev,
		AcquiredAt:  now,
		LeaseUntil:  leaseUntil,
		Deadline:    dl,
	}
	s.leases[id] = rec
	if err := s.saveLocked(); err != nil {
		s.leases = prevLeases
		return DurableLease{}, err
	}
	return *rec, nil
}

func (s *Store) RenewLease(id, holder string, rev int64, leaseDur time.Duration) (DurableLease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.paused {
		return DurableLease{}, errLeaseRevoked
	}
	existing, ok := s.leases[id]
	if !ok {
		return DurableLease{}, errLeaseNotFound
	}
	if existing.Revoked || existing.Holder != holder || existing.Revision != rev {
		return DurableLease{}, errLeaseRevoked
	}
	now := s.now().UTC()
	if !existing.Deadline.IsZero() && !existing.Deadline.After(now) {
		prev := s.cloneLeasesLocked()
		existing.Revoked = true
		existing.RevokeReason = "deadline expired"
		if err := s.saveLocked(); err != nil {
			s.leases = prev
		}
		return DurableLease{}, errLeaseExpired
	}
	prev := s.cloneLeasesLocked()
	nextUntil := now.Add(leaseDur)
	if !existing.Deadline.IsZero() && existing.Deadline.Before(nextUntil) {
		nextUntil = existing.Deadline
	}
	existing.LeaseUntil = nextUntil
	if err := s.saveLocked(); err != nil {
		s.leases = prev
		return DurableLease{}, err
	}
	return *existing, nil
}

func (s *Store) ReleaseLease(id, holder string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.leases[id]
	if !ok {
		return errLeaseNotFound
	}
	if holder != "" && existing.Holder != holder {
		return errLeaseActive
	}
	prev := s.cloneLeasesLocked()
	delete(s.leases, id)
	if err := s.saveLocked(); err != nil {
		s.leases = prev
		return err
	}
	return nil
}

func (s *Store) GetLease(id string) (DurableLease, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.leases[id]
	if !ok {
		return DurableLease{}, false
	}
	return *l, true
}

func (s *Store) ListLeases() []DurableLease {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]DurableLease, 0, len(s.leases))
	for _, l := range s.leases {
		out = append(out, *l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Store) EnsureConnection(name, account, label, device, origin string) (ConnectionRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	name = strings.TrimSpace(name)
	account = strings.TrimSpace(account)
	if name == "" || account == "" {
		return ConnectionRecord{}, false, errors.New("connection name and account are required")
	}
	now := s.now().UTC()
	prevConns := s.cloneConnectionsLocked()
	if existing, ok := s.connections[name]; ok {
		if existing.Account == account {
			cp := *existing
			if existing.RevokedAt != nil {
				t := *existing.RevokedAt
				cp.RevokedAt = &t
			}
			return cp, false, nil
		}
		existing.Account = account
		if strings.TrimSpace(label) != "" {
			existing.Label = strings.TrimSpace(label)
		}
		if strings.TrimSpace(device) != "" {
			existing.Device = strings.TrimSpace(device)
		}
		if strings.TrimSpace(origin) != "" {
			existing.Origin = strings.TrimSpace(origin)
		}
		existing.Generation++
		existing.Revoked = false
		existing.RevokedAt = nil
		existing.UpdatedAt = now
		if err := s.saveLocked(); err != nil {
			s.connections = prevConns
			return ConnectionRecord{}, false, err
		}
		return *existing, true, nil
	}
	rec := &ConnectionRecord{
		Name:       name,
		Account:    account,
		Label:      strings.TrimSpace(label),
		Device:     strings.TrimSpace(device),
		Origin:     strings.TrimSpace(origin),
		Generation: 1,
		UpdatedAt:  now,
	}
	s.connections[name] = rec
	if err := s.saveLocked(); err != nil {
		s.connections = prevConns
		return ConnectionRecord{}, false, err
	}
	return *rec, false, nil
}

func (s *Store) ReplaceConnectionAccount(name, newAccount, newLabel, device, origin string) (ConnectionRecord, ConnectionRecord, map[string]int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	name = strings.TrimSpace(name)
	newAccount = strings.TrimSpace(newAccount)
	if name == "" || newAccount == "" {
		return ConnectionRecord{}, ConnectionRecord{}, nil, errors.New("connection name and new account are required")
	}
	now := s.now().UTC()
	prevConns := s.cloneConnectionsLocked()
	prevGoals := make(map[string]*GoalRecord)
	prevRevoked := s.cloneRevokedRevsLocked()
	prevLeases := s.cloneLeasesLocked()

	var oldRec ConnectionRecord
	var newGen uint64 = 1
	if existing, ok := s.connections[name]; ok {
		oldRec = *existing
		newGen = existing.Generation + 1
		if strings.TrimSpace(newLabel) == "" {
			newLabel = existing.Label
		}
	}
	rec := &ConnectionRecord{
		Name:       name,
		Account:    newAccount,
		Label:      strings.TrimSpace(newLabel),
		Device:     strings.TrimSpace(device),
		Origin:     strings.TrimSpace(origin),
		Generation: newGen,
		Revoked:    false,
		UpdatedAt:  now,
	}
	s.connections[name] = rec

	revokedGoals := make(map[string]int64)
	var revokedJobs []string
	for id, g := range s.goals {
		usesConn := (name == "device" && g.Device) || (name == "browser" && g.Browser)
		if !usesConn {
			continue
		}
		if g.State == coordStateRunning || g.PendingJob != nil {
			prevGoals[id] = g.clone()
			if g.PendingJob != nil {
				revokedJobs = append(revokedJobs, g.PendingJob.ID)
			}
			g.Revision++
			s.recordRevokedRevLocked(id, g.Revision)
			s.revokeGoalLeasesLocked(id, g.Revision, "connection account replaced")
			g.State = coordStatePaused
			g.Error = fmt.Sprintf("connection %s account replaced; fresh selection and grant required", name)
			g.PendingJob = nil
			g.Session = nil
			s.cancelAttemptLocked(g, "connection account replaced", now)
			g.UpdatedAt = now
			revokedGoals[id] = g.Revision
		}
	}
	if err := s.saveLocked(); err != nil {
		s.connections = prevConns
		for id, prev := range prevGoals {
			s.goals[id] = prev
		}
		s.revokedRevisions = prevRevoked
		s.leases = prevLeases
		return ConnectionRecord{}, ConnectionRecord{}, nil, err
	}
	for _, jobID := range revokedJobs {
		delete(s.dispatchedAt, jobID)
	}
	return oldRec, *rec, revokedGoals, nil
}

func (s *Store) RevokeConnection(name string) (ConnectionRecord, map[string]int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	name = strings.TrimSpace(name)
	if name == "" {
		return ConnectionRecord{}, nil, errors.New("connection name is required")
	}
	now := s.now().UTC()
	prevConns := s.cloneConnectionsLocked()
	prevGoals := make(map[string]*GoalRecord)
	prevRevoked := s.cloneRevokedRevsLocked()
	prevLeases := s.cloneLeasesLocked()

	rec, ok := s.connections[name]
	if !ok {
		rec = &ConnectionRecord{Name: name, Generation: 1}
		s.connections[name] = rec
	} else {
		rec.Generation++
	}
	rec.Revoked = true
	revokedAt := now
	rec.RevokedAt = &revokedAt
	rec.UpdatedAt = now

	revokedGoals := make(map[string]int64)
	var revokedJobs []string
	for id, g := range s.goals {
		usesConn := (name == "device" && g.Device) || (name == "browser" && g.Browser)
		if !usesConn {
			continue
		}
		if g.State == coordStateRunning || g.PendingJob != nil || g.State == coordStateReady {
			prevGoals[id] = g.clone()
			if g.PendingJob != nil {
				revokedJobs = append(revokedJobs, g.PendingJob.ID)
			}
			g.Revision++
			s.recordRevokedRevLocked(id, g.Revision)
			s.revokeGoalLeasesLocked(id, g.Revision, "connection revoked")
			g.State = coordStatePaused
			g.Error = fmt.Sprintf("connection %s revoked", name)
			g.PendingJob = nil
			g.Session = nil
			s.cancelAttemptLocked(g, "connection revoked", now)
			g.UpdatedAt = now
			revokedGoals[id] = g.Revision
		}
	}
	if err := s.saveLocked(); err != nil {
		s.connections = prevConns
		for id, prev := range prevGoals {
			s.goals[id] = prev
		}
		s.revokedRevisions = prevRevoked
		s.leases = prevLeases
		return ConnectionRecord{}, nil, err
	}
	for _, jobID := range revokedJobs {
		delete(s.dispatchedAt, jobID)
	}
	cp := *rec
	if rec.RevokedAt != nil {
		t := *rec.RevokedAt
		cp.RevokedAt = &t
	}
	return cp, revokedGoals, nil
}

func (s *Store) SelectConnection(name, account, label, device, origin string) (ConnectionRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	name = strings.TrimSpace(name)
	account = strings.TrimSpace(account)
	if name == "" || account == "" {
		return ConnectionRecord{}, errors.New("connection name and account are required")
	}
	now := s.now().UTC()
	prevConns := s.cloneConnectionsLocked()
	rec, ok := s.connections[name]
	if !ok {
		rec = &ConnectionRecord{
			Name:       name,
			Account:    account,
			Label:      strings.TrimSpace(label),
			Device:     strings.TrimSpace(device),
			Origin:     strings.TrimSpace(origin),
			Generation: 1,
			UpdatedAt:  now,
		}
		s.connections[name] = rec
	} else {
		if rec.Account != account || rec.Revoked {
			rec.Generation++
		}
		rec.Account = account
		if strings.TrimSpace(label) != "" {
			rec.Label = strings.TrimSpace(label)
		}
		if strings.TrimSpace(device) != "" {
			rec.Device = strings.TrimSpace(device)
		}
		if strings.TrimSpace(origin) != "" {
			rec.Origin = strings.TrimSpace(origin)
		}
		rec.Revoked = false
		rec.RevokedAt = nil
		rec.UpdatedAt = now
	}
	if err := s.saveLocked(); err != nil {
		s.connections = prevConns
		return ConnectionRecord{}, err
	}
	return *rec, nil
}

func (s *Store) IsConnectionRevoked(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isConnectionRevokedLocked(name)
}

func (s *Store) isConnectionRevokedLocked(name string) bool {
	c, ok := s.connections[name]
	return ok && c.Revoked
}

func (s *Store) GetConnection(name string) (ConnectionRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.connections[name]
	if !ok {
		return ConnectionRecord{}, false
	}
	cp := *c
	if c.RevokedAt != nil {
		t := *c.RevokedAt
		cp.RevokedAt = &t
	}
	return cp, true
}

func (s *Store) ListConnections() []ConnectionRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ConnectionRecord, 0, len(s.connections))
	for _, c := range s.connections {
		cp := *c
		if c.RevokedAt != nil {
			t := *c.RevokedAt
			cp.RevokedAt = &t
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Store) recordRevokedRevLocked(goalID string, minRev int64) {
	if goalID == "" || minRev <= 0 {
		return
	}
	if cur := s.revokedRevisions[goalID]; minRev > cur {
		s.revokedRevisions[goalID] = minRev
	}
	if len(s.revokedRevisions) > coordMaxRevokedRevisions {
		for id := range s.revokedRevisions {
			if _, alive := s.goals[id]; !alive {
				delete(s.revokedRevisions, id)
				if len(s.revokedRevisions) <= coordMaxRevokedRevisions {
					break
				}
			}
		}
	}
}

func (s *Store) cancelAttemptLocked(g *GoalRecord, reason string, now time.Time) {
	if g.Attempt == nil {
		return
	}
	g.Attempt.Cancelled = true
	g.Attempt.CancelReason = reason
	g.Attempt.State = "cancelled"
	g.Attempt.LeaseUntil = nil
	for _, sp := range g.Attempt.Specialists {
		if sp.State == coordStateRunning {
			sp.State = "cancelled"
			sp.CancelReason = reason
			t := now
			sp.CompletedAt = &t
		}
	}
}

func (s *Store) revokeGoalLeasesLocked(goalID string, minRev int64, reason string) {
	for _, l := range s.leases {
		if !l.Revoked && l.GoalID == goalID && l.Revision < minRev {
			l.Revoked = true
			l.RevokeReason = reason
		}
	}
}

func (s *Store) revokeAllLeasesLocked(reason string) {
	for _, l := range s.leases {
		if !l.Revoked {
			l.Revoked = true
			l.RevokeReason = reason
		}
	}
}

func (s *Store) cloneRevokedRevsLocked() map[string]int64 {
	return maps.Clone(s.revokedRevisions)
}

func (s *Store) cloneLeasesLocked() map[string]*DurableLease {
	out := make(map[string]*DurableLease, len(s.leases))
	for k, v := range s.leases {
		if v != nil {
			cp := *v
			out[k] = &cp
		}
	}
	return out
}

func (s *Store) cloneConnectionsLocked() map[string]*ConnectionRecord {
	out := make(map[string]*ConnectionRecord, len(s.connections))
	for k, v := range s.connections {
		if v != nil {
			cp := *v
			if v.RevokedAt != nil {
				t := *v.RevokedAt
				cp.RevokedAt = &t
			}
			out[k] = &cp
		}
	}
	return out
}

func (s *Store) stateByteLimit() int {
	if s.maxStateBytes > 0 {
		return s.maxStateBytes
	}
	return coordMaxStateFileBytes
}

func coordRandomID(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func coordBoundHistory(hist []HistoryEntry) []HistoryEntry {
	if len(hist) == 0 {
		return []HistoryEntry{}
	}
	if len(hist) > coordMaxHistoryEntries {
		hist = hist[len(hist)-coordMaxHistoryEntries:]
	}
	totalBytes := 0
	for _, entry := range hist {
		totalBytes += len(entry.Text)
	}
	start := 0
	for len(hist)-start > 1 && totalBytes > coordMaxHistoryBytesPerGoal {
		totalBytes -= len(hist[start].Text)
		start++
	}
	if start > 0 || len(hist) < cap(hist) {
		out := make([]HistoryEntry, len(hist)-start)
		copy(out, hist[start:])
		return out
	}
	return hist
}

func coordDefaultMessages(g *GoalRecord) []GoalMessage {
	msgs := make([]GoalMessage, 0, 1+len(g.History))
	if g.Goal != "" {
		ts := g.CreatedAt.UTC().Format(time.RFC3339)
		if g.CreatedAt.IsZero() {
			ts = g.UpdatedAt.UTC().Format(time.RFC3339)
		}
		msgs = append(msgs, GoalMessage{
			Role: "user",
			Text: g.Goal,
			Time: ts,
		})
	}
	if len(g.History) > 0 {
		for _, h := range g.History {
			msgs = append(msgs, GoalMessage{
				Role:           "assistant",
				Text:           h.Text,
				Time:           h.Time,
				SourceVersions: cloneSourceVersions(h.SourceVersions),
			})
		}
	} else if g.Result != "" {
		msgs = append(msgs, GoalMessage{
			Role:           "assistant",
			Text:           g.Result,
			Time:           g.UpdatedAt.UTC().Format(time.RFC3339),
			SourceVersions: cloneSourceVersions(g.ResultSourceVersions),
		})
	}
	return coordBoundMessages(msgs)
}

func coordBoundMessages(msgs []GoalMessage) []GoalMessage {
	if len(msgs) == 0 {
		return []GoalMessage{}
	}
	// Preserve the assignment and its latest correction even across long runs of automatic reports.
	latest, total := 0, 0
	for i, m := range msgs {
		total += len(m.Text)
		if m.Role == "user" {
			latest = i
		}
	}
	start := 1
	count := len(msgs)
	for start < len(msgs) && (count > coordMaxMessages || total > coordMaxMessagesBytesPerGoal) {
		if start != latest {
			total -= len(msgs[start].Text)
			count--
		}
		start++
	}
	out := make([]GoalMessage, 0, count)
	out = append(out, msgs[0])
	if latest > 0 && latest < start {
		out = append(out, msgs[latest])
	}
	return append(out, msgs[start:]...)
}

func coordPrepareDataDir(absDir string) error {
	fi, err := os.Lstat(absDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat data directory: %w", err)
		}
		if err := os.MkdirAll(absDir, 0o700); err != nil {
			return fmt.Errorf("create data directory: %w", err)
		}
	} else {
		if err := coordCheckOwnedDir(fi, "data directory"); err != nil {
			return err
		}
	}
	return coordVerifyDataDir(absDir)
}

func coordVerifyDataDir(absDir string) error {
	fi, err := os.Lstat(absDir)
	if err != nil {
		return fmt.Errorf("stat data directory: %w", err)
	}
	if err := coordCheckOwnedDir(fi, "data directory"); err != nil {
		return err
	}
	fd, err := syscall.Open(absDir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open data directory: %w", err)
	}
	defer syscall.Close(fd)

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return fmt.Errorf("fstat data directory: %w", err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return errors.New("data directory must be a directory")
	}
	if st.Mode&0o077 != 0 {
		return fmt.Errorf("data directory must not be group- or world-accessible (mode %04o)", st.Mode&0o7777)
	}
	if st.Uid != uint32(os.Geteuid()) {
		return errors.New("data directory must be owned by current user")
	}
	return nil
}

func coordCheckOwnedDir(fi os.FileInfo, label string) error {
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s must not be a symlink", label)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s must be a directory", label)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s must not be group- or world-accessible (mode %04o)", label, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%s must be owned by current user", label)
	}
	return nil
}

func coordCheckOwnedRegularFile(fi os.FileInfo, label string) error {
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s must not be a symlink", label)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s must be a regular file", label)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s must not be group- or world-accessible (mode %04o)", label, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%s must be owned by current user", label)
	}
	return nil
}
