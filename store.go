package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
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

	coordMaxInferenceRetries     = 3
	coordInferenceRetryBaseDelay = time.Minute
	coordInferenceRetryMaxDelay  = 5 * time.Minute
)

var (
	errGoalNotFound     = errors.New("goal not found")
	errGoalLimit        = errors.New("maximum number of goals reached")
	errStoreLocked      = errors.New("data directory is locked by another continuant instance")
	errStateTooLarge    = errors.New("state file exceeds maximum size")
	errDeviceNotAllowed = errors.New("device access is not enabled for this goal")
)

type HistoryEntry struct {
	Time string `json:"time"`
	Text string `json:"text"`
}

type GoalMessage struct {
	Role string `json:"role"`
	Text string `json:"text"`
	Time string `json:"time"`
}

type GoalOptions struct {
	BrowserBinding string
	Once           bool
	Device         bool
	Browser        bool
	OpenPage       bool
}

type GoalView struct {
	ID       string         `json:"id"`
	Goal     string         `json:"goal"`
	URL      string         `json:"url"`
	Interval int            `json:"interval"`
	Device   bool           `json:"device"`
	Once     bool           `json:"once"`
	Browser  bool           `json:"browser"`
	OpenPage bool           `json:"open_page,omitempty"`
	State    string         `json:"state"`
	Updated  string         `json:"updated"`
	Pending  string         `json:"pending,omitempty"`
	Next     string         `json:"next,omitempty"`
	Result   string         `json:"result"`
	Error    string         `json:"error"`
	History  []HistoryEntry `json:"history"`
	Messages []GoalMessage  `json:"messages"`
}

type ReviewSession struct {
	Completed        []Decision `json:"completed,omitempty"`
	Steps            int        `json:"steps"`
	InferenceRetries int        `json:"inference_retries,omitempty"`
	Evidence         string     `json:"evidence"`
	InitialFetched   bool       `json:"initial_fetched"`
	BrowserFetched   bool       `json:"browser_fetched,omitempty"`
	LocalEvidence    bool       `json:"local_evidence,omitempty"`
	PrivateEvidence  bool       `json:"private_evidence,omitempty"`
}

type PendingJob struct {
	ID        string    `json:"id"`
	Path      string    `json:"path"`
	Revision  int64     `json:"revision"`
	CreatedAt time.Time `json:"created_at"`
}

type GoalRecord struct {
	BrowserBinding string         `json:"browser_binding,omitempty"`
	ReportEvidence string         `json:"report_evidence,omitempty"`
	ID             string         `json:"id"`
	Goal           string         `json:"goal"`
	URL            string         `json:"url"`
	Interval       int            `json:"interval"`
	Device         bool           `json:"device"`
	Once           bool           `json:"once,omitempty"`
	Browser        bool           `json:"browser,omitempty"`
	OpenPage       bool           `json:"open_page,omitempty"`
	State          string         `json:"state"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
	NextRun        time.Time      `json:"next_run"`
	Result         string         `json:"result"`
	Error          string         `json:"error"`
	History        []HistoryEntry `json:"history"`
	Messages       []GoalMessage  `json:"messages,omitempty"`
	Revision       int64          `json:"revision"`
	Session        *ReviewSession `json:"session,omitempty"`
	PendingJob     *PendingJob    `json:"pending_job,omitempty"`
}

type persistedState struct {
	Version int           `json:"version"`
	Profile string        `json:"profile,omitempty"`
	Paused  bool          `json:"paused,omitempty"`
	Goals   []*GoalRecord `json:"goals"`
}

type Store struct {
	mu            sync.Mutex
	dir           string
	statePath     string
	lockFile      *os.File
	now           func() time.Time
	maxStateBytes int
	profile       string
	paused        bool
	goals         map[string]*GoalRecord
	dispatchedAt  map[string]time.Time // jobID -> last dispatch time (in-memory only)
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
		dir:           absDir,
		statePath:     filepath.Join(absDir, "state.json"),
		lockFile:      lockFile,
		now:           now,
		maxStateBytes: coordMaxStateFileBytes,
		goals:         make(map[string]*GoalRecord),
		dispatchedAt:  make(map[string]time.Time),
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
		Version: 1,
		Profile: s.profile,
		Paused:  s.paused,
		Goals:   goals,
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
	for _, g := range s.goals {
		switch g.State {
		case coordStateRunning:
			// An in-flight worker died with the previous process; re-queue cleanly.
			g.Revision++
			g.State = coordStateReady
			g.NextRun = now
			g.UpdatedAt = now
			g.PendingJob = nil
			if s.paused {
				g.Session = nil
			}
			changed = true
		case coordStateWaiting:
			if g.PendingJob != nil {
				if s.paused || g.PendingJob.ID == "" || g.PendingJob.Revision != g.Revision {
					g.Revision++
					g.State = coordStateReady
					g.NextRun = now
					g.UpdatedAt = now
					g.PendingJob = nil
					g.Session = nil
					changed = true
				} else if !g.Device {
					g.Revision++
					g.State = coordStateFailed
					g.Error = "cannot read: " + errDeviceNotAllowed.Error()
					g.UpdatedAt = now
					g.PendingJob = nil
					g.Session = nil
					changed = true
				} else if !hasDevice {
					g.Revision++
					g.State = coordStateFailed
					g.Error = "cannot read: no device token configured"
					g.UpdatedAt = now
					g.PendingJob = nil
					g.Session = nil
					changed = true
				}
			} else if g.Once && g.NextRun.IsZero() {
				g.Revision++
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
			if g.State == coordStateCompleted && !g.NextRun.IsZero() {
				g.NextRun = time.Time{}
				changed = true
			}
		default:
			g.Revision++
			g.State = coordStateReady
			g.NextRun = now
			g.UpdatedAt = now
			g.PendingJob = nil
			g.Session = nil
			changed = true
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
	var revokedRevs map[string]int64
	var revokedJobIDs []string

	if paused != nil && *paused != s.paused {
		s.paused = *paused
		changed = true
		if *paused {
			now := s.now().UTC()
			prevGoals = make(map[string]*GoalRecord)
			revokedRevs = make(map[string]int64)
			for id, g := range s.goals {
				if g.State == coordStateRunning || g.PendingJob != nil {
					prevGoals[id] = g.clone()
					if g.PendingJob != nil {
						revokedJobIDs = append(revokedJobIDs, g.PendingJob.ID)
					}
					g.Revision++
					g.State = coordStateReady
					g.PendingJob = nil
					g.Session = nil
					g.NextRun = now
					g.UpdatedAt = now
					revokedRevs[id] = g.Revision
				}
			}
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
		ID:             id,
		Goal:           goalText,
		URL:            rawURL,
		Interval:       interval,
		Device:         opts.Device,
		Once:           opts.Once,
		Browser:        opts.Browser,
		OpenPage:       opts.OpenPage,
		BrowserBinding: opts.BrowserBinding,
		State:          coordStateReady,
		CreatedAt:      now,
		UpdatedAt:      now,
		NextRun:        now,
		History:        []HistoryEntry{},
		Messages: []GoalMessage{{
			Role: "user",
			Text: goalText,
			Time: now.Format(time.RFC3339),
		}},
		Revision: 1,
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
	g.State = coordStateReady
	g.Error = ""
	g.PendingJob = nil
	g.Session = nil
	g.NextRun = now
	g.UpdatedAt = now

	if err := s.saveLocked(); err != nil {
		s.goals[id] = prev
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
	oldJobID := ""
	if g.PendingJob != nil {
		oldJobID = g.PendingJob.ID
	}

	g.Revision++
	g.State = coordStatePaused
	g.UpdatedAt = s.now().UTC()
	g.PendingJob = nil
	g.Session = nil

	if err := s.saveLocked(); err != nil {
		s.goals[id] = prev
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

	prev := g.clone()
	now := s.now().UTC()
	wasFailed := g.State == coordStateFailed

	g.Revision++
	g.Error = ""
	g.PendingJob = nil
	g.Session = nil
	g.UpdatedAt = now
	if g.Once || wasFailed || g.NextRun.IsZero() || !g.NextRun.After(now) {
		g.State = coordStateReady
		g.NextRun = now
	} else {
		g.State = coordStateWaiting
	}

	if err := s.saveLocked(); err != nil {
		s.goals[id] = prev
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
	oldJobID := ""
	if g.PendingJob != nil {
		oldJobID = g.PendingJob.ID
	}

	now := s.now().UTC()
	g.Revision++
	g.State = coordStateReady
	g.Error = ""
	g.PendingJob = nil
	g.Session = nil
	g.NextRun = now
	g.UpdatedAt = now

	if err := s.saveLocked(); err != nil {
		s.goals[id] = prev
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
	lastRev := g.Revision
	oldJobID := ""
	if g.PendingJob != nil {
		oldJobID = g.PendingJob.ID
	}

	delete(s.goals, id)
	if err := s.saveLocked(); err != nil {
		s.goals[id] = prev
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
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.paused {
		return GoalRecord{}, false, nil
	}

	now := s.now().UTC()
	var chosen *GoalRecord
	for _, g := range s.goals {
		scheduledWaiting := g.State == coordStateWaiting && g.PendingJob == nil
		if g.State != coordStateReady && !scheduledWaiting {
			continue
		}
		if g.NextRun.After(now) {
			continue
		}
		if chosen == nil || g.NextRun.Before(chosen.NextRun) || (g.NextRun.Equal(chosen.NextRun) && g.ID < chosen.ID) {
			chosen = g
		}
	}
	if chosen == nil {
		return GoalRecord{}, false, nil
	}

	prev := chosen.clone()
	// A device response can resume this goal before the previous worker exits.
	chosen.Revision++
	chosen.State = coordStateRunning
	chosen.UpdatedAt = now

	if err := s.saveLocked(); err != nil {
		s.goals[chosen.ID] = prev
		return GoalRecord{}, false, err
	}
	return *chosen.clone(), true, nil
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
	ts := now.Format(time.RFC3339)
	clean := coordTruncateUTF8(strings.TrimSpace(reportText), coordMaxResultBytes)
	unansweredUser := len(g.Messages) > 0 && g.Messages[len(g.Messages)-1].Role == "user"
	duplicate := !unansweredUser && g.Result != "" && coordNormalizeReport(clean) == coordNormalizeReport(g.Result)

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
		g.History = append(g.History, HistoryEntry{
			Time: ts,
			Text: clean,
		})
		g.History = coordBoundHistory(g.History)
		g.Messages = append(g.Messages, GoalMessage{
			Role: "assistant",
			Text: clean,
			Time: ts,
		})
		g.Messages = coordBoundMessages(g.Messages)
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

	if err := s.finishLocked(prev); err != nil {
		return false, err
	}
	return true, nil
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
		g.State = coordStateWaiting
		g.NextRun = now.Add(delay)
		g.Session = &sessionCopy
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
	if delay == 0 && !g.Once {
		delay = time.Duration(g.Interval) * time.Second
	}
	if delay <= 0 {
		g.State = coordStateFailed
		g.NextRun = time.Time{}
	} else {
		g.State = coordStateWaiting
		g.NextRun = now.Add(delay)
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
	job := &PendingJob{
		ID:        jobID,
		Path:      relPath,
		Revision:  rev,
		CreatedAt: now,
	}
	sessionCopy := session
	sessionCopy.Completed = append([]Decision(nil), sessionCopy.Completed...)
	sessionCopy.Evidence = coordTruncateUTF8(sessionCopy.Evidence, coordMaxEvidenceBytes)

	g.State = coordStateWaiting
	g.Error = ""
	g.UpdatedAt = now
	g.Session = &sessionCopy
	g.PendingJob = job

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

	if err := s.finishLocked(prev); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) LeaseDeviceJob(lease time.Duration) (string, string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.paused {
		return "", "", false
	}

	now := s.now().UTC()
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
		lastDisp, hasDisp := s.dispatchedAt[job.ID]
		if hasDisp && now.Sub(lastDisp) < lease {
			continue
		}

		// Prefer never-dispatched jobs first, then oldest job.
		if chosen == nil ||
			(!hasDisp && chosenDispatched) ||
			(hasDisp == chosenDispatched && (job.CreatedAt.Before(chosen.CreatedAt) || (job.CreatedAt.Equal(chosen.CreatedAt) && job.ID < chosen.ID))) {
			chosen = job
			chosenDispatched = hasDisp
		}
	}
	if chosen == nil {
		return "", "", false
	}

	s.dispatchedAt[chosen.ID] = now
	return chosen.ID, chosen.Path, true
}

func (s *Store) CompleteDeviceJob(jobID, text, errText string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.paused {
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

	if err := s.saveLocked(); err != nil {
		s.goals[target.ID] = prev
		return false, err
	}
	delete(s.dispatchedAt, jobID)
	return true, nil
}

func (g *GoalRecord) view() GoalView {
	hist := make([]HistoryEntry, len(g.History))
	copy(hist, g.History)
	msgs := make([]GoalMessage, len(g.Messages))
	copy(msgs, g.Messages)
	if len(msgs) == 0 && g.Goal != "" {
		msgs = coordDefaultMessages(g)
	}
	var pending, next string
	if g.State == coordStateWaiting {
		if g.PendingJob != nil {
			pending = g.PendingJob.Path
		} else if !g.NextRun.IsZero() {
			next = g.NextRun.UTC().Format(time.RFC3339)
		}
	}
	return GoalView{
		ID:       g.ID,
		Goal:     g.Goal,
		URL:      g.URL,
		Interval: g.Interval,
		Device:   g.Device,
		Once:     g.Once,
		Browser:  g.Browser,
		OpenPage: g.OpenPage,
		State:    g.State,
		Updated:  g.UpdatedAt.UTC().Format(time.RFC3339),
		Pending:  pending,
		Next:     next,
		Result:   g.Result,
		Error:    g.Error,
		History:  hist,
		Messages: msgs,
	}
}

func (g *GoalRecord) clone() *GoalRecord {
	cp := *g
	cp.History = make([]HistoryEntry, len(g.History))
	copy(cp.History, g.History)
	cp.Messages = make([]GoalMessage, len(g.Messages))
	copy(cp.Messages, g.Messages)
	if g.Session != nil {
		sc := *g.Session
		sc.Completed = append([]Decision(nil), sc.Completed...)
		cp.Session = &sc
	}
	if g.PendingJob != nil {
		jc := *g.PendingJob
		cp.PendingJob = &jc
	}
	return &cp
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
				Role: "assistant",
				Text: h.Text,
				Time: h.Time,
			})
		}
	} else if g.Result != "" {
		msgs = append(msgs, GoalMessage{
			Role: "assistant",
			Text: g.Result,
			Time: g.UpdatedAt.UTC().Format(time.RFC3339),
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
	if st.Mode&0o022 != 0 {
		return fmt.Errorf("data directory must not be group- or world-writable (mode %04o)", st.Mode&0o7777)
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
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s must not be group- or world-writable (mode %04o)", label, fi.Mode().Perm())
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
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s must not be group- or world-writable (mode %04o)", label, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%s must be owned by current user", label)
	}
	return nil
}
