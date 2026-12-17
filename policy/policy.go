// Package policy persists action grants, exact approvals, and dispatch receipts.
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

var (
	ErrDenied           = errors.New("action denied")
	ErrApprovalRequired = errors.New("owner approval required")
	ErrUnknownOutcome   = errors.New("delivery unconfirmed; reconcile before proceeding")
	ErrNotFound         = errors.New("record not found")
	ErrStale            = errors.New("stale connection or source version")
)

type Action struct {
	Revision                                                               int64 `json:"revision"`
	Operation, Connection, Account, Target, Payload, Classification, Owner string
	Generation                                                             uint64            `json:"generation"`
	SourceVersions                                                         map[string]uint64 `json:"source_versions,omitempty"`
}

type Decision string

const (
	Denied           Decision = "denied"
	ApprovalRequired Decision = "approvalRequired"
	Authorized       Decision = "authorized"
)

type Receipt struct {
	IntentID string    `json:"intent_id"`
	Digest   string    `json:"digest"`
	Status   string    `json:"status"`
	Outcome  string    `json:"outcome,omitempty"`
	Updated  time.Time `json:"updated"`
}

type Grant struct {
	Action  Action `json:"action"`
	Revoked bool   `json:"revoked,omitempty"`
}
type approval struct {
	Digest  string    `json:"digest"`
	Expires time.Time `json:"expires"`
	Used    bool      `json:"used,omitempty"`
}
type state struct {
	Grants      map[string]Grant    `json:"grants"`
	Approvals   map[string]approval `json:"approvals"`
	Receipts    map[string]Receipt  `json:"receipts"`
	Generations map[string]uint64   `json:"generations"`
	Sources     map[string]uint64   `json:"sources"`
}
type Store struct {
	mu        sync.Mutex
	path      string
	s         state
	committed state
	now       func() time.Time
}

func Open(path string) (*Store, error) {
	s := state{map[string]Grant{}, map[string]approval{}, map[string]Receipt{}, map[string]uint64{}, map[string]uint64{}}
	if info, err := os.Lstat(path); err == nil && (!info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 16<<20) {
		return nil, errors.New("invalid action store")
	}
	b, e := os.ReadFile(path)
	if e == nil {
		if e = json.Unmarshal(b, &s); e != nil {
			return nil, e
		}
		if s.Grants == nil {
			s.Grants = map[string]Grant{}
		}
		if s.Approvals == nil {
			s.Approvals = map[string]approval{}
		}
		if s.Receipts == nil {
			s.Receipts = map[string]Receipt{}
		}
		if s.Generations == nil {
			s.Generations = map[string]uint64{}
		}
		if s.Sources == nil {
			s.Sources = map[string]uint64{}
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	return &Store{path: path, s: s, committed: s.clone(), now: time.Now}, nil
}

func (v state) clone() state {
	return state{maps.Clone(v.Grants), maps.Clone(v.Approvals), maps.Clone(v.Receipts), maps.Clone(v.Generations), maps.Clone(v.Sources)}
}

func (s *Store) save() error {
	if err := s.persist(); err != nil {
		s.s = s.committed.clone()
		return err
	}
	s.committed = s.s.clone()
	return nil
}

func (s *Store) persist() error {
	b, e := json.Marshal(s.s)
	if e != nil {
		return e
	}
	if len(b) > 16<<20 {
		return errors.New("action store full")
	}
	if e = os.MkdirAll(filepath.Dir(s.path), 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(s.path), ".policy-*")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if e = os.Rename(name, s.path); e != nil {
		return e
	}
	d, e := os.Open(filepath.Dir(s.path))
	if e == nil {
		e = d.Sync()
		_ = d.Close()
	}
	return e
}
func digest(a Action) string {
	b, _ := json.Marshal(a)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func (s *Store) SetConnectionGeneration(connection string, generation uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.s.Generations[connection]
	if generation == 0 || generation < old {
		return ErrStale
	}
	if old == generation {
		return nil
	}
	s.s.Generations[connection] = generation
	return s.save()
}
func (s *Store) SetSourceVersion(source string, version uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if version <= s.s.Sources[source] {
		return ErrStale
	}
	s.s.Sources[source] = version
	return s.save()
}

// GrantOwner records a grant only when called from the authenticated owner path.
func (s *Store) GrantOwner(id string, a Action) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id == "" || a.Connection == "" || a.Account == "" || a.Generation == 0 {
		return ErrDenied
	}
	a.SourceVersions = maps.Clone(a.SourceVersions)
	s.s.Grants[id] = Grant{Action: a}
	return s.save()
}
func (s *Store) RevokeOwner(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.s.Grants[id]
	if !ok {
		return ErrNotFound
	}
	g.Revoked = true
	s.s.Grants[id] = g
	return s.save()
}

func (s *Store) check(a Action) error {
	if a.Operation == "" || a.Connection == "" || a.Account == "" || a.Target == "" || a.Payload == "" {
		return ErrDenied
	}
	if s.s.Generations[a.Connection] != a.Generation {
		return ErrStale
	}
	for id, v := range a.SourceVersions {
		if v == 0 || s.s.Sources[id] != v {
			return ErrStale
		}
	}
	return nil
}
func (s *Store) Proposal(a Action) (Decision, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.check(a); e != nil {
		return Denied, "", e
	}
	for _, g := range s.s.Grants {
		if !g.Revoked && digest(g.Action) == digest(a) {
			return Authorized, digest(a), nil
		}
	}
	return ApprovalRequired, digest(a), nil
}
func (s *Store) ApproveOwner(intentDigest string, expiry time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if intentDigest == "" || !expiry.After(s.now()) {
		return ErrDenied
	}
	s.s.Approvals[intentDigest] = approval{Digest: intentDigest, Expires: expiry}
	return s.save()
}

// Execute durably consumes exact approval and stores a pending receipt before dispatch.
// Dispatch must use the supplied idempotency key at the provider when supported.
func (s *Store) Execute(intentID string, a Action, dispatch func(key string) (string, error)) (Receipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.s.Receipts[intentID]; ok {
		if r.Digest != digest(a) {
			return Receipt{}, ErrDenied
		}
		if r.Status == "pending" {
			return r, ErrUnknownOutcome
		}
		return r, nil
	}
	if intentID == "" {
		return Receipt{}, ErrDenied
	}
	if e := s.check(a); e != nil {
		return Receipt{}, e
	}
	d := digest(a)
	granted := false
	for _, g := range s.s.Grants {
		if !g.Revoked && digest(g.Action) == d {
			granted = true
			break
		}
	}
	if !granted {
		ap, ok := s.s.Approvals[d]
		if !ok || ap.Used || !ap.Expires.After(s.now()) {
			return Receipt{}, ErrApprovalRequired
		}
		ap.Used = true
		s.s.Approvals[d] = ap
	}
	r := Receipt{IntentID: intentID, Digest: d, Status: "pending", Updated: s.now()}
	s.s.Receipts[intentID] = r
	if e := s.save(); e != nil {
		return Receipt{}, e
	}
	var out string
	var e error
	func() {
		s.mu.Unlock()
		defer s.mu.Lock()
		out, e = dispatch(intentID)
	}()
	if saved := s.s.Receipts[intentID]; saved.Status != "pending" {
		return saved, nil
	}
	if e != nil {
		return r, ErrUnknownOutcome
	}
	r.Status = "completed"
	r.Outcome = out
	r.Updated = s.now()
	s.s.Receipts[intentID] = r
	if e = s.save(); e != nil {
		return s.s.Receipts[intentID], ErrUnknownOutcome
	}
	return r, nil
}

// ReconcileOwner resolves a pending dispatch only from provider evidence; it never dispatches.
func (s *Store) ReconcileOwner(intentID, outcome string, evidence []byte) (Receipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.s.Receipts[intentID]
	if !ok {
		return Receipt{}, ErrNotFound
	}
	if r.Status != "pending" {
		return r, nil
	}
	if len(evidence) == 0 {
		return r, ErrUnknownOutcome
	}
	r.Status = "completed"
	r.Outcome = outcome
	r.Updated = s.now()
	s.s.Receipts[intentID] = r
	if e := s.save(); e != nil {
		return Receipt{}, e
	}
	return r, nil
}
func (s *Store) Receipt(intentID string) (Receipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.s.Receipts[intentID]
	if !ok {
		return Receipt{}, ErrNotFound
	}
	return r, nil
}
func (s *Store) Snapshot() []Receipt {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := make([]Receipt, 0, len(s.s.Receipts))
	for _, r := range s.s.Receipts {
		v = append(v, r)
	}
	sort.Slice(v, func(i, j int) bool { return v[i].IntentID < v[j].IntentID })
	return v
}

// ForgetOwner tombstones source authority by advancing its version.
func (s *Store) ForgetOwner(source string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.s.Sources[source]++
	for id, g := range s.s.Grants {
		if _, ok := g.Action.SourceVersions[source]; ok {
			g.Revoked = true
			s.s.Grants[id] = g
		}
	}
	return s.save()
}
