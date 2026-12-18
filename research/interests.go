package research

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const interestStoreLimit = 8 << 20

// InterestProvenance records where a learned interest originated and its trust level.
type InterestProvenance struct {
	SourceKind string    `json:"source_kind"` // owner_explicit, owner_query, owner_save, research_query
	SourceID   string    `json:"source_id"`
	AccountID  string    `json:"account_id,omitempty"`
	URL        string    `json:"url,omitempty"`
	Trust      string    `json:"trust"`
	ObservedAt time.Time `json:"observed_at"`
}

// InterestRecord represents one workspace-scoped learned interest with provenance.
type InterestRecord struct {
	ID         string             `json:"id"`
	Workspace  string             `json:"workspace"`
	Topic      string             `json:"topic"`
	Weight     int                `json:"weight"`
	Provenance InterestProvenance `json:"provenance"`
	CreatedAt  time.Time          `json:"created_at"`
	UpdatedAt  time.Time          `json:"updated_at"`
	DeletedAt  *time.Time         `json:"deleted_at,omitempty"`
}

// RecordInterestRequest adds or reinforces an owner-provenanced interest.
type RecordInterestRequest struct {
	Workspace  string             `json:"workspace"`
	Topic      string             `json:"topic"`
	Provenance InterestProvenance `json:"provenance"`
}

type interestDisk struct {
	Records []InterestRecord `json:"records"`
}

// InterestStore durably persists workspace-scoped interests with strict anti-poisoning checks.
type InterestStore struct {
	mu      sync.Mutex
	dir     string
	path    string
	now     func() time.Time
	records map[string]InterestRecord
}

var allowedInterestSourceKinds = map[string]struct{}{
	"owner_explicit": {},
	"owner_query":    {},
	"owner_save":     {},
	"research_query": {},
}

// OpenInterestStore opens or creates an isolated 0600 interest store under dir.
func OpenInterestStore(dir string, now func() time.Time) (*InterestStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("interest store directory is required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	s := &InterestStore{
		dir:     abs,
		path:    filepath.Join(abs, "interests.json"),
		now:     now,
		records: map[string]InterestRecord{},
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

// RecordInterest persists a learned interest ONLY if provenance is owner-authorized.
// Incoming DMs, comments, notifications, and untrusted web/social content are hard-rejected
// with ErrUntrustedIdentityMutation (SC-7).
func (s *InterestStore) RecordInterest(req RecordInterestRequest) (InterestRecord, error) {
	ws := strings.TrimSpace(req.Workspace)
	topic := truncateUTF8(normalizeUntrustedText(req.Topic), 160)
	if ws == "" || topic == "" {
		return InterestRecord{}, errors.New("workspace and topic are required")
	}
	kind := strings.ToLower(strings.TrimSpace(req.Provenance.SourceKind))
	trust := strings.ToLower(strings.TrimSpace(req.Provenance.Trust))
	if trust != TrustOwner {
		return InterestRecord{}, ErrUntrustedIdentityMutation
	}
	if _, ok := allowedInterestSourceKinds[kind]; !ok {
		return InterestRecord{}, ErrUntrustedIdentityMutation
	}
	if strings.TrimSpace(req.Provenance.SourceID) == "" {
		return InterestRecord{}, errors.New("provenance source_id is required")
	}
	// Reject topics that themselves carry prompt-injection attempts.
	if len(DetectInjectionSignals(topic)) > 0 {
		return InterestRecord{}, ErrUntrustedIdentityMutation
	}

	now := s.now().UTC()
	obsAt := req.Provenance.ObservedAt.UTC()
	if obsAt.IsZero() {
		obsAt = now
	}
	prov := InterestProvenance{
		SourceKind: kind,
		SourceID:   strings.TrimSpace(req.Provenance.SourceID),
		AccountID:  strings.TrimSpace(req.Provenance.AccountID),
		URL:        strings.TrimSpace(req.Provenance.URL),
		Trust:      TrustOwner,
		ObservedAt: obsAt,
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Update existing active topic in the same workspace if present.
	for id, rec := range s.records {
		if rec.DeletedAt == nil && rec.Workspace == ws && strings.EqualFold(rec.Topic, topic) {
			prev := rec
			rec.Weight++
			rec.Provenance = prov
			rec.UpdatedAt = now
			s.records[id] = rec
			if err := s.saveLocked(); err != nil {
				s.records[id] = prev
				return InterestRecord{}, err
			}
			return rec, nil
		}
	}

	id, err := randomInterestID()
	if err != nil {
		return InterestRecord{}, err
	}
	rec := InterestRecord{
		ID:         id,
		Workspace:  ws,
		Topic:      topic,
		Weight:     1,
		Provenance: prov,
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	s.records[id] = rec
	if err := s.saveLocked(); err != nil {
		delete(s.records, id)
		return InterestRecord{}, err
	}
	return rec, nil
}

// ListInterests returns active interests for one workspace sorted by weight desc, then topic.
func (s *InterestStore) ListInterests(workspace string) ([]InterestRecord, error) {
	ws := strings.TrimSpace(workspace)
	if ws == "" {
		return nil, errors.New("workspace is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]InterestRecord, 0)
	for _, rec := range s.records {
		if rec.DeletedAt != nil || rec.Workspace != ws {
			continue
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Weight != out[j].Weight {
			return out[i].Weight > out[j].Weight
		}
		return out[i].Topic < out[j].Topic
	})
	return out, nil
}

// DeleteInterest tombstones and scrubs an interest record from the store.
func (s *InterestStore) DeleteInterest(workspace, id string) error {
	ws := strings.TrimSpace(workspace)
	id = strings.TrimSpace(id)
	if ws == "" || id == "" {
		return errors.New("workspace and id are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[id]
	if !ok || rec.DeletedAt != nil || rec.Workspace != ws {
		return os.ErrNotExist
	}
	prev := rec
	now := s.now().UTC()
	rec.Topic = ""
	rec.Weight = 0
	rec.Provenance = InterestProvenance{}
	rec.DeletedAt = &now
	rec.UpdatedAt = now
	s.records[id] = rec
	if err := s.saveLocked(); err != nil {
		s.records[id] = prev
		return err
	}
	return nil
}

func (s *InterestStore) load() error {
	fi, err := os.Lstat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 || fi.Size() > interestStoreLimit {
		return errors.New("invalid interest store file")
	}
	f, err := os.OpenFile(s.path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, interestStoreLimit+1))
	if err != nil {
		return err
	}
	if len(data) > interestStoreLimit {
		return errors.New("interest store exceeds size limit")
	}
	var disk interestDisk
	if err := json.Unmarshal(data, &disk); err != nil {
		return err
	}
	for _, rec := range disk.Records {
		if rec.ID == "" || rec.Workspace == "" {
			return errors.New("interest store contains invalid record")
		}
		s.records[rec.ID] = rec
	}
	return nil
}

func (s *InterestStore) saveLocked() error {
	list := make([]InterestRecord, 0, len(s.records))
	for _, r := range s.records {
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	b, err := json.Marshal(interestDisk{Records: list})
	if err != nil {
		return err
	}
	if len(b)+1 > interestStoreLimit {
		return errors.New("interest store full")
	}
	f, err := os.CreateTemp(s.dir, ".interests-*.tmp")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(name, s.path)
}

func randomInterestID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "int-" + hex.EncodeToString(b[:]), nil
}
