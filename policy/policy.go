// Package policy persists typed action grants, connection bindings, exact approvals,
// transactional pending dispatches, and redacted receipts.
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	DisplayStatusUnconfirmed = "Delivery unconfirmed"
	DisplayStatusCompleted   = "Completed"
	DisplayStatusCancelled   = "Cancelled before effect"

	maxReceiptFieldBytes = 4096
	maxStoreBytes        = 16 << 20
)

var (
	ErrDenied           = errors.New("action denied")
	ErrApprovalRequired = errors.New("owner approval required")
	ErrUnknownOutcome   = errors.New("delivery unconfirmed; reconcile before proceeding")
	ErrNotFound         = errors.New("record not found")
	ErrStale            = errors.New("stale connection or source version")
	ErrRevoked          = errors.New("grant or connection revoked")
)

type Action struct {
	TaskID         string `json:"task_id,omitempty"`
	Workspace      string `json:"workspace,omitempty"`
	Subject        string `json:"subject,omitempty"`
	Revision       int64  `json:"revision"`
	Operation      string
	Connection     string
	Account        string
	Target         string
	Recipient      string   `json:"recipient,omitempty"`
	Attachments    []string `json:"attachments,omitempty"`
	Payload        string
	PayloadDigest  string `json:"payload_digest,omitempty"`
	Classification string
	Owner          string
	Device         string            `json:"device,omitempty"`
	Origin         string            `json:"origin,omitempty"`
	IdempotencyKey string            `json:"idempotency_key,omitempty"`
	EvidenceRefs   []string          `json:"evidence_refs,omitempty"`
	Effect         bool              `json:"effect,omitempty"`
	Generation     uint64            `json:"generation"`
	SourceVersions map[string]uint64 `json:"source_versions,omitempty"`
}

type Decision string

const (
	Denied           Decision = "denied"
	ApprovalRequired Decision = "approvalRequired"
	Authorized       Decision = "authorized"
)

type ConnectionBinding struct {
	Connection string    `json:"connection"`
	Account    string    `json:"account"`
	Label      string    `json:"label,omitempty"`
	Device     string    `json:"device,omitempty"`
	Origin     string    `json:"origin,omitempty"`
	Generation uint64    `json:"generation"`
	Revoked    bool      `json:"revoked,omitempty"`
	UpdatedAt  time.Time `json:"updated_at,omitempty"`
}

type Receipt struct {
	IntentID            string    `json:"intent_id"`
	IdempotencyKey      string    `json:"idempotency_key,omitempty"`
	Digest              string    `json:"digest"`
	TaskID              string    `json:"task_id,omitempty"`
	Revision            int64     `json:"revision,omitempty"`
	Operation           string    `json:"operation,omitempty"`
	Connection          string    `json:"connection,omitempty"`
	Account             string    `json:"account,omitempty"`
	Generation          uint64    `json:"generation,omitempty"`
	Target              string    `json:"target,omitempty"`
	GrantID             string    `json:"grant_id,omitempty"`
	Status              string    `json:"status"`
	DisplayStatus       string    `json:"display_status,omitempty"`
	Outcome             string    `json:"outcome,omitempty"`
	RemoteID            string    `json:"remote_id,omitempty"`
	EvidenceDigest      string    `json:"evidence_digest,omitempty"`
	ManualInvestigation bool      `json:"manual_investigation,omitempty"`
	Created             time.Time `json:"created,omitempty"`
	Updated             time.Time `json:"updated"`
}

type Grant struct {
	ID                 string            `json:"id,omitempty"`
	Subject            string            `json:"subject,omitempty"`
	Workspace          string            `json:"workspace,omitempty"`
	Connection         string            `json:"connection,omitempty"`
	Account            string            `json:"account,omitempty"`
	Generation         uint64            `json:"generation,omitempty"`
	Device             string            `json:"device,omitempty"`
	Origin             string            `json:"origin,omitempty"`
	Operation          string            `json:"operation,omitempty"`
	Target             string            `json:"target,omitempty"`
	Classification     string            `json:"classification,omitempty"`
	AllowedRecipients  []string          `json:"allowed_recipients,omitempty"`
	AllowedAttachments []string          `json:"allowed_attachments,omitempty"`
	MinRevision        int64             `json:"min_revision,omitempty"`
	Expires            time.Time         `json:"expires,omitempty"`
	CreatedAt          time.Time         `json:"created_at,omitempty"`
	ActionDigest       string            `json:"action_digest,omitempty"`
	SourceVersions     map[string]uint64 `json:"source_versions,omitempty"`
	Action             Action            `json:"action,omitzero"`
	Revoked            bool              `json:"revoked,omitempty"`
	RevokedAt          time.Time         `json:"revoked_at,omitempty"`
}

type approval struct {
	Digest  string    `json:"digest"`
	Expires time.Time `json:"expires"`
	Used    bool      `json:"used,omitempty"`
}

type state struct {
	Grants        map[string]Grant             `json:"grants"`
	Approvals     map[string]approval          `json:"approvals"`
	Receipts      map[string]Receipt           `json:"receipts"`
	Generations   map[string]uint64            `json:"generations"`
	Connections   map[string]ConnectionBinding `json:"connections,omitempty"`
	Sources       map[string]uint64            `json:"sources"`
	TaskRevisions map[string]int64             `json:"task_revisions,omitempty"`
}

type Store struct {
	mu         sync.Mutex
	path       string
	s          state
	committed  state
	idempIndex map[string]string
	now        func() time.Time
	secrets    []string
}

func checkOwnedDir(fi os.FileInfo, label string) error {
	if fi.Mode()&os.ModeSymlink != 0 {
		return errors.New(label + " must not be a symlink")
	}
	if !fi.IsDir() {
		return errors.New(label + " must be a directory")
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return errors.New(label + " must not be group- or world-accessible")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Geteuid()) {
		return errors.New(label + " must be owned by current user")
	}
	return nil
}

func checkOwnedRegularFile(fi os.FileInfo, label string) error {
	if fi.Mode()&os.ModeSymlink != 0 {
		return errors.New(label + " must not be a symlink")
	}
	if !fi.Mode().IsRegular() {
		return errors.New(label + " must be a regular file")
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return errors.New(label + " must not be group- or world-accessible")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Geteuid()) {
		return errors.New(label + " must be owned by current user")
	}
	return nil
}

func verifyStoreDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if err := checkOwnedDir(fi, "invalid action store directory"); err != nil {
		return err
	}
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return errors.New("invalid action store directory")
	}
	if st.Mode&0o077 != 0 {
		return errors.New("invalid action store directory permissions")
	}
	if st.Uid != uint32(os.Geteuid()) {
		return errors.New("invalid action store directory owner")
	}
	return nil
}

func Open(path string) (*Store, error) {
	s := emptyState()
	dir := filepath.Dir(path)
	if _, err := os.Lstat(dir); err == nil {
		if err := verifyStoreDir(dir); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	fi, err := os.Lstat(path)
	if err == nil {
		if err := checkOwnedRegularFile(fi, "invalid action store"); err != nil || fi.Size() > maxStoreBytes {
			return nil, errors.New("invalid action store")
		}
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		openInfo, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if err := checkOwnedRegularFile(openInfo, "invalid action store"); err != nil || openInfo.Size() > maxStoreBytes {
			return nil, errors.New("invalid action store")
		}
		b, err := io.ReadAll(io.LimitReader(f, maxStoreBytes+1))
		if err != nil {
			return nil, err
		}
		if len(b) > maxStoreBytes {
			return nil, errors.New("invalid action store")
		}
		if err := json.Unmarshal(b, &s); err != nil {
			return nil, err
		}
		s.ensureMaps()
		migrated := false
		for id, r := range s.Receipts {
			if r.Status == "pending" {
				if r.DisplayStatus == "" {
					r.DisplayStatus = DisplayStatusUnconfirmed
				}
				r.ManualInvestigation = true
				s.Receipts[id] = r
			}
		}
		for id, g := range s.Grants {
			grantChanged := false
			if g.ActionDigest == "" && g.Action.Operation != "" {
				g.ActionDigest = digest(g.Action)
				if len(g.SourceVersions) == 0 && len(g.Action.SourceVersions) > 0 {
					g.SourceVersions = maps.Clone(g.Action.SourceVersions)
				}
				g.Target = Redact(g.Target)
				g.Action = Action{}
				grantChanged = true
			}
			for k := range g.SourceVersions {
				if isLegacyLogicalSourceKey(k) {
					delete(g.SourceVersions, k)
					if !g.Revoked {
						g.Revoked = true
						g.RevokedAt = time.Now().UTC()
					}
					grantChanged = true
				}
			}
			if len(g.SourceVersions) == 0 && g.SourceVersions != nil {
				g.SourceVersions = nil
				grantChanged = true
			}
			if grantChanged {
				s.Grants[id] = g
				migrated = true
			}
		}
		for k := range s.Sources {
			if isLegacyLogicalSourceKey(k) {
				delete(s.Sources, k)
				migrated = true
			}
		}
		if migrated {
			st := &Store{path: path, s: s, committed: s.clone(), now: time.Now}
			st.rebuildIdempIndexLocked()
			if err := st.save(); err != nil {
				return nil, err
			}
			return st, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	st := &Store{path: path, s: s, committed: s.clone(), now: time.Now}
	st.rebuildIdempIndexLocked()
	return st, nil
}

// SetClock overrides the clock used for approval/grant expiry checks and receipt timestamps.
func (s *Store) SetClock(fn func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fn == nil {
		s.now = time.Now
		return
	}
	s.now = fn
}

func isLegacyLogicalSourceKey(k string) bool {
	hexPart, ok := strings.CutPrefix(k, "src:")
	if !ok {
		return false
	}
	if len(hexPart) == 64 {
		allHex := true
		for i := 0; i < len(hexPart); i++ {
			c := hexPart[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				allHex = false
				break
			}
		}
		if allHex {
			return false
		}
	}
	return true
}

func emptyState() state {
	return state{
		Grants:        map[string]Grant{},
		Approvals:     map[string]approval{},
		Receipts:      map[string]Receipt{},
		Generations:   map[string]uint64{},
		Connections:   map[string]ConnectionBinding{},
		Sources:       map[string]uint64{},
		TaskRevisions: map[string]int64{},
	}
}

func (v *state) ensureMaps() {
	if v.Grants == nil {
		v.Grants = map[string]Grant{}
	}
	if v.Approvals == nil {
		v.Approvals = map[string]approval{}
	}
	if v.Receipts == nil {
		v.Receipts = map[string]Receipt{}
	}
	if v.Generations == nil {
		v.Generations = map[string]uint64{}
	}
	if v.Connections == nil {
		v.Connections = map[string]ConnectionBinding{}
	}
	if v.Sources == nil {
		v.Sources = map[string]uint64{}
	}
	if v.TaskRevisions == nil {
		v.TaskRevisions = map[string]int64{}
	}
}

func (v state) clone() state {
	grants := make(map[string]Grant, len(v.Grants))
	for id, g := range v.Grants {
		grants[id] = cloneGrant(g)
	}
	return state{
		Grants:        grants,
		Approvals:     maps.Clone(v.Approvals),
		Receipts:      maps.Clone(v.Receipts),
		Generations:   maps.Clone(v.Generations),
		Connections:   maps.Clone(v.Connections),
		Sources:       maps.Clone(v.Sources),
		TaskRevisions: maps.Clone(v.TaskRevisions),
	}
}

func cloneGrant(g Grant) Grant {
	cp := g
	cp.AllowedRecipients = append([]string(nil), g.AllowedRecipients...)
	cp.AllowedAttachments = append([]string(nil), g.AllowedAttachments...)
	cp.SourceVersions = maps.Clone(g.SourceVersions)
	cp.Action = cloneAction(g.Action)
	return cp
}

func cloneAction(a Action) Action {
	cp := a
	cp.Attachments = append([]string(nil), a.Attachments...)
	cp.EvidenceRefs = append([]string(nil), a.EvidenceRefs...)
	cp.SourceVersions = maps.Clone(a.SourceVersions)
	return cp
}

// SetRedactionSecrets configures runtime secret tokens that must never appear in persisted receipts.
func (s *Store) SetRedactionSecrets(secrets ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cleaned := make([]string, 0, len(secrets))
	for _, sec := range secrets {
		if len(sec) >= 6 {
			cleaned = append(cleaned, sec)
		}
	}
	s.secrets = cleaned
}

func (s *Store) rebuildIdempIndexLocked() {
	idx := make(map[string]string, len(s.s.Receipts))
	ids := make([]string, 0, len(s.s.Receipts))
	for id := range s.s.Receipts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		r := s.s.Receipts[id]
		if k := strings.TrimSpace(r.IdempotencyKey); k != "" {
			if _, exists := idx[k]; !exists {
				idx[k] = id
			}
		}
	}
	s.idempIndex = idx
}

func (s *Store) save() error {
	if err := s.persist(); err != nil {
		s.s = s.committed.clone()
		s.rebuildIdempIndexLocked()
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
	if len(b) > maxStoreBytes {
		return errors.New("action store full")
	}
	dir := filepath.Dir(s.path)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		if err = os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	if e = verifyStoreDir(dir); e != nil {
		return e
	}
	if fi, err := os.Lstat(s.path); err == nil {
		if err = checkOwnedRegularFile(fi, "action store"); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, e := os.CreateTemp(dir, ".policy-*")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if fi, err := f.Stat(); err != nil {
		_ = f.Close()
		return err
	} else if err := checkOwnedRegularFile(fi, "action store temp file"); err != nil {
		_ = f.Close()
		return err
	}
	if e = f.Chmod(0o600); e == nil {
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
	dirFD, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(dirFD)
	return syscall.Fsync(dirFD)
}

// Digest returns the canonical SHA-256 hex digest binding exact action fields,
// immutable account/generation, recipient, attachments, payload, revision, and source versions.
func Digest(a Action) string {
	return digest(a)
}

func digest(a Action) string {
	b, _ := json.Marshal(a)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func isOwnerSubject(owner string) bool {
	trimmed := strings.TrimSpace(owner)
	if trimmed == "" {
		return true
	}
	lower := strings.ToLower(trimmed)
	return lower == "owner" || strings.HasPrefix(lower, "owner-") || strings.HasPrefix(lower, "owner:")
}

func isForbiddenOperation(op string) bool {
	switch strings.ToLower(strings.TrimSpace(op)) {
	case "exec", "eval", "shell", "arbitrary_code", "unrestricted_browser", "unmediated_write",
		"secret_read", "secrets.read", "credential_read", "grant.create", "policy.approve":
		return true
	default:
		return false
	}
}

func isHighRiskExactApprovalOnly(op, classification string) bool {
	switch strings.ToLower(strings.TrimSpace(op)) {
	case "sensitive_disclosure", "financial_commitment", "permanent_deletion", "security_change",
		"delete_permanent", "wire_transfer", "payment":
		return true
	}
	switch strings.ToLower(strings.TrimSpace(classification)) {
	case "financial", "security", "permanent_deletion", "sensitive_disclosure":
		return true
	}
	return false
}

func isPublicInteraction(op, classification string) bool {
	switch strings.ToLower(strings.TrimSpace(op)) {
	case "public_post", "public_reply", "public_comment", "public_interaction":
		return true
	}
	return strings.EqualFold(strings.TrimSpace(classification), "public_interaction")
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
	if conn, ok := s.s.Connections[connection]; ok && generation > conn.Generation {
		conn.Generation = generation
		conn.UpdatedAt = s.now().UTC()
		s.s.Connections[connection] = conn
	}
	s.revokeStaleConnectionGrantsLocked(connection, generation, "")
	return s.save()
}

// BindConnection binds a named connection to an immutable provider account and generation.
// If the account changes for an existing connection, generation increments and prior grants are revoked.
func (s *Store) BindConnection(connection, account, label, device, origin string) (ConnectionBinding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	connection = strings.TrimSpace(connection)
	account = strings.TrimSpace(account)
	if connection == "" || account == "" {
		return ConnectionBinding{}, ErrDenied
	}
	now := s.now().UTC()
	existing, exists := s.s.Connections[connection]
	if exists && existing.Account == account && !existing.Revoked {
		if strings.TrimSpace(label) != "" {
			existing.Label = strings.TrimSpace(label)
		}
		if strings.TrimSpace(device) != "" {
			existing.Device = strings.TrimSpace(device)
		}
		if strings.TrimSpace(origin) != "" {
			existing.Origin = strings.TrimSpace(origin)
		}
		existing.UpdatedAt = now
		s.s.Connections[connection] = existing
		if err := s.save(); err != nil {
			return ConnectionBinding{}, err
		}
		return existing, nil
	}

	nextGen := s.s.Generations[connection]
	if exists && existing.Generation > nextGen {
		nextGen = existing.Generation
	}
	if !exists && nextGen == 0 {
		nextGen = 1
	} else if exists {
		nextGen++
	}
	binding := ConnectionBinding{
		Connection: connection,
		Account:    account,
		Label:      strings.TrimSpace(label),
		Device:     strings.TrimSpace(device),
		Origin:     strings.TrimSpace(origin),
		Generation: nextGen,
		Revoked:    false,
		UpdatedAt:  now,
	}
	s.s.Connections[connection] = binding
	s.s.Generations[connection] = nextGen
	if exists {
		s.revokeStaleConnectionGrantsLocked(connection, nextGen, account)
	}
	if err := s.save(); err != nil {
		return ConnectionBinding{}, err
	}
	return binding, nil
}

// ReplaceConnection replaces a connection's provider account (even when keeping an identical display label),
// advancing its immutable generation and revoking all grants bound to the previous account/generation.
func (s *Store) ReplaceConnection(connection, newAccount, newLabel, device, origin string) (ConnectionBinding, ConnectionBinding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	connection = strings.TrimSpace(connection)
	newAccount = strings.TrimSpace(newAccount)
	if connection == "" || newAccount == "" {
		return ConnectionBinding{}, ConnectionBinding{}, ErrDenied
	}
	oldBinding := s.s.Connections[connection]
	nextGen := s.s.Generations[connection]
	if oldBinding.Generation > nextGen {
		nextGen = oldBinding.Generation
	}
	nextGen++
	label := strings.TrimSpace(newLabel)
	if label == "" {
		label = oldBinding.Label
	}
	binding := ConnectionBinding{
		Connection: connection,
		Account:    newAccount,
		Label:      label,
		Device:     strings.TrimSpace(device),
		Origin:     strings.TrimSpace(origin),
		Generation: nextGen,
		Revoked:    false,
		UpdatedAt:  s.now().UTC(),
	}
	s.s.Connections[connection] = binding
	s.s.Generations[connection] = nextGen
	s.revokeStaleConnectionGrantsLocked(connection, nextGen, newAccount)
	if err := s.save(); err != nil {
		return ConnectionBinding{}, ConnectionBinding{}, err
	}
	return oldBinding, binding, nil
}

// RevokeConnection revokes a connection, bumps its generation, and invalidates all grants bound to it.
func (s *Store) RevokeConnection(connection string) (ConnectionBinding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	connection = strings.TrimSpace(connection)
	if connection == "" {
		return ConnectionBinding{}, ErrDenied
	}
	b := s.s.Connections[connection]
	nextGen := s.s.Generations[connection]
	if b.Generation > nextGen {
		nextGen = b.Generation
	}
	nextGen++
	b.Connection = connection
	b.Generation = nextGen
	b.Revoked = true
	b.UpdatedAt = s.now().UTC()
	s.s.Connections[connection] = b
	s.s.Generations[connection] = nextGen
	s.revokeStaleConnectionGrantsLocked(connection, nextGen+1, "")
	if err := s.save(); err != nil {
		return ConnectionBinding{}, err
	}
	return b, nil
}

func (s *Store) Connection(connection string) (ConnectionBinding, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.s.Connections[connection]
	return b, ok
}

// ConnectionGeneration returns the persisted monotonic generation for connection (0 if unset).
func (s *Store) ConnectionGeneration(connection string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.s.Generations[strings.TrimSpace(connection)]
}

// SourceVersion returns the persisted monotonic version/tombstone for source (0 if unset).
func (s *Store) SourceVersion(source string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.s.Sources[strings.TrimSpace(source)]
}

func (s *Store) ListConnections() []ConnectionBinding {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ConnectionBinding, 0, len(s.s.Connections))
	for _, b := range s.s.Connections {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Connection < out[j].Connection })
	return out
}

func (s *Store) revokeStaleConnectionGrantsLocked(connection string, minGen uint64, requiredAccount string) {
	now := s.now().UTC()
	for id, g := range s.s.Grants {
		if g.Revoked {
			continue
		}
		gConn := g.Connection
		gGen := g.Generation
		gAcct := g.Account
		if gConn == "" {
			gConn = g.Action.Connection
		}
		if gGen == 0 {
			gGen = g.Action.Generation
		}
		if gAcct == "" {
			gAcct = g.Action.Account
		}
		if gConn != connection {
			continue
		}
		if gGen < minGen || (requiredAccount != "" && gAcct != requiredAccount) {
			g.Revoked = true
			g.RevokedAt = now
			s.s.Grants[id] = g
		}
	}
}

func (s *Store) SetTaskRevision(taskID string, minRev int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	taskID = strings.TrimSpace(taskID)
	if taskID == "" || minRev <= 0 {
		return ErrDenied
	}
	if minRev < s.s.TaskRevisions[taskID] {
		return ErrStale
	}
	if minRev == s.s.TaskRevisions[taskID] {
		return nil
	}
	s.s.TaskRevisions[taskID] = minRev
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

// GrantOwner records an exact-action grant only when called from the authenticated owner path.
// Only the canonical action digest and redacted summary fields are persisted (never raw Payload,
// Target, Recipient, or Attachments).
func (s *Store) GrantOwner(id string, a Action) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id == "" || a.Connection == "" || a.Account == "" || a.Generation == 0 {
		return ErrDenied
	}
	if isForbiddenOperation(a.Operation) || !isOwnerSubject(a.Owner) {
		return ErrDenied
	}
	if conn, ok := s.s.Connections[a.Connection]; ok {
		if conn.Revoked || conn.Generation != a.Generation || conn.Account != a.Account {
			return ErrStale
		}
		if conn.Origin != "" && !strings.EqualFold(conn.Origin, a.Origin) {
			return ErrStale
		}
		if conn.Device != "" && conn.Device != a.Device {
			return ErrStale
		}
	}
	s.s.Grants[id] = Grant{
		ID:             id,
		Subject:        a.Owner,
		Workspace:      a.Workspace,
		Connection:     a.Connection,
		Account:        a.Account,
		Generation:     a.Generation,
		Device:         a.Device,
		Origin:         Redact(a.Origin, s.secrets...),
		Operation:      a.Operation,
		Target:         Redact(a.Target, s.secrets...),
		Classification: a.Classification,
		CreatedAt:      s.now().UTC(),
		ActionDigest:   digest(a),
		SourceVersions: maps.Clone(a.SourceVersions),
	}
	return s.save()
}

// GrantTypedOwner records a typed, scoped standing owner grant bound to an immutable
// provider account, connection generation, operation, target, optional recipient rules, and expiry.
// High-risk and forbidden operations cannot be granted as broad standing grants.
func (s *Store) GrantTypedOwner(g Grant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	g.ID = strings.TrimSpace(g.ID)
	g.Connection = strings.TrimSpace(g.Connection)
	g.Account = strings.TrimSpace(g.Account)
	g.Operation = strings.TrimSpace(g.Operation)
	g.Target = strings.TrimSpace(g.Target)
	if g.ID == "" || g.Connection == "" || g.Account == "" || g.Generation == 0 || g.Operation == "" || g.Target == "" {
		return ErrDenied
	}
	if !isOwnerSubject(g.Subject) {
		return ErrDenied
	}
	if isForbiddenOperation(g.Operation) || isHighRiskExactApprovalOnly(g.Operation, g.Classification) || isPublicInteraction(g.Operation, g.Classification) {
		return ErrDenied
	}
	if !g.Expires.IsZero() && !g.Expires.After(s.now()) {
		return ErrDenied
	}
	if conn, ok := s.s.Connections[g.Connection]; ok {
		if conn.Revoked || conn.Generation != g.Generation || conn.Account != g.Account {
			return ErrStale
		}
	} else if gen := s.s.Generations[g.Connection]; gen != 0 && gen != g.Generation {
		return ErrStale
	}
	cp := cloneGrant(g)
	cp.ActionDigest = ""
	cp.Action = Action{} // explicitly mark as typed standing grant, not exact-digest grant
	cp.CreatedAt = s.now().UTC()
	cp.Revoked = false
	s.s.Grants[cp.ID] = cp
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
	g.RevokedAt = s.now().UTC()
	s.s.Grants[id] = g
	return s.save()
}

func (s *Store) ListGrants() []Grant {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Grant, 0, len(s.s.Grants))
	for id, g := range s.s.Grants {
		cp := cloneGrant(g)
		if cp.ID == "" {
			cp.ID = id
		}
		if cp.ActionDigest == "" && cp.Action.Operation != "" {
			cp.ActionDigest = digest(cp.Action)
		}
		cp.Action = Action{}
		cp.Target = Redact(cp.Target, s.secrets...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Store) check(a Action) error {
	if a.Operation == "" || a.Connection == "" || a.Account == "" || a.Target == "" || a.Payload == "" {
		return ErrDenied
	}
	if isForbiddenOperation(a.Operation) || !isOwnerSubject(a.Owner) {
		return ErrDenied
	}
	if a.PayloadDigest != "" {
		sum := sha256.Sum256([]byte(a.Payload))
		want := hex.EncodeToString(sum[:])
		if !strings.EqualFold(strings.TrimPrefix(a.PayloadDigest, "sha256:"), want) {
			return ErrDenied
		}
	}
	if a.TaskID != "" {
		if minRev := s.s.TaskRevisions[a.TaskID]; minRev > 0 && a.Revision < minRev {
			return ErrStale
		}
	}
	if conn, ok := s.s.Connections[a.Connection]; ok {
		if conn.Revoked {
			return ErrStale
		}
		if conn.Generation != a.Generation || conn.Account != a.Account {
			return ErrStale
		}
		if conn.Origin != "" && !strings.EqualFold(conn.Origin, a.Origin) {
			return ErrStale
		}
		if conn.Device != "" && conn.Device != a.Device {
			return ErrStale
		}
	} else if s.s.Generations[a.Connection] != a.Generation {
		if s.s.Generations[a.Connection] == 0 {
			return ErrDenied
		}
		return ErrStale
	}
	for id, v := range a.SourceVersions {
		if v == 0 || s.s.Sources[id] != v {
			return ErrStale
		}
	}
	return nil
}

func (s *Store) findMatchingGrantLocked(a Action, actDigest string) (string, bool) {
	now := s.now()
	ids := make([]string, 0, len(s.s.Grants))
	for id := range s.s.Grants {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		g := s.s.Grants[id]
		if g.Revoked {
			continue
		}
		if !g.Expires.IsZero() && !g.Expires.After(now) {
			continue
		}
		if g.ActionDigest != "" {
			if g.ActionDigest == actDigest {
				return id, true
			}
			continue
		}
		if g.Action.Operation != "" {
			if digest(g.Action) == actDigest {
				return id, true
			}
			continue
		}
		if s.typedGrantMatchesLocked(g, a) {
			return id, true
		}
	}
	return "", false
}

func (s *Store) typedGrantMatchesLocked(g Grant, a Action) bool {
	if isHighRiskExactApprovalOnly(a.Operation, a.Classification) || isPublicInteraction(a.Operation, a.Classification) {
		return false
	}
	if g.Connection != a.Connection || g.Account != a.Account || g.Generation != a.Generation {
		return false
	}
	if !strings.EqualFold(g.Operation, a.Operation) || g.Target != a.Target {
		return false
	}
	if gSubj := strings.TrimSpace(g.Subject); gSubj != "" {
		aSubj := strings.TrimSpace(a.Subject)
		if aSubj == "" {
			aSubj = strings.TrimSpace(a.Owner)
		}
		if !strings.EqualFold(gSubj, aSubj) {
			return false
		}
	}
	if gClass := strings.TrimSpace(g.Classification); gClass != "" {
		if !strings.EqualFold(gClass, strings.TrimSpace(a.Classification)) {
			return false
		}
	}
	if g.Workspace != "" && g.Workspace != a.Workspace {
		return false
	}
	if g.Device != "" && g.Device != a.Device {
		return false
	}
	if g.Origin != "" && !strings.EqualFold(g.Origin, a.Origin) {
		return false
	}
	if g.MinRevision > 0 && a.Revision < g.MinRevision {
		return false
	}
	if len(a.Attachments) > 0 {
		if len(g.AllowedAttachments) == 0 {
			return false
		}
		allowedAtt := make(map[string]struct{}, len(g.AllowedAttachments))
		for _, att := range g.AllowedAttachments {
			if clean := strings.TrimSpace(att); clean != "" {
				allowedAtt[clean] = struct{}{}
			}
		}
		for _, att := range a.Attachments {
			clean := strings.TrimSpace(att)
			if clean == "" {
				return false
			}
			if _, ok := allowedAtt[clean]; !ok {
				return false
			}
		}
	}
	if len(g.AllowedRecipients) > 0 || a.Recipient != "" {
		if a.Recipient == "" || len(g.AllowedRecipients) == 0 {
			return false
		}
		matched := false
		for _, allowed := range g.AllowedRecipients {
			if strings.EqualFold(strings.TrimSpace(allowed), strings.TrimSpace(a.Recipient)) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func (s *Store) Proposal(a Action) (Decision, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.check(a); e != nil {
		return Denied, "", e
	}
	d := digest(a)
	if _, ok := s.findMatchingGrantLocked(a, d); ok {
		return Authorized, d, nil
	}
	return ApprovalRequired, d, nil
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

// HasApproval reports whether an unexpired single-use owner approval currently exists for intentDigest.
func (s *Store) HasApproval(intentDigest string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ap, ok := s.s.Approvals[strings.TrimSpace(intentDigest)]
	return ok && ap.Expires.After(s.now())
}

// VerifyEffect enforces active policy, connection generation, revision, and grant validity
// immediately before an adapter applies a remote side effect. If authority was revoked or
// replaced after dispatch preparation, the pending receipt is cancelled before effect.
func (s *Store) VerifyEffect(intentID string, a Action) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.s.Receipts[intentID]
	if !ok {
		return ErrNotFound
	}
	if r.Digest != digest(a) {
		return ErrDenied
	}
	if r.Status == "cancelled" {
		return ErrRevoked
	}
	if r.Status != "pending" {
		return nil
	}
	if err := s.check(a); err != nil {
		s.cancelPendingBeforeEffectLocked(intentID, err.Error())
		return err
	}
	if r.GrantID != "" {
		g, exists := s.s.Grants[r.GrantID]
		if !exists || g.Revoked || (!g.Expires.IsZero() && !g.Expires.After(s.now())) {
			s.cancelPendingBeforeEffectLocked(intentID, ErrRevoked.Error())
			return ErrRevoked
		}
		if g.ActionDigest != "" {
			if g.ActionDigest != r.Digest {
				s.cancelPendingBeforeEffectLocked(intentID, ErrRevoked.Error())
				return ErrRevoked
			}
		} else if g.Action.Operation == "" && !s.typedGrantMatchesLocked(g, a) {
			s.cancelPendingBeforeEffectLocked(intentID, ErrRevoked.Error())
			return ErrRevoked
		}
	}
	return nil
}

func (s *Store) cancelPendingBeforeEffectLocked(intentID, reason string) {
	r, ok := s.s.Receipts[intentID]
	if !ok || r.Status != "pending" {
		return
	}
	r.Status = "cancelled"
	r.DisplayStatus = DisplayStatusCancelled
	r.ManualInvestigation = false
	r.Outcome = Redact(reason, s.secrets...)
	r.Updated = s.now().UTC()
	s.s.Receipts[intentID] = r
	_ = s.save()
}

func (s *Store) findExistingReceiptLocked(intentID, actionIdempKey string) (Receipt, bool) {
	if r, ok := s.s.Receipts[intentID]; ok {
		return r, true
	}
	if key := strings.TrimSpace(actionIdempKey); key != "" {
		if prevID, ok := s.idempIndex[key]; ok {
			if r, exists := s.s.Receipts[prevID]; exists {
				return r, true
			}
		}
	}
	return Receipt{}, false
}

// Execute durably consumes exact approval and stores a pending outbox receipt before dispatch.
// Dispatch must use the supplied idempotency key at the provider when supported.
func (s *Store) Execute(intentID string, a Action, dispatch func(key string) (string, error)) (Receipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if intentID == "" {
		return Receipt{}, ErrDenied
	}
	d := digest(a)
	if r, ok := s.findExistingReceiptLocked(intentID, a.IdempotencyKey); ok {
		if r.Digest != d {
			return Receipt{}, ErrDenied
		}
		if r.Status == "pending" {
			return r, ErrUnknownOutcome
		}
		if r.Status == "cancelled" {
			return r, ErrRevoked
		}
		return r, nil
	}
	if e := s.check(a); e != nil {
		return Receipt{}, e
	}
	grantID, granted := s.findMatchingGrantLocked(a, d)
	if !granted {
		ap, ok := s.s.Approvals[d]
		if !ok || ap.Used || !ap.Expires.After(s.now()) {
			return Receipt{}, ErrApprovalRequired
		}
		ap.Used = true
		s.s.Approvals[d] = ap
	}
	now := s.now().UTC()
	idempKey := strings.TrimSpace(a.IdempotencyKey)
	if idempKey == "" {
		idempKey = intentID
	}
	r := Receipt{
		IntentID:            intentID,
		IdempotencyKey:      idempKey,
		Digest:              d,
		TaskID:              a.TaskID,
		Revision:            a.Revision,
		Operation:           a.Operation,
		Connection:          a.Connection,
		Account:             a.Account,
		Generation:          a.Generation,
		Target:              Redact(a.Target, s.secrets...),
		GrantID:             grantID,
		Status:              "pending",
		DisplayStatus:       DisplayStatusUnconfirmed,
		ManualInvestigation: true,
		Created:             now,
		Updated:             now,
	}
	s.s.Receipts[intentID] = r
	if s.idempIndex == nil {
		s.idempIndex = make(map[string]string)
	}
	s.idempIndex[idempKey] = intentID
	if e := s.save(); e != nil {
		return Receipt{}, e
	}
	var out string
	var e error
	func() {
		s.mu.Unlock()
		defer s.mu.Lock()
		out, e = dispatch(idempKey)
	}()
	if saved := s.s.Receipts[intentID]; saved.Status == "cancelled" {
		if e != nil {
			return saved, e
		}
		return saved, ErrRevoked
	} else if saved.Status != "pending" {
		return saved, nil
	}
	if e != nil {
		return r, ErrUnknownOutcome
	}
	r.Status = "completed"
	r.DisplayStatus = DisplayStatusCompleted
	r.ManualInvestigation = false
	r.Outcome = Redact(out, s.secrets...)
	r.Updated = s.now().UTC()
	s.s.Receipts[intentID] = r
	if e = s.save(); e != nil {
		return s.s.Receipts[intentID], ErrUnknownOutcome
	}
	return r, nil
}

// ReconcileOwner resolves a pending dispatch only from provider evidence; it never dispatches.
func (s *Store) ReconcileOwner(intentID, outcome string, evidence []byte) (Receipt, error) {
	return s.ReconcileWithEvidence(intentID, "", outcome, evidence)
}

// ReconcileWithEvidence resolves a pending dispatch from provider evidence, recording a redacted
// outcome, optional remote ID, and SHA-256 evidence digest. Empty evidence keeps the dispatch unresolved.
func (s *Store) ReconcileWithEvidence(intentID, remoteID, outcome string, evidence []byte) (Receipt, error) {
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
		r.DisplayStatus = DisplayStatusUnconfirmed
		r.ManualInvestigation = true
		return r, ErrUnknownOutcome
	}
	evSum := sha256.Sum256(evidence)
	r.Status = "completed"
	r.DisplayStatus = DisplayStatusCompleted
	r.ManualInvestigation = false
	r.RemoteID = Redact(strings.TrimSpace(remoteID), s.secrets...)
	r.Outcome = Redact(outcome, s.secrets...)
	r.EvidenceDigest = hex.EncodeToString(evSum[:])
	r.Updated = s.now().UTC()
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

func (s *Store) PendingReceipts() []Receipt {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := make([]Receipt, 0)
	for _, r := range s.s.Receipts {
		if r.Status == "pending" {
			v = append(v, r)
		}
	}
	sort.Slice(v, func(i, j int) bool { return v[i].IntentID < v[j].IntentID })
	return v
}

// ForgetOwner tombstones source authority by advancing its version and revoking dependent grants.
func (s *Store) ForgetOwner(source string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.s.Sources[source]++
	now := s.now().UTC()
	for id, g := range s.s.Grants {
		_, hasSV := g.SourceVersions[source]
		_, hasLegacySV := g.Action.SourceVersions[source]
		if hasSV || hasLegacySV {
			g.Revoked = true
			g.RevokedAt = now
			s.s.Grants[id] = g
		}
	}
	return s.save()
}

var (
	redactPEMRe    = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	redactBearerRe = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{6,}`)
	redactAuthRe   = regexp.MustCompile(`(?i)\b(authorization|cookie|set-cookie)\s*:\s*[^\r\n;]+`)
	redactKVRe     = regexp.MustCompile(`(?i)\b(sk-[A-Za-z0-9_-]{8,}|gh[po]_[A-Za-z0-9]{10,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,}|(?:api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|private[_-]?key|token|secret|password|passwd|session[_-]?id)\s*[:=]\s*[^\s,;]+)`)
	redactURLRe    = regexp.MustCompile(`https?://[^\s"'<>]+`)

	redactSensitiveParams = map[string]struct{}{
		"token": {}, "access_token": {}, "refresh_token": {}, "id_token": {},
		"api_key": {}, "apikey": {}, "key": {}, "secret": {}, "auth": {},
		"authorization": {}, "password": {}, "passwd": {}, "pwd": {},
		"session": {}, "sessionid": {}, "sid": {}, "cookie": {}, "jwt": {},
		"bearer": {}, "code": {}, "sig": {}, "signature": {}, "credential": {}, "credentials": {},
	}
)

// Redact removes credentials, tokens, URL userinfo/secret query parameters, PEM keys,
// control characters, and explicit runtime secrets from receipt fields before persistence or display.
func Redact(raw string, extraSecrets ...string) string {
	if raw == "" {
		return ""
	}
	s := stripControlPreserveNewlines(raw)
	for _, sec := range extraSecrets {
		if len(sec) >= 6 {
			s = strings.ReplaceAll(s, sec, "[redacted]")
		}
	}
	s = redactPEMRe.ReplaceAllString(s, "[redacted-private-key]")
	s = redactURLRe.ReplaceAllStringFunc(s, redactURLString)
	s = redactBearerRe.ReplaceAllString(s, "Bearer [redacted]")
	s = redactAuthRe.ReplaceAllStringFunc(s, func(match string) string {
		if idx := strings.IndexByte(match, ':'); idx >= 0 {
			return match[:idx+1] + " [redacted]"
		}
		return "[redacted]"
	})
	s = redactKVRe.ReplaceAllStringFunc(s, func(match string) string {
		if idx := strings.IndexAny(match, ":="); idx >= 0 {
			return match[:idx+1] + "[redacted]"
		}
		return "[redacted]"
	})
	return truncateUTF8(s, maxReceiptFieldBytes)
}

func redactURLString(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "[redacted-url]"
	}
	changed := false
	if u.User != nil {
		u.User = url.User("[redacted]")
		changed = true
	}
	if u.Fragment != "" {
		u.Fragment = ""
		changed = true
	}
	if u.RawQuery != "" {
		q := u.Query()
		for k := range q {
			if _, sensitive := redactSensitiveParams[strings.ToLower(k)]; sensitive {
				q.Set(k, "[redacted]")
				changed = true
			}
		}
		if changed {
			u.RawQuery = q.Encode()
		}
	}
	if !changed {
		return raw
	}
	return u.String()
}

func stripControlPreserveNewlines(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\t' || !unicode.IsControl(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
