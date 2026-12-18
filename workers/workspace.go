// Package workers runs skill rehearsals, documentation inspection, and learned
// workflow replays inside disposable, production-isolated workspaces.
//
// Workers never spawn shells or arbitrary commands, never receive owner
// credentials, and never read or write production directories.
package workers

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	ErrShellForbidden   = errors.New("shell or command execution is forbidden")
	ErrProductionAccess = errors.New("direct production access is forbidden")
	ErrPathEscape       = errors.New("path escapes disposable workspace")
	ErrCapabilityDenied = errors.New("capability not granted")
	ErrEscalation       = errors.New("privilege escalation denied")
	ErrEgressDenied     = errors.New("outbound egress denied")
	ErrAmbiguousUI      = errors.New("ambiguous or changed UI target; halted fail-closed")
	ErrBudgetExceeded   = errors.New("worker resource budget exceeded")
	ErrWorkspaceClosed  = errors.New("disposable workspace is closed")
	ErrInvalidWorkflow  = errors.New("invalid workflow specification")
)

const (
	DefaultMaxWorkspaceBytes int64 = 4 << 20 // 4 MiB
	DefaultMaxWorkspaceFiles       = 128
	DefaultMaxSteps                = 32
	DefaultMaxDocBytes             = 64 * 1024
	DefaultRehearsalTimeout        = 15 * time.Second

	NetworkNone   = "none"
	NetworkScoped = "scoped"
)

// Capability binds an opaque handle to a single bounded worker operation.
// Workers receive only Ref, never owner tokens or provider credentials.
type Capability struct {
	Ref       string `json:"ref"`
	Operation string `json:"operation"`
	Scope     string `json:"scope"`
	ReadOnly  bool   `json:"read_only"`
}

// FilePatch records a deterministic file change staged inside a disposable
// workspace. Patches are reviewable artifacts and are never applied directly
// to production by a worker.
type FilePatch struct {
	Path         string `json:"path"`
	Action       string `json:"action"` // "add", "modify", "delete"
	BeforeDigest string `json:"before_digest,omitempty"`
	AfterDigest  string `json:"after_digest,omitempty"`
	Content      string `json:"content,omitempty"`
}

// WorkspaceConfig configures a disposable rehearsal workspace.
type WorkspaceConfig struct {
	BaseDir        string
	ProductionDirs []string
	MaxBytes       int64
	MaxFiles       int
	NetworkMode    string
	AllowedOrigins []string
	Now            func() time.Time
}

// Workspace is a disposable, os.Root-confined directory isolated from
// production state and owner credentials.
type Workspace struct {
	mu             sync.Mutex
	id             string
	dir            string
	root           *os.Root
	prodDirs       []string
	maxBytes       int64
	maxFiles       int
	usedBytes      int64
	fileSizes      map[string]int64
	networkMode    string
	allowedOrigins map[string]struct{}
	capabilities   map[string]Capability // ref -> capability
	capByOp        map[string]string     // operation -> ref
	now            func() time.Time
	closed         bool
	disposed       bool
}

// ValidateIsolation verifies that baseDir does not overlap any production
// directory (after canonical symlink resolution).
func ValidateIsolation(baseDir string, prodDirs []string) error {
	base := strings.TrimSpace(baseDir)
	if base == "" {
		base = os.TempDir()
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		return fmt.Errorf("resolve rehearsal base: %w", err)
	}
	if err := ensureOwnedDir(absBase); err != nil {
		return err
	}
	realBase, err := canonicalPath(absBase)
	if err != nil {
		return fmt.Errorf("canonicalize rehearsal base: %w", err)
	}
	for _, p := range prodDirs {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		rp, err := canonicalPath(p)
		if err != nil {
			return fmt.Errorf("canonicalize production dir: %w", err)
		}
		if pathOverlaps(realBase, rp) {
			return fmt.Errorf("%w: rehearsal root overlaps production path", ErrProductionAccess)
		}
	}
	return nil
}

// OpenWorkspace creates a fresh 0700 disposable workspace strictly outside all
// configured production directories.
func OpenWorkspace(cfg WorkspaceConfig) (*Workspace, error) {
	base := strings.TrimSpace(cfg.BaseDir)
	if base == "" {
		base = os.TempDir()
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		return nil, fmt.Errorf("resolve rehearsal base: %w", err)
	}
	if err := ensureOwnedDir(absBase); err != nil {
		return nil, err
	}
	realBase, err := canonicalPath(absBase)
	if err != nil {
		return nil, fmt.Errorf("canonicalize rehearsal base: %w", err)
	}

	prodDirs := make([]string, 0, len(cfg.ProductionDirs))
	for _, p := range cfg.ProductionDirs {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		rp, err := canonicalPath(p)
		if err != nil {
			return nil, fmt.Errorf("canonicalize production dir: %w", err)
		}
		if pathOverlaps(realBase, rp) {
			return nil, fmt.Errorf("%w: rehearsal root overlaps production path", ErrProductionAccess)
		}
		prodDirs = append(prodDirs, rp)
	}

	mode := strings.TrimSpace(cfg.NetworkMode)
	if mode == "" {
		mode = NetworkNone
	}
	if mode != NetworkNone && mode != NetworkScoped {
		return nil, fmt.Errorf("%w: unsupported network mode %q", ErrEgressDenied, mode)
	}

	allowedOrigins := make(map[string]struct{}, len(cfg.AllowedOrigins))
	for _, raw := range cfg.AllowedOrigins {
		norm, err := normalizePublicOrigin(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrEgressDenied, err)
		}
		allowedOrigins[norm] = struct{}{}
	}

	id, err := randomHex(12)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(realBase, "continuant-ws-"+id[:8]+"-")
	if err != nil {
		return nil, fmt.Errorf("create disposable workspace: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("chmod disposable workspace: %w", err)
	}
	realDir, err := canonicalPath(dir)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("canonicalize workspace: %w", err)
	}
	for _, rp := range prodDirs {
		if pathOverlaps(realDir, rp) {
			_ = os.RemoveAll(dir)
			return nil, fmt.Errorf("%w: workspace overlaps production path", ErrProductionAccess)
		}
	}

	root, err := os.OpenRoot(realDir)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("open workspace root: %w", err)
	}

	maxBytes := cfg.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxWorkspaceBytes
	}
	maxFiles := cfg.MaxFiles
	if maxFiles <= 0 {
		maxFiles = DefaultMaxWorkspaceFiles
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Workspace{
		id:             id,
		dir:            realDir,
		root:           root,
		prodDirs:       prodDirs,
		maxBytes:       maxBytes,
		maxFiles:       maxFiles,
		fileSizes:      make(map[string]int64),
		networkMode:    mode,
		allowedOrigins: allowedOrigins,
		capabilities:   make(map[string]Capability),
		capByOp:        make(map[string]string),
		now:            nowFn,
	}, nil
}

// ID returns the unique opaque workspace identifier.
func (w *Workspace) ID() string {
	return w.id
}

// Dir returns the temporary workspace path (for isolation verification in tests).
func (w *Workspace) Dir() string {
	return w.dir
}

// NetworkMode returns the workspace egress policy ("none" or "scoped").
func (w *Workspace) NetworkMode() string {
	return w.networkMode
}

// SanitizedEnv returns a minimal worker environment free of owner tokens,
// device secrets, and API keys.
func (w *Workspace) SanitizedEnv() []string {
	return []string{
		"CONTINUANT_WORKER_ISOLATED=1",
		"CONTINUANT_WORKSPACE_ID=" + w.id,
		"CONTINUANT_NETWORK_MODE=" + w.networkMode,
	}
}

// IssueCapability binds an opaque capability handle inside this workspace for
// an allowlisted operation. Shell and escalation operations are always denied.
func (w *Workspace) IssueCapability(operation, scope string) (Capability, error) {
	if err := ValidateCapabilityOperation(operation); err != nil {
		return Capability{}, err
	}
	scope = strings.TrimSpace(scope)
	if scope == "" {
		scope = "workspace"
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return Capability{}, ErrWorkspaceClosed
	}
	ref, err := randomHex(8)
	if err != nil {
		return Capability{}, err
	}
	capObj := Capability{
		Ref:       "cap_" + ref,
		Operation: operation,
		Scope:     scope,
		ReadOnly:  isReadOnlyOperation(operation),
	}
	w.capabilities[capObj.Ref] = capObj
	w.capByOp[operation] = capObj.Ref
	return capObj, nil
}

// CapabilityRefs returns all issued opaque capability handles in deterministic order.
func (w *Workspace) CapabilityRefs() []Capability {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]Capability, 0, len(w.capabilities))
	for _, c := range w.capabilities {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Operation != out[j].Operation {
			return out[i].Operation < out[j].Operation
		}
		return out[i].Ref < out[j].Ref
	})
	return out
}

// ResolveCapability validates an opaque capability handle for a required operation.
func (w *Workspace) ResolveCapability(ref, operation string) (Capability, error) {
	if err := ValidateCapabilityOperation(operation); err != nil {
		return Capability{}, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return Capability{}, ErrWorkspaceClosed
	}
	c, ok := w.capabilities[ref]
	if !ok || c.Operation != operation {
		return Capability{}, fmt.Errorf("%w: missing handle for %s", ErrCapabilityDenied, operation)
	}
	return c, nil
}

func (w *Workspace) capabilityForOperationLocked(operation string) (Capability, bool) {
	ref, ok := w.capByOp[operation]
	if !ok {
		return Capability{}, false
	}
	c, ok := w.capabilities[ref]
	return c, ok
}

// StageSnapshot copies immutable in-memory fixture files into the disposable
// workspace without granting any access to production paths.
func (w *Workspace) StageSnapshot(files map[string][]byte) error {
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, rel := range keys {
		if err := w.WriteFile(rel, files[rel]); err != nil {
			return err
		}
	}
	return nil
}

// WriteFile writes a regular 0600 file inside the os.Root-confined disposable
// workspace. Escapes, symlinks, and production paths are rejected.
func (w *Workspace) WriteFile(rel string, data []byte) error {
	clean, err := w.validateWorkspacePath(rel)
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return ErrWorkspaceClosed
	}

	prevSize, existed := w.fileSizes[clean]
	if !existed && len(w.fileSizes) >= w.maxFiles {
		return fmt.Errorf("%w: max workspace files (%d) reached", ErrBudgetExceeded, w.maxFiles)
	}
	newTotal := w.usedBytes - prevSize + int64(len(data))
	if newTotal > w.maxBytes {
		return fmt.Errorf("%w: workspace byte budget (%d) exceeded", ErrBudgetExceeded, w.maxBytes)
	}

	if parent := path.Dir(clean); parent != "." && parent != "" {
		if err := w.mkdirAllLocked(parent); err != nil {
			return err
		}
	}
	if fi, err := w.root.Lstat(clean); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink target forbidden", ErrPathEscape)
		}
		if fi.IsDir() {
			return fmt.Errorf("%w: target is a directory", ErrPathEscape)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	f, err := w.root.OpenFile(clean, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return mapRootErr(err)
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	w.fileSizes[clean] = int64(len(data))
	w.usedBytes = newTotal
	return nil
}

func (w *Workspace) mkdirAllLocked(relDir string) error {
	parts := strings.Split(relDir, "/")
	cur := ""
	for _, part := range parts {
		if cur == "" {
			cur = part
		} else {
			cur += "/" + part
		}
		if fi, err := w.root.Lstat(cur); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
				return fmt.Errorf("%w: non-directory component %q", ErrPathEscape, cur)
			}
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return mapRootErr(err)
		}
		if err := w.root.Mkdir(cur, 0o700); err != nil {
			return mapRootErr(err)
		}
	}
	return nil
}

// ReadFile reads a bounded regular file strictly inside the disposable workspace.
func (w *Workspace) ReadFile(rel string) ([]byte, error) {
	clean, err := w.validateWorkspacePath(rel)
	if err != nil {
		return nil, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil, ErrWorkspaceClosed
	}
	if fi, err := w.root.Lstat(clean); err != nil {
		return nil, mapRootErr(err)
	} else if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: non-regular file forbidden", ErrPathEscape)
	}
	f, err := w.root.OpenFile(clean, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, mapRootErr(err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, w.maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > w.maxBytes {
		return nil, fmt.Errorf("%w: file exceeds read budget", ErrBudgetExceeded)
	}
	return data, nil
}

// ListFiles returns all regular files currently staged in the disposable workspace.
func (w *Workspace) ListFiles() ([]string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil, ErrWorkspaceClosed
	}
	var out []string
	err := fs.WalkDir(w.root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == "." {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink encountered in workspace", ErrPathEscape)
		}
		if !d.IsDir() {
			out = append(out, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}

// ComputePatches produces a deterministic set of file patches comparing the
// disposable workspace against baseline snapshot files.
func (w *Workspace) ComputePatches(baseline map[string][]byte) ([]FilePatch, string, error) {
	files, err := w.ListFiles()
	if err != nil {
		return nil, "", err
	}
	seen := make(map[string]struct{}, len(files))
	patches := make([]FilePatch, 0)
	for _, rel := range files {
		seen[rel] = struct{}{}
		cur, err := w.ReadFile(rel)
		if err != nil {
			return nil, "", err
		}
		afterDigest := sha256Hex(cur)
		base, existed := baseline[rel]
		if !existed {
			patches = append(patches, FilePatch{
				Path:        rel,
				Action:      "add",
				AfterDigest: afterDigest,
				Content:     string(cur),
			})
			continue
		}
		beforeDigest := sha256Hex(base)
		if beforeDigest != afterDigest {
			patches = append(patches, FilePatch{
				Path:         rel,
				Action:       "modify",
				BeforeDigest: beforeDigest,
				AfterDigest:  afterDigest,
				Content:      string(cur),
			})
		}
	}
	baseKeys := make([]string, 0, len(baseline))
	for rel := range baseline {
		if _, ok := seen[rel]; !ok {
			baseKeys = append(baseKeys, rel)
		}
	}
	sort.Strings(baseKeys)
	for _, rel := range baseKeys {
		patches = append(patches, FilePatch{
			Path:         rel,
			Action:       "delete",
			BeforeDigest: sha256Hex(baseline[rel]),
		})
	}
	sort.Slice(patches, func(i, j int) bool { return patches[i].Path < patches[j].Path })

	h := sha256.New()
	for _, p := range patches {
		fmt.Fprintf(h, "%s|%s|%s|%s\n", p.Path, p.Action, p.BeforeDigest, p.AfterDigest)
	}
	return patches, hex.EncodeToString(h.Sum(nil)), nil
}

// CheckEgress verifies whether rawURL is allowed under the workspace egress
// policy. Private, loopback, link-local, and non-HTTPS targets are always denied.
func (w *Workspace) CheckEgress(rawURL string) error {
	w.mu.Lock()
	closed := w.closed
	mode := w.networkMode
	allowed := w.allowedOrigins
	w.mu.Unlock()

	if closed {
		return ErrWorkspaceClosed
	}
	if mode != NetworkScoped {
		return fmt.Errorf("%w: network disabled in disposable workspace", ErrEgressDenied)
	}
	norm, err := normalizePublicOrigin(rawURL)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrEgressDenied, err)
	}
	if _, ok := allowed[norm]; !ok {
		return fmt.Errorf("%w: origin %s not in allowlist", ErrEgressDenied, norm)
	}
	return nil
}

// Cleanup closes the os.Root handle and removes the disposable workspace directory.
func (w *Workspace) Cleanup() error {
	w.mu.Lock()
	if w.disposed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	w.disposed = true
	root := w.root
	w.root = nil
	dir := w.dir
	w.mu.Unlock()

	var closeErr error
	if root != nil {
		closeErr = root.Close()
	}
	removeErr := os.RemoveAll(dir)
	if closeErr != nil {
		return closeErr
	}
	return removeErr
}

// Close aliases Cleanup.
func (w *Workspace) Close() error {
	return w.Cleanup()
}

func (w *Workspace) validateWorkspacePath(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" || strings.ContainsRune(raw, '\x00') || strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("%w: invalid workspace path", ErrPathEscape)
	}
	if filepath.IsAbs(raw) || strings.HasPrefix(raw, "/") {
		for _, prod := range w.prodDirs {
			if rp, err := canonicalPath(raw); err == nil && pathOverlaps(rp, prod) {
				return "", fmt.Errorf("%w: path targets production directory", ErrProductionAccess)
			}
		}
		return "", fmt.Errorf("%w: absolute path forbidden", ErrPathEscape)
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: parent traversal forbidden", ErrPathEscape)
		}
	}
	clean := path.Clean(raw)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("%w: normalized path escapes workspace", ErrPathEscape)
	}
	candidate := filepath.Join(w.dir, filepath.FromSlash(clean))
	for _, prod := range w.prodDirs {
		if pathOverlaps(candidate, prod) {
			return "", fmt.Errorf("%w: resolved path overlaps production", ErrProductionAccess)
		}
	}
	return clean, nil
}

func mapRootErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, syscall.ELOOP) {
		return fmt.Errorf("%w: symlink traversal blocked", ErrPathEscape)
	}
	if strings.Contains(strings.ToLower(err.Error()), "escapes") {
		return fmt.Errorf("%w: %v", ErrPathEscape, err)
	}
	return err
}

func ensureOwnedDir(absDir string) error {
	fi, err := os.Lstat(absDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat rehearsal base: %w", err)
		}
		if err := os.MkdirAll(absDir, 0o700); err != nil {
			return fmt.Errorf("create rehearsal base: %w", err)
		}
		return nil
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: rehearsal base must not be a symlink", ErrPathEscape)
	}
	if !fi.IsDir() {
		return fmt.Errorf("rehearsal base must be a directory")
	}
	return nil
}

func canonicalPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved), nil
	}
	// Resolve deepest existing ancestor if target does not yet exist.
	var suffix []string
	cur := abs
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(abs), nil
		}
		suffix = append([]string{filepath.Base(cur)}, suffix...)
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{resolved}, suffix...)
			return filepath.Clean(filepath.Join(parts...)), nil
		}
	}
}

func pathOverlaps(a, b string) bool {
	a = filepath.Clean(a)
	b = filepath.Clean(b)
	return isSubpath(a, b) || isSubpath(b, a)
}

func isSubpath(child, parent string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

var workerNonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 shared address space / CGNAT / Tailscale
	netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 reserved / broadcast
	netip.MustParsePrefix("::/96"),           // deprecated IPv4-compatible IPv6
	netip.MustParsePrefix("64:ff9b::/96"),    // RFC 6052 NAT64 well-known
	netip.MustParsePrefix("64:ff9b:1::/48"),  // RFC 8215 NAT64 local-use
	netip.MustParsePrefix("100::/64"),        // RFC 6666 discard-only
	netip.MustParsePrefix("2001::/32"),       // RFC 4380 Teredo
	netip.MustParsePrefix("2001:db8::/32"),   // RFC 3849 documentation
	netip.MustParsePrefix("2002::/16"),       // RFC 3056 6to4
	netip.MustParsePrefix("fec0::/10"),       // deprecated site-local
}

func normalizePublicOrigin(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("missing url")
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return "", errors.New("url contains control characters")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", errors.New("malformed url")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", errors.New("only https origins are permitted")
	}
	if u.Opaque != "" {
		return "", errors.New("opaque url is forbidden")
	}
	if u.User != nil {
		return "", errors.New("credentials in url are forbidden")
	}
	port := u.Port()
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return "", errors.New("invalid port")
		}
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "", errors.New("missing host")
	}
	if strings.Contains(host, "%") {
		return "", errors.New("scoped IPv6 zone is forbidden")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !isPublicWorkerAddr(addr) {
			return "", errors.New("non-public IP address is forbidden")
		}
		unmapped := addr.Unmap()
		if port != "" && port != "443" {
			return "https://" + net.JoinHostPort(unmapped.String(), port), nil
		}
		if unmapped.Is6() {
			return "https://[" + unmapped.String() + "]", nil
		}
		return "https://" + unmapped.String(), nil
	}
	norm, err := validatePublicWorkerHostname(host)
	if err != nil {
		return "", err
	}
	if port != "" && port != "443" {
		return "https://" + net.JoinHostPort(norm, port), nil
	}
	return "https://" + norm, nil
}

func isPublicWorkerAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() ||
		addr.IsPrivate() ||
		addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return false
	}
	for _, p := range workerNonPublicPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

func validatePublicWorkerHostname(host string) (string, error) {
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if norm == "" {
		return "", errors.New("missing host")
	}
	if norm == "localhost" ||
		strings.HasSuffix(norm, ".localhost") ||
		strings.HasSuffix(norm, ".local") ||
		strings.HasSuffix(norm, ".internal") {
		return "", errors.New("local or internal host is forbidden")
	}
	if !strings.Contains(norm, ".") {
		return "", errors.New("single-label host is forbidden")
	}
	labels := strings.Split(norm, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid hostname")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", errors.New("invalid hostname")
			}
		}
	}
	if isNumericOrHexWorkerLabel(labels[len(labels)-1]) {
		return "", errors.New("non-canonical numeric host is forbidden")
	}
	return norm, nil
}

func isNumericOrHexWorkerLabel(label string) bool {
	if label == "" {
		return false
	}
	if strings.HasPrefix(label, "0x") && len(label) > 2 {
		return strings.Trim(label[2:], "0123456789abcdef") == ""
	}
	return strings.Trim(label, "0123456789") == ""
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
