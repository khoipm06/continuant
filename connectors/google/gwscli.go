// Package google integrates scoped Google Workspace operations via the official gwscli.
package google

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultCommandTimeout = 30 * time.Second
	maxCommandOutputBytes = 4 << 20
	maxCommandStderrBytes = 64 * 1024
	maxParamValueBytes    = 64 * 1024
)

var (
	ErrDisallowedOperation = errors.New("disallowed google workspace operation")
	ErrInvalidParameter    = errors.New("invalid google workspace parameter")
	ErrBinaryUnavailable   = errors.New("official gwscli binary is not installed")
	ErrTokenExpired        = errors.New("oauth access token is expired")
	ErrPathEscape          = errors.New("export destination escapes confined directory")
)

// AccessClass distinguishes read-only, local/workspace write, and outbound send/share actions.
type AccessClass string

const (
	AccessRead  AccessClass = "read"
	AccessWrite AccessClass = "write"
	AccessSend  AccessClass = "send"
)

// OperationSpec defines one allowlisted official gwscli subcommand.
type OperationSpec struct {
	Name         string      `json:"name"`
	Service      string      `json:"service"`
	Action       string      `json:"action"`
	Access       AccessClass `json:"access"`
	AllowedFlags []string    `json:"allowed_flags"`
}

// Capabilities summarizes the actual local official gwscli status and constraints.
type Capabilities struct {
	OfficialGWSCLIInstalled       bool            `json:"official_gwscli_installed"`
	BinaryPath                    string          `json:"binary_path,omitempty"`
	Version                       string          `json:"version,omitempty"`
	AccountIsolationMode          string          `json:"account_isolation_mode"`
	HeadlessTokenRenewal          string          `json:"headless_token_renewal"`
	OutboundSendsBlockedByDefault bool            `json:"outbound_sends_blocked_by_default"`
	BlockOutboundSends            bool            `json:"block_outbound_sends"`
	AllowExternalInvite           bool            `json:"allow_external_invite"`
	SupportedOperations           []OperationSpec `json:"supported_operations"`
	Notes                         []string        `json:"notes,omitempty"`
}

// TokenMaterial supplies an ephemeral OAuth access token for a single isolated account call.
// Tokens are never logged, persisted in receipts, or passed on argv.
type TokenMaterial struct {
	AccessToken string
	ExpiresAt   time.Time
}

// TokenProvider returns an ephemeral OAuth access token for a bound (connectionID, accountID).
type TokenProvider func(ctx context.Context, connectionID, accountID string) (TokenMaterial, error)

// Invocation describes one validated, allowlisted gwscli execution.
type Invocation struct {
	Spec         OperationSpec
	ConnectionID string
	AccountID    string
	ProfileDir   string
	Args         []string
	Token        TokenMaterial
}

// CommandResult captures bounded, redacted output from gwscli.
type CommandResult struct {
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr,omitempty"`
}

// CommandRunner executes a validated official gwscli invocation.
type CommandRunner interface {
	Run(ctx context.Context, inv Invocation) (CommandResult, error)
}

var allowedExportMIMEs = map[string]struct{}{
	"application/pdf": trueMapVal,
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document":   trueMapVal,
	"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":         trueMapVal,
	"application/vnd.openxmlformats-officedocument.presentationml.presentation": trueMapVal,
	"text/plain": trueMapVal,
	"text/csv":   trueMapVal,
}

var trueMapVal = struct{}{}

// Static allowlist of official gwscli commands (developers.google.com/workspace/guides/workspace-cli).
// No arbitrary shell or dynamic command execution is permitted.
var operationCatalog = map[string]OperationSpec{
	// Gmail
	"gmail.search_threads": {
		Name: "gmail.search_threads", Service: "gmail", Action: "search_threads", Access: AccessRead,
		AllowedFlags: []string{"labelIds", "maxResults", "query"},
	},
	"gmail.get_thread": {
		Name: "gmail.get_thread", Service: "gmail", Action: "get_thread", Access: AccessRead,
		AllowedFlags: []string{"threadId"},
	},
	"gmail.get_message": {
		Name: "gmail.get_message", Service: "gmail", Action: "get_message", Access: AccessRead,
		AllowedFlags: []string{"messageId"},
	},
	"gmail.list_drafts": {
		Name: "gmail.list_drafts", Service: "gmail", Action: "list_drafts", Access: AccessRead,
		AllowedFlags: []string{"maxResults"},
	},
	"gmail.create_draft": {
		Name: "gmail.create_draft", Service: "gmail", Action: "create_draft", Access: AccessWrite,
		AllowedFlags: []string{"body", "subject", "threadId", "to"},
	},
	"gmail.update_draft": {
		Name: "gmail.update_draft", Service: "gmail", Action: "update_draft", Access: AccessWrite,
		AllowedFlags: []string{"body", "draftId", "subject", "to"},
	},
	"gmail.label_thread": {
		Name: "gmail.label_thread", Service: "gmail", Action: "label_thread", Access: AccessWrite,
		AllowedFlags: []string{"addLabelIds", "removeLabelIds", "threadId"},
	},
	"gmail.send_message": {
		Name: "gmail.send_message", Service: "gmail", Action: "send_message", Access: AccessSend,
		AllowedFlags: []string{"body", "subject", "to"},
	},
	"gmail.reply": {
		Name: "gmail.reply", Service: "gmail", Action: "reply", Access: AccessSend,
		AllowedFlags: []string{"body", "messageId", "replyAll"},
	},
	"gmail.forward": {
		Name: "gmail.forward", Service: "gmail", Action: "forward", Access: AccessSend,
		AllowedFlags: []string{"comment", "messageId", "to"},
	},

	// Calendar
	"calendar.list_calendars": {
		Name: "calendar.list_calendars", Service: "calendar", Action: "list_calendars", Access: AccessRead,
		AllowedFlags: []string{},
	},
	"calendar.list_events": {
		Name: "calendar.list_events", Service: "calendar", Action: "list_events", Access: AccessRead,
		AllowedFlags: []string{"calendarId", "maxResults", "query", "timeMax", "timeMin"},
	},
	"calendar.get_event": {
		Name: "calendar.get_event", Service: "calendar", Action: "get_event", Access: AccessRead,
		AllowedFlags: []string{"calendarId", "eventId"},
	},
	"calendar.search_events": {
		Name: "calendar.search_events", Service: "calendar", Action: "search_events", Access: AccessRead,
		AllowedFlags: []string{"query", "timeMax", "timeMin"},
	},
	"calendar.create_event": {
		Name: "calendar.create_event", Service: "calendar", Action: "create_event", Access: AccessWrite,
		AllowedFlags: []string{"attendees", "calendarId", "description", "end", "location", "start", "summary"},
	},
	"calendar.update_event": {
		Name: "calendar.update_event", Service: "calendar", Action: "update_event", Access: AccessWrite,
		AllowedFlags: []string{"attendees", "calendarId", "description", "end", "eventId", "location", "start", "summary"},
	},
	"calendar.respond_to_event": {
		Name: "calendar.respond_to_event", Service: "calendar", Action: "respond_to_event", Access: AccessWrite,
		AllowedFlags: []string{"calendarId", "eventId", "responseStatus"},
	},

	// Drive
	"drive.search_files": {
		Name: "drive.search_files", Service: "drive", Action: "search_files", Access: AccessRead,
		AllowedFlags: []string{"pageSize", "query"},
	},
	"drive.list_recent_files": {
		Name: "drive.list_recent_files", Service: "drive", Action: "list_recent_files", Access: AccessRead,
		AllowedFlags: []string{"pageSize"},
	},
	"drive.get_file_metadata": {
		Name: "drive.get_file_metadata", Service: "drive", Action: "get_file_metadata", Access: AccessRead,
		AllowedFlags: []string{"fileId"},
	},
	"drive.read_file_content": {
		Name: "drive.read_file_content", Service: "drive", Action: "read_file_content", Access: AccessRead,
		AllowedFlags: []string{"fileId"},
	},
	"drive.download_file_content": {
		Name: "drive.download_file_content", Service: "drive", Action: "download_file_content", Access: AccessRead,
		AllowedFlags: []string{"destinationPath", "exportMimeType", "fileId"},
	},
	"drive.create_file": {
		Name: "drive.create_file", Service: "drive", Action: "create_file", Access: AccessWrite,
		AllowedFlags: []string{"filePath", "mimeType", "parentId", "title"},
	},
	"drive.update_file": {
		Name: "drive.update_file", Service: "drive", Action: "update_file", Access: AccessWrite,
		AllowedFlags: []string{"addParents", "fileId", "removeParents", "title"},
	},
	"drive.share_file": {
		Name: "drive.share_file", Service: "drive", Action: "share_file", Access: AccessSend,
		AllowedFlags: []string{"emailAddress", "fileId", "role", "type"},
	},

	// Docs
	"docs.read_doc": {
		Name: "docs.read_doc", Service: "docs", Action: "read_doc", Access: AccessRead,
		AllowedFlags: []string{"documentId"},
	},
	"docs.update_doc": {
		Name: "docs.update_doc", Service: "docs", Action: "update_doc", Access: AccessWrite,
		AllowedFlags: []string{"documentId", "requestsJson"},
	},

	// Sheets
	"sheets.get_spreadsheet": {
		Name: "sheets.get_spreadsheet", Service: "sheets", Action: "get_spreadsheet", Access: AccessRead,
		AllowedFlags: []string{"spreadsheetId"},
	},
	"sheets.get_values": {
		Name: "sheets.get_values", Service: "sheets", Action: "get_values", Access: AccessRead,
		AllowedFlags: []string{"range", "spreadsheetId"},
	},
	"sheets.update_values": {
		Name: "sheets.update_values", Service: "sheets", Action: "update_values", Access: AccessWrite,
		AllowedFlags: []string{"range", "spreadsheetId", "valuesJson"},
	},
	"sheets.update_formulas": {
		Name: "sheets.update_formulas", Service: "sheets", Action: "update_formulas", Access: AccessWrite,
		AllowedFlags: []string{"formulasJson", "range", "spreadsheetId"},
	},
	"sheets.update_spreadsheet": {
		Name: "sheets.update_spreadsheet", Service: "sheets", Action: "update_spreadsheet", Access: AccessWrite,
		AllowedFlags: []string{"requestsJson", "spreadsheetId"},
	},

	// Slides
	"slides.read_presentation": {
		Name: "slides.read_presentation", Service: "slides", Action: "read_presentation", Access: AccessRead,
		AllowedFlags: []string{"presentationId"},
	},
	"slides.read_slide_page": {
		Name: "slides.read_slide_page", Service: "slides", Action: "read_slide_page", Access: AccessRead,
		AllowedFlags: []string{"pageObjectId", "presentationId"},
	},
	"slides.update_presentation": {
		Name: "slides.update_presentation", Service: "slides", Action: "update_presentation", Access: AccessWrite,
		AllowedFlags: []string{"presentationId", "requestsJson"},
	},
}

// SupportedOperations returns a sorted snapshot of the static gwscli allowlist.
func SupportedOperations() []OperationSpec {
	ops := make([]OperationSpec, 0, len(operationCatalog))
	for _, spec := range operationCatalog {
		flags := append([]string(nil), spec.AllowedFlags...)
		sort.Strings(flags)
		spec.AllowedFlags = flags
		ops = append(ops, spec)
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].Name < ops[j].Name })
	return ops
}

// LookupOperation returns the allowlisted OperationSpec if present.
func LookupOperation(name string) (OperationSpec, bool) {
	spec, ok := operationCatalog[strings.TrimSpace(name)]
	return spec, ok
}

// ProbeCapabilities inspects official gwscli availability without touching any real user account or ~/.gwscli.
func ProbeCapabilities(ctx context.Context, configuredBinary string) Capabilities {
	caps := Capabilities{
		AccountIsolationMode:          "isolated_home_and_oauth_token_env",
		HeadlessTokenRenewal:          "external_token_provider_required",
		OutboundSendsBlockedByDefault: true,
		BlockOutboundSends:            true,
		AllowExternalInvite:           false,
		SupportedOperations:           SupportedOperations(),
		Notes: []string{
			"Prefers official Google Workspace CLI (gwscli); never accesses host ~/.gwscli or ~/.gemini plugins.",
			"gwscli accepts GWSCLI_OAUTH_TOKEN via environment without auto-refresh; interactive auth login/setup require a local browser/stdin.",
			"Drive file read/download commands require the drive.file scope beyond --bundle=readonly.",
		},
	}
	bin := strings.TrimSpace(configuredBinary)
	if bin == "" {
		if found, err := exec.LookPath("gwscli"); err == nil {
			bin = found
		}
	} else {
		if fi, err := os.Stat(bin); err != nil || fi.IsDir() || fi.Mode()&0o111 == 0 {
			bin = ""
		}
	}
	if bin == "" {
		caps.Notes = append(caps.Notes, "Official gwscli binary not found on PATH; synthetic CommandRunner supported for tests.")
		return caps
	}

	caps.OfficialGWSCLIInstalled = true
	caps.BinaryPath = bin
	if ctx == nil {
		ctx = context.Background()
	}
	tmpHome, err := os.MkdirTemp("", "continuant-gwscli-probe-*")
	if err == nil {
		defer os.RemoveAll(tmpHome)
		tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(tctx, bin, "version")
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=" + tmpHome,
			"XDG_CONFIG_HOME=" + filepath.Join(tmpHome, ".config"),
			"XDG_CACHE_HOME=" + filepath.Join(tmpHome, ".cache"),
			"LC_ALL=C",
		}
		if out, runErr := runBoundedCmd(cmd, 4096); runErr == nil {
			caps.Version = strings.TrimSpace(RedactSecrets(string(out)))
		}
	}
	return caps
}

// BuildArgs validates parameters against spec.AllowedFlags and constructs safe `--flag=value` argv
// for official gwscli without shell interpolation.
func BuildArgs(spec OperationSpec, params map[string]string, confinedExportDir string) ([]string, error) {
	allowed := make(map[string]struct{}, len(spec.AllowedFlags))
	for _, f := range spec.AllowedFlags {
		allowed[f] = struct{}{}
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		if _, ok := allowed[k]; !ok {
			return nil, fmt.Errorf("%w: flag %q is not allowed for %s", ErrInvalidParameter, k, spec.Name)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	args := make([]string, 0, 2+len(keys))
	args = append(args, spec.Service, spec.Action)
	for _, k := range keys {
		v := params[k]
		if strings.ContainsRune(v, '\x00') {
			return nil, fmt.Errorf("%w: flag %q contains NUL byte", ErrInvalidParameter, k)
		}
		if len(v) > maxParamValueBytes {
			return nil, fmt.Errorf("%w: flag %q exceeds max size", ErrInvalidParameter, k)
		}
		switch k {
		case "exportMimeType":
			if _, ok := allowedExportMIMEs[strings.TrimSpace(v)]; !ok {
				return nil, fmt.Errorf("%w: unsupported exportMimeType %q", ErrInvalidParameter, v)
			}
		case "destinationPath", "filePath":
			safePath, err := confinePath(confinedExportDir, v)
			if err != nil {
				return nil, err
			}
			v = safePath
		}
		args = append(args, "--"+k+"="+v)
	}
	return args, nil
}

func confinePath(rootDir, raw string) (string, error) {
	if strings.TrimSpace(rootDir) == "" {
		return "", fmt.Errorf("%w: confined export directory is not configured", ErrPathEscape)
	}
	if strings.TrimSpace(raw) == "" {
		return "", fmt.Errorf("%w: path is required", ErrInvalidParameter)
	}
	if strings.ContainsRune(rootDir, '\x00') || strings.ContainsRune(raw, '\x00') {
		return "", fmt.Errorf("%w: path contains NUL byte", ErrInvalidParameter)
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return "", err
	}
	canonRoot, err := resolveCanonicalPath(absRoot)
	if err != nil {
		return "", fmt.Errorf("%w: resolve confined root: %v", ErrPathEscape, err)
	}

	candidate := raw
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(canonRoot, candidate)
	}
	absTarget, err := filepath.Abs(candidate)
	if err != nil {
		return "", err
	}

	if rel, ok := strictSubpath(canonRoot, absTarget); ok {
		if err := rejectSymlinkComponents(canonRoot, rel, raw); err != nil {
			return "", err
		}
	} else if rel, ok := strictSubpath(absRoot, absTarget); ok {
		if err := rejectSymlinkComponents(absRoot, rel, raw); err != nil {
			return "", err
		}
	} else {
		return "", fmt.Errorf("%w: %q is outside %q", ErrPathEscape, raw, canonRoot)
	}

	canonTarget, err := resolveCanonicalPath(absTarget)
	if err != nil {
		return "", fmt.Errorf("%w: resolve %q: %v", ErrPathEscape, raw, err)
	}
	rel, ok := strictSubpath(canonRoot, canonTarget)
	if !ok {
		return "", fmt.Errorf("%w: %q is outside %q", ErrPathEscape, raw, canonRoot)
	}
	if err := rejectSymlinkComponents(canonRoot, rel, raw); err != nil {
		return "", err
	}
	return canonTarget, nil
}

func strictSubpath(base, target string) (string, bool) {
	rel, err := filepath.Rel(base, target)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return rel, true
}

func rejectSymlinkComponents(base, rel, raw string) error {
	cur := base
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("%w: inspect %q: %v", ErrPathEscape, raw, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink component in %q is not allowed", ErrPathEscape, raw)
		}
	}
	return nil
}

func resolveCanonicalPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	var suffix []string
	cur := abs
	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved, evalErr := filepath.EvalSymlinks(cur)
			if evalErr != nil {
				return "", evalErr
			}
			if len(suffix) == 0 {
				return filepath.Clean(resolved), nil
			}
			parts := make([]string, 0, 1+len(suffix))
			parts = append(parts, resolved)
			parts = append(parts, suffix...)
			return filepath.Clean(filepath.Join(parts...)), nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(abs), nil
		}
		suffix = append([]string{filepath.Base(cur)}, suffix...)
		cur = parent
	}
}

// ExecRunner invokes the official gwscli binary directly with scrubbed environment and isolated HOME.
type ExecRunner struct {
	BinaryPath string
	Timeout    time.Duration
	Now        func() time.Time
}

// Run executes inv via exec.CommandContext (no shell), isolating HOME per account and passing
// GWSCLI_OAUTH_TOKEN solely via subprocess environment.
func (r *ExecRunner) Run(ctx context.Context, inv Invocation) (CommandResult, error) {
	bin := strings.TrimSpace(r.BinaryPath)
	if bin == "" {
		found, err := exec.LookPath("gwscli")
		if err != nil {
			return CommandResult{}, ErrBinaryUnavailable
		}
		bin = found
	}
	if ctx == nil {
		ctx = context.Background()
	}
	nowFn := r.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	if !inv.Token.ExpiresAt.IsZero() && !inv.Token.ExpiresAt.After(nowFn()) {
		return CommandResult{}, ErrTokenExpired
	}
	if strings.TrimSpace(inv.ProfileDir) == "" {
		return CommandResult{}, errors.New("isolated profile directory is required")
	}
	if err := os.MkdirAll(inv.ProfileDir, 0o700); err != nil {
		return CommandResult{}, fmt.Errorf("prepare isolated profile dir: %w", err)
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = defaultCommandTimeout
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(tctx, bin, inv.Args...)
	cmd.Dir = inv.ProfileDir
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + inv.ProfileDir,
		"XDG_CONFIG_HOME=" + filepath.Join(inv.ProfileDir, ".config"),
		"XDG_CACHE_HOME=" + filepath.Join(inv.ProfileDir, ".cache"),
		"LC_ALL=C",
	}
	if strings.TrimSpace(inv.Token.AccessToken) != "" {
		env = append(env, "GWSCLI_OAUTH_TOKEN="+inv.Token.AccessToken)
	}
	cmd.Env = env

	outBytes, errBytes, outErr, waitErr := runBoundedPipes(cmd, maxCommandOutputBytes, maxCommandStderrBytes)
	if outErr != nil && waitErr == nil && len(outBytes) == 0 && len(errBytes) == 0 {
		return CommandResult{}, fmt.Errorf("start gwscli: %w", outErr)
	}

	redactedOut := RedactSecrets(string(outBytes))
	redactedErr := RedactSecrets(string(errBytes))
	if inv.Token.AccessToken != "" {
		redactedOut = strings.ReplaceAll(redactedOut, inv.Token.AccessToken, "[REDACTED]")
		redactedErr = strings.ReplaceAll(redactedErr, inv.Token.AccessToken, "[REDACTED]")
	}
	if outErr != nil {
		return CommandResult{}, fmt.Errorf("read gwscli output: %w", outErr)
	}
	if waitErr != nil {
		if redactedErr != "" {
			return CommandResult{Stdout: redactedOut, Stderr: redactedErr}, fmt.Errorf("gwscli %s failed: %w: %s", inv.Spec.Name, waitErr, strings.TrimSpace(redactedErr))
		}
		return CommandResult{Stdout: redactedOut}, fmt.Errorf("gwscli %s failed: %w", inv.Spec.Name, waitErr)
	}
	return CommandResult{Stdout: redactedOut, Stderr: redactedErr}, nil
}

func runBoundedPipes(cmd *exec.Cmd, stdoutLimit, stderrLimit int64) (stdoutBytes, stderrBytes []byte, readErr, waitErr error) {
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err, nil
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, nil, err, nil
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err, nil
	}

	var (
		outErr error
		errErr error
		wg     sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		stdoutBytes, outErr = readBoundedAndDrain(stdout, stdoutLimit)
	}()
	go func() {
		defer wg.Done()
		stderrBytes, errErr = readBoundedAndDrain(stderr, stderrLimit)
	}()
	wg.Wait()
	waitErr = cmd.Wait()
	if outErr != nil {
		return stdoutBytes, stderrBytes, outErr, waitErr
	}
	if errErr != nil && waitErr == nil {
		return stdoutBytes, stderrBytes, errErr, nil
	}
	return stdoutBytes, stderrBytes, nil, waitErr
}

func readBoundedAndDrain(r io.Reader, limit int64) ([]byte, error) {
	if limit < 0 {
		limit = 0
	}
	buf, err := io.ReadAll(io.LimitReader(r, limit))
	if err != nil {
		return buf, err
	}
	if _, drainErr := io.Copy(io.Discard, r); drainErr != nil {
		return buf, drainErr
	}
	return buf, nil
}

func runBoundedCmd(cmd *exec.Cmd, limit int64) ([]byte, error) {
	out, _, readErr, waitErr := runBoundedPipes(cmd, limit, maxCommandStderrBytes)
	if readErr != nil {
		return out, readErr
	}
	if waitErr != nil {
		return out, waitErr
	}
	return out, nil
}

var (
	reBearerSecret = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{6,}`)
	reOAuthSecret  = regexp.MustCompile(`(?i)\b(ya29\.[A-Za-z0-9._-]+|1//[A-Za-z0-9._-]+|GWSCLI_OAUTH_TOKEN\s*=\s*\S+|(?:access[_-]?token|refresh[_-]?token|client[_-]?secret|api[_-]?key|authorization)\s*[:=]\s*[^\s,;]+)`)
)

// RedactSecrets strips bearer tokens, Google OAuth access/refresh tokens, and secret key-value pairs.
func RedactSecrets(s string) string {
	s = reBearerSecret.ReplaceAllString(s, "Bearer [REDACTED]")
	s = reOAuthSecret.ReplaceAllString(s, "[REDACTED]")
	return s
}
