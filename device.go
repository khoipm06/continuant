package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path"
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
	deviceMaxFileBytes         = 8192
	deviceSecretLookaheadBytes = 1024
	deviceMaxErrorBytes        = 512
	deviceMaxDiagnosticBytes   = 256
	deviceMaxPathBytes         = 512
	deviceMaxJobIDBytes        = 256
	deviceMaxJobBodyBytes      = 16 * 1024
	deviceMaxDrainBytes        = 4 * 1024
	deviceMinTokenBytes        = 24
	deviceMaxWalkDepth         = 16
	deviceMaxWalkEntries       = 4096
	deviceDirReadBatch         = 256
	deviceDefaultPollTimeout   = 35 * time.Second
	deviceDefaultPostTimeout   = 15 * time.Second
	deviceDefaultIdleMin       = 300 * time.Millisecond
	deviceDefaultIdleMax       = 2 * time.Second
	deviceDefaultErrMin        = 500 * time.Millisecond
	deviceDefaultErrMax        = 15 * time.Second
	deviceMaxResultPostTries   = 2
	deviceTokenEnvVar          = "CONTINUANT_DEVICE_TOKEN"
)

var (
	errDeviceRedirectBlocked = errors.New("device client refused HTTP redirect")
	errDeviceUnauthorized    = errors.New("device authentication rejected")
	errDeviceRequestRejected = errors.New("device request permanently rejected")
)

type deviceJob struct {
	ID   string `json:"id"`
	Path string `json:"path"`
}

type deviceResult struct {
	ID    string `json:"id"`
	Text  string `json:"text"`
	Error string `json:"error"`
}

type deviceConfig struct {
	ServerURL    string
	RootDir      string
	Token        string
	HTTPClient   *http.Client
	LogWriter    io.Writer
	PollTimeout  time.Duration
	PostTimeout  time.Duration
	IdleBackoff  time.Duration
	IdleMax      time.Duration
	ErrorBackoff time.Duration
	ErrorMax     time.Duration
}

type deviceClient struct {
	baseURL      string
	token        string
	root         *os.Root
	rootPath     string
	httpClient   *http.Client
	logMu        sync.Mutex
	logWriter    io.Writer
	pollTimeout  time.Duration
	postTimeout  time.Duration
	idleBackoff  time.Duration
	idleMax      time.Duration
	errorBackoff time.Duration
	errorMax     time.Duration
}

// runDevice runs the paired device client:
// continuant device -server URL -root DIR
func runDevice(args []string) error {
	return runDeviceWithIO(args, os.Stderr)
}

func runDeviceWithIO(args []string, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}
	fs := flag.NewFlagSet("device", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var serverURL string
	var rootDir string
	fs.StringVar(&serverURL, "server", "", "server base URL (https://..., or http:// for loopback)")
	fs.StringVar(&rootDir, "root", "", "paired local root directory")

	if err := fs.Parse(args); err != nil {
		deviceWriteUsage(out, fs)
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("device flags: %w", err)
	}
	if fs.NArg() > 0 {
		deviceWriteUsage(out, fs)
		return errors.New("device flags: unexpected positional arguments")
	}

	token := os.Getenv(deviceTokenEnvVar)
	if err := deviceValidateToken(token); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	return runDeviceContext(ctx, deviceConfig{
		ServerURL: serverURL,
		RootDir:   rootDir,
		Token:     token,
		LogWriter: out,
	})
}

func deviceWriteUsage(w io.Writer, fs *flag.FlagSet) {
	_, _ = fmt.Fprintln(w, "usage: continuant device -server URL -root DIR")
	_, _ = fmt.Fprintf(w, "environment: %s (required, at least %d printable ASCII bytes)\n", deviceTokenEnvVar, deviceMinTokenBytes)
	_, _ = fmt.Fprintln(w, "flags:")
	fs.SetOutput(w)
	fs.PrintDefaults()
	fs.SetOutput(io.Discard)
}

func runDeviceContext(ctx context.Context, cfg deviceConfig) error {
	client, err := newDeviceClient(cfg)
	if err != nil {
		return err
	}
	defer client.Close()

	return client.Run(ctx)
}

func newDeviceClient(cfg deviceConfig) (*deviceClient, error) {
	if err := deviceValidateToken(cfg.Token); err != nil {
		return nil, err
	}
	baseURL, err := deviceValidateServerURL(cfg.ServerURL)
	if err != nil {
		return nil, err
	}
	root, err := deviceOpenSafeRoot(cfg.RootDir)
	if err != nil {
		return nil, err
	}
	cleanRoot, _ := filepath.Abs(strings.TrimSpace(cfg.RootDir))
	cleanRoot = filepath.Clean(cleanRoot)

	logWriter := cfg.LogWriter
	if logWriter == nil {
		logWriter = os.Stderr
	}

	pollTimeout := cfg.PollTimeout
	if pollTimeout <= 0 {
		pollTimeout = deviceDefaultPollTimeout
	}
	postTimeout := cfg.PostTimeout
	if postTimeout <= 0 {
		postTimeout = deviceDefaultPostTimeout
	}
	httpClient := deviceBuildHTTPClient(cfg.HTTPClient, max(pollTimeout, postTimeout))
	idleBackoff := cfg.IdleBackoff
	if idleBackoff <= 0 {
		idleBackoff = deviceDefaultIdleMin
	}
	idleMax := cfg.IdleMax
	if idleMax < idleBackoff {
		idleMax = max(deviceDefaultIdleMax, idleBackoff)
	}
	errorBackoff := cfg.ErrorBackoff
	if errorBackoff <= 0 {
		errorBackoff = deviceDefaultErrMin
	}
	errorMax := cfg.ErrorMax
	if errorMax < errorBackoff {
		errorMax = max(deviceDefaultErrMax, errorBackoff)
	}

	return &deviceClient{
		baseURL:      baseURL,
		token:        cfg.Token,
		root:         root,
		rootPath:     cleanRoot,
		httpClient:   httpClient,
		logWriter:    logWriter,
		pollTimeout:  pollTimeout,
		postTimeout:  postTimeout,
		idleBackoff:  idleBackoff,
		idleMax:      idleMax,
		errorBackoff: errorBackoff,
		errorMax:     errorMax,
	}, nil
}

func (c *deviceClient) Close() error {
	if c.root != nil {
		return c.root.Close()
	}
	return nil
}

func deviceValidateToken(token string) error {
	if token == "" {
		return fmt.Errorf("%s is required", deviceTokenEnvVar)
	}
	if len(token) < deviceMinTokenBytes {
		return fmt.Errorf("%s must be at least %d bytes", deviceTokenEnvVar, deviceMinTokenBytes)
	}
	for i := 0; i < len(token); i++ {
		if token[i] <= 0x20 || token[i] >= 0x7f {
			return fmt.Errorf("%s contains invalid characters", deviceTokenEnvVar)
		}
	}
	return nil
}

func deviceValidateServerURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("server URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid server URL: %w", err)
	}
	if u.Opaque != "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("server URL must not include credentials, query, or fragment")
	}
	host := u.Hostname()
	if host == "" {
		return "", errors.New("server URL must include a host")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		u.Scheme = "https"
	case "http":
		if !deviceIsLoopbackHost(host) {
			return "", errors.New("server URL must use https for non-loopback hosts")
		}
		u.Scheme = "http"
	default:
		return "", errors.New("server URL scheme must be https (or http for loopback)")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String(), nil
}

func deviceIsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

func deviceBuildHTTPClient(base *http.Client, headerTimeout time.Duration) *http.Client {
	if base != nil {
		cp := *base
		cp.CheckRedirect = deviceDenyRedirect
		cp.Timeout = 0
		return &cp
	}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: headerTimeout,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
	return &http.Client{
		Transport:     transport,
		CheckRedirect: deviceDenyRedirect,
	}
}

func deviceDenyRedirect(_ *http.Request, _ []*http.Request) error {
	return errDeviceRedirectBlocked
}

func deviceOpenSafeRoot(rootDir string) (*os.Root, error) {
	rootDir = strings.TrimSpace(rootDir)
	if rootDir == "" {
		return nil, errors.New("root directory is required")
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, errors.New("invalid root directory")
	}
	cleanRoot := filepath.Clean(absRoot)
	if deviceIsFilesystemRoot(cleanRoot) {
		return nil, errors.New("filesystem root cannot be paired")
	}
	info, err := os.Lstat(cleanRoot)
	if err != nil {
		return nil, fmt.Errorf("open root directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("root directory must not be a symlink")
	}
	if !info.IsDir() {
		return nil, errors.New("root path must be a directory")
	}
	resolved, err := filepath.EvalSymlinks(cleanRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve root directory: %w", err)
	}
	if deviceIsFilesystemRoot(filepath.Clean(resolved)) {
		return nil, errors.New("filesystem root cannot be paired")
	}
	fsRootInfo, fsRootErr := os.Stat(string(filepath.Separator))
	if fsRootErr == nil && os.SameFile(info, fsRootInfo) {
		return nil, errors.New("filesystem root cannot be paired")
	}
	root, err := os.OpenRoot(cleanRoot)
	if err != nil {
		return nil, fmt.Errorf("open root directory: %w", err)
	}
	dotInfo, err := root.Stat(".")
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("stat root directory: %w", err)
	}
	if !os.SameFile(info, dotInfo) {
		_ = root.Close()
		return nil, errors.New("root directory changed during open")
	}
	if fsRootErr == nil && os.SameFile(dotInfo, fsRootInfo) {
		_ = root.Close()
		return nil, errors.New("filesystem root cannot be paired")
	}
	return root, nil
}

func deviceIsFilesystemRoot(cleanPath string) bool {
	return cleanPath == "" || cleanPath == string(filepath.Separator) || filepath.Dir(cleanPath) == cleanPath
}

// Run polls the server until ctx is cancelled or a fatal error occurs.
func (c *deviceClient) Run(ctx context.Context) error {
	idleDelay := c.idleBackoff
	errDelay := c.errorBackoff

	for {
		if ctx.Err() != nil {
			return nil
		}

		job, ok, err := c.pollJob(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if deviceIsFatalError(err) {
				return err
			}
			c.logf("poll failed: %v; retrying in %s", err, errDelay)
			if !deviceSleep(ctx, errDelay) {
				return nil
			}
			errDelay = deviceNextBackoff(errDelay, c.errorMax)
			continue
		}

		errDelay = c.errorBackoff
		if !ok {
			if !deviceSleep(ctx, idleDelay) {
				return nil
			}
			idleDelay = deviceNextBackoff(idleDelay, c.idleMax)
			continue
		}

		idleDelay = c.idleBackoff
		res := c.executeJob(job)

		if err := c.postResultWithRetry(ctx, res); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if deviceIsFatalError(err) {
				return err
			}
			c.logf("result delivery failed: %v; backing off %s", err, errDelay)
			if !deviceSleep(ctx, errDelay) {
				return nil
			}
			errDelay = deviceNextBackoff(errDelay, c.errorMax)
		}
	}
}

func deviceIsFatalError(err error) bool {
	return errors.Is(err, errDeviceUnauthorized) ||
		errors.Is(err, errDeviceRedirectBlocked) ||
		errors.Is(err, errDeviceRequestRejected)
}

func (c *deviceClient) logf(format string, args ...any) {
	if c.logWriter == nil {
		return
	}
	msg := deviceSanitizeDiagnostic(fmt.Sprintf(format, args...), c.token, c.rootPath)
	c.logMu.Lock()
	defer c.logMu.Unlock()
	_, _ = fmt.Fprintf(c.logWriter, "continuant device: %s\n", msg)
}

func deviceNextBackoff(current, limit time.Duration) time.Duration {
	next := current * 2
	if next <= 0 || next > limit {
		return limit
	}
	return next
}

func deviceSleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (c *deviceClient) pollJob(ctx context.Context) (deviceJob, bool, error) {
	reqCtx, cancel := context.WithTimeout(ctx, c.pollTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.baseURL+"/api/device/job", nil)
	if err != nil {
		return deviceJob{}, false, errors.New("failed to construct poll request")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return deviceJob{}, false, deviceSanitizeTransportError("poll request", err, c.token)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNoContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, deviceMaxDrainBytes))
		return deviceJob{}, false, nil
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, deviceMaxDrainBytes))
		return deviceJob{}, false, fmt.Errorf("%w: poll %s", errDeviceRedirectBlocked, deviceFormatHTTPStatus(resp.StatusCode))
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, deviceMaxDrainBytes))
		return deviceJob{}, false, fmt.Errorf("%w: %s", errDeviceUnauthorized, deviceFormatHTTPStatus(resp.StatusCode))
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, deviceMaxDrainBytes))
		if deviceIsPermanentHTTPStatus(resp.StatusCode) {
			return deviceJob{}, false, fmt.Errorf("%w: poll %s", errDeviceRequestRejected, deviceFormatHTTPStatus(resp.StatusCode))
		}
		return deviceJob{}, false, fmt.Errorf("unexpected poll status %s", deviceFormatHTTPStatus(resp.StatusCode))
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, deviceMaxJobBodyBytes+1))
	if err != nil {
		return deviceJob{}, false, deviceSanitizeTransportError("read job response", err, c.token)
	}
	if len(body) > deviceMaxJobBodyBytes {
		return deviceJob{}, false, errors.New("job response exceeded size limit")
	}

	var job deviceJob
	if err := json.Unmarshal(body, &job); err != nil {
		return deviceJob{}, false, errors.New("invalid job JSON")
	}
	if !deviceValidJobID(job.ID) {
		return deviceJob{}, false, errors.New("invalid job id")
	}
	return job, true, nil
}

func deviceValidJobID(id string) bool {
	if id == "" || len(id) > deviceMaxJobIDBytes {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x20 || id[i] == 0x7f {
			return false
		}
	}
	return true
}

func (c *deviceClient) postResultWithRetry(ctx context.Context, res deviceResult) error {
	var lastErr error
	for attempt := 0; attempt < deviceMaxResultPostTries; attempt++ {
		if attempt > 0 {
			c.logf("retrying result post (%d/%d) after %v", attempt+1, deviceMaxResultPostTries, lastErr)
			if !deviceSleep(ctx, c.errorBackoff) {
				return ctx.Err()
			}
		}
		retryable, err := c.postResult(ctx, res)
		if err == nil {
			return nil
		}
		lastErr = err
		if !retryable || ctx.Err() != nil {
			return err
		}
	}
	return lastErr
}

func (c *deviceClient) postResult(ctx context.Context, res deviceResult) (bool, error) {
	if len(res.Text) > deviceMaxFileBytes {
		res.Text = deviceTruncateUTF8(res.Text, deviceMaxFileBytes)
	}
	if len(res.Error) > deviceMaxErrorBytes {
		res.Error = deviceTruncateUTF8(res.Error, deviceMaxErrorBytes)
	}

	payload, err := json.Marshal(res)
	if err != nil {
		return false, errors.New("failed to encode device result")
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.postTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.baseURL+"/api/device/result", bytes.NewReader(payload))
	if err != nil {
		return false, errors.New("failed to construct result request")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		sErr := deviceSanitizeTransportError("result post", err, c.token)
		if errors.Is(sErr, errDeviceRedirectBlocked) {
			return false, sErr
		}
		return true, sErr
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, deviceMaxDrainBytes))

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return false, nil
	}
	if resp.StatusCode == http.StatusConflict {
		// Stale job response: server rejected it cleanly; discard and resume polling.
		return false, nil
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return false, fmt.Errorf("%w: result %s", errDeviceRedirectBlocked, deviceFormatHTTPStatus(resp.StatusCode))
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return false, fmt.Errorf("%w: %s", errDeviceUnauthorized, deviceFormatHTTPStatus(resp.StatusCode))
	}
	if resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return true, fmt.Errorf("server error posting result: %s", deviceFormatHTTPStatus(resp.StatusCode))
	}
	return false, fmt.Errorf("%w: result %s", errDeviceRequestRejected, deviceFormatHTTPStatus(resp.StatusCode))
}

func deviceIsPermanentHTTPStatus(code int) bool {
	if code < 400 || code >= 500 {
		return false
	}
	switch code {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusRequestTimeout, http.StatusTooManyRequests:
		return false
	default:
		return true
	}
}

func deviceFormatHTTPStatus(code int) string {
	if text := http.StatusText(code); text != "" {
		return fmt.Sprintf("HTTP %d (%s)", code, text)
	}
	return fmt.Sprintf("HTTP %d", code)
}

func deviceSanitizeTransportError(op string, err error, token string) error {
	if errors.Is(err, errDeviceRedirectBlocked) {
		return errDeviceRedirectBlocked
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s timed out", op)
	}
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%s canceled", op)
	}

	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		err = urlErr.Err
	}

	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Errorf("%s timed out", op)
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		reason := deviceSanitizeDiagnostic(dnsErr.Err, token)
		if reason != "" {
			return fmt.Errorf("%s DNS error: %s", op, reason)
		}
		return fmt.Errorf("%s DNS lookup failed", op)
	}

	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var certInvalid x509.CertificateInvalidError
	var tlsRecord tls.RecordHeaderError
	if errors.As(err, &unknownAuth) || errors.As(err, &hostErr) || errors.As(err, &certInvalid) || errors.As(err, &tlsRecord) {
		return fmt.Errorf("%s TLS verification failed", op)
	}

	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("%s connection closed unexpectedly", op)
	}

	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Err != nil {
		reason := deviceSanitizeDiagnostic(opErr.Err.Error(), token)
		opName := deviceSanitizeDiagnostic(opErr.Op, token)
		if reason != "" && opName != "" {
			return fmt.Errorf("%s %s failed: %s", op, opName, reason)
		}
	}

	reason := deviceSanitizeDiagnostic(err.Error(), token)
	if reason == "" {
		return fmt.Errorf("%s failed", op)
	}
	return fmt.Errorf("%s failed: %s", op, reason)
}

func deviceSanitizeDiagnostic(msg string, redact ...string) string {
	for _, secret := range redact {
		if secret != "" {
			msg = strings.ReplaceAll(msg, secret, "[redacted]")
		}
	}
	var b strings.Builder
	b.Grow(min(len(msg), deviceMaxDiagnosticBytes))
	prevSpace := false
	for _, r := range msg {
		if r < 0x20 || r == 0x7f || !unicode.IsPrint(r) {
			if !prevSpace && b.Len() > 0 {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if unicode.IsSpace(r) {
			if !prevSpace && b.Len() > 0 {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		prevSpace = false
		b.WriteRune(r)
		if b.Len() >= deviceMaxDiagnosticBytes {
			break
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > deviceMaxDiagnosticBytes {
		out = deviceTruncateUTF8(out, deviceMaxDiagnosticBytes)
	}
	return out
}

func (c *deviceClient) executeJob(job deviceJob) deviceResult {
	text, err := c.readScoped(job.Path)
	if err != nil {
		return deviceResult{
			ID:    job.ID,
			Text:  "",
			Error: err.Error(),
		}
	}
	return deviceResult{
		ID:    job.ID,
		Text:  text,
		Error: "",
	}
}

func (c *deviceClient) readScoped(relPath string) (string, error) {
	if relPath == "." {
		return deviceListAllowed(c.root)
	}
	segs, err := deviceValidateRelPath(relPath)
	if err != nil {
		return "", err
	}
	return deviceReadAllowedFile(c.root, segs, c.token)
}

func deviceValidateRelPath(relPath string) ([]string, error) {
	if relPath == "" {
		return nil, errors.New("invalid path")
	}
	if len(relPath) > deviceMaxPathBytes {
		return nil, errors.New("path too long")
	}
	for i := 0; i < len(relPath); i++ {
		if relPath[i] < 0x20 || relPath[i] == 0x7f {
			return nil, errors.New("invalid path")
		}
	}
	if strings.Contains(relPath, "\\") {
		return nil, errors.New("invalid path separator")
	}
	if strings.HasPrefix(relPath, "/") {
		return nil, errors.New("absolute paths are not allowed")
	}
	segs := strings.Split(relPath, "/")
	for _, seg := range segs {
		if seg == ".." {
			return nil, errors.New("path traversal is not allowed")
		}
	}
	if !fs.ValidPath(relPath) {
		return nil, errors.New("invalid path")
	}

	lastIdx := len(segs) - 1
	for i, seg := range segs {
		if strings.HasPrefix(seg, ".") {
			return nil, errors.New("hidden files and directories are not allowed")
		}
		isFile := i == lastIdx
		if isFile {
			ext := strings.ToLower(path.Ext(seg))
			if ext != ".txt" && ext != ".md" {
				return nil, errors.New("only .txt and .md files are allowed")
			}
		}
		if deviceIsSecretSegment(seg, isFile) {
			return nil, errors.New("secret files are not allowed")
		}
	}
	return segs, nil
}

func deviceReadAllowedFile(root *os.Root, segs []string, activeToken string) (string, error) {
	cur := root
	var openedRoots []*os.Root
	defer func() {
		for i := len(openedRoots) - 1; i >= 0; i-- {
			_ = openedRoots[i].Close()
		}
	}()

	for _, dirSeg := range segs[:len(segs)-1] {
		lfi, err := cur.Lstat(dirSeg)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return "", errors.New("file not found")
			}
			return "", errors.New("path access denied")
		}
		if lfi.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("symlinks are not allowed")
		}
		if !lfi.IsDir() {
			return "", errors.New("invalid directory component")
		}
		next, err := cur.OpenRoot(dirSeg)
		if err != nil {
			return "", errors.New("path access denied")
		}
		openedRoots = append(openedRoots, next)
		dotInfo, err := next.Stat(".")
		if err != nil || !os.SameFile(lfi, dotInfo) {
			return "", errors.New("symlinks are not allowed")
		}
		cur = next
	}

	base := segs[len(segs)-1]
	lfi, err := cur.Lstat(base)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", errors.New("file not found")
		}
		return "", errors.New("file access denied")
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("symlinks are not allowed")
	}
	if !lfi.Mode().IsRegular() {
		return "", errors.New("special files are not allowed")
	}

	f, err := cur.OpenFile(base, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", errors.New("file access denied")
	}
	defer f.Close()

	ffi, err := f.Stat()
	if err != nil {
		return "", errors.New("file access denied")
	}
	if !ffi.Mode().IsRegular() {
		return "", errors.New("special files are not allowed")
	}
	if !os.SameFile(lfi, ffi) {
		return "", errors.New("symlinks are not allowed")
	}
	if deviceHasMultipleLinks(ffi) {
		return "", errors.New("hard links are not allowed")
	}

	lookahead := deviceSecretLookaheadBytes
	if len(activeToken) > lookahead {
		lookahead = len(activeToken)
	}
	readLimit := int64(deviceMaxFileBytes + lookahead)
	raw, err := io.ReadAll(io.LimitReader(f, readLimit))
	if err != nil {
		return "", errors.New("failed to read file")
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return "", errors.New("binary files are not allowed")
	}
	if deviceHasSecretContent(raw, activeToken) {
		return "", errors.New("secret content is not allowed")
	}

	out := raw
	if len(out) > deviceMaxFileBytes {
		out = deviceTruncateUTF8Bytes(out, deviceMaxFileBytes)
	}
	if !utf8.Valid(out) {
		return "", errors.New("non-utf8 files are not allowed")
	}
	return string(out), nil
}

func deviceListAllowed(root *os.Root) (string, error) {
	var files []string
	entriesRead := 0

	var walk func(cur *os.Root, prefix string, depth int)
	walk = func(cur *os.Root, prefix string, depth int) {
		if depth > deviceMaxWalkDepth || entriesRead >= deviceMaxWalkEntries {
			return
		}
		remaining := deviceMaxWalkEntries - entriesRead
		dirFile, err := cur.Open(".")
		if err != nil {
			return
		}
		entries, err := deviceReadDirBounded(dirFile, remaining)
		_ = dirFile.Close()
		entriesRead += len(entries)
		if err != nil && len(entries) == 0 {
			return
		}

		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Name() < entries[j].Name()
		})

		for _, entry := range entries {
			name := entry.Name()
			if name == "" || strings.HasPrefix(name, ".") || strings.ContainsAny(name, "/\\") {
				continue
			}
			if entry.Type()&os.ModeSymlink != 0 {
				continue
			}

			lfi, err := cur.Lstat(name)
			if err != nil || lfi.Mode()&os.ModeSymlink != 0 {
				continue
			}

			rel := name
			if prefix != "" {
				rel = prefix + "/" + name
			}

			if lfi.IsDir() {
				if depth >= deviceMaxWalkDepth || entriesRead >= deviceMaxWalkEntries {
					continue
				}
				if deviceIsSecretSegment(name, false) {
					continue
				}
				sub, err := cur.OpenRoot(name)
				if err != nil {
					continue
				}
				dotInfo, err := sub.Stat(".")
				if err == nil && os.SameFile(lfi, dotInfo) {
					walk(sub, rel, depth+1)
				}
				_ = sub.Close()
				continue
			}

			if !lfi.Mode().IsRegular() || deviceHasMultipleLinks(lfi) {
				continue
			}
			if _, err := deviceValidateRelPath(rel); err != nil {
				continue
			}
			files = append(files, rel)
		}
	}

	walk(root, "", 0)
	sort.Strings(files)

	var b strings.Builder
	for _, f := range files {
		addLen := len(f)
		if b.Len() > 0 {
			addLen++
		}
		if b.Len()+addLen > deviceMaxFileBytes {
			break
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(f)
	}
	return b.String(), nil
}

func deviceReadDirBounded(dirFile *os.File, limit int) ([]os.DirEntry, error) {
	if limit <= 0 {
		return nil, nil
	}
	var entries []os.DirEntry
	for len(entries) < limit {
		n := min(deviceDirReadBatch, limit-len(entries))
		batch, err := dirFile.ReadDir(n)
		if len(batch) > 0 {
			if len(entries)+len(batch) > limit {
				batch = batch[:limit-len(entries)]
			}
			entries = append(entries, batch...)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return entries, err
		}
		if len(batch) == 0 {
			break
		}
	}
	return entries, nil
}

func deviceHasMultipleLinks(info os.FileInfo) bool {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Nlink > 1
	}
	return false
}

func deviceTruncateUTF8Bytes(data []byte, limit int) []byte {
	if limit <= 0 {
		return data[:0]
	}
	if len(data) <= limit {
		return data
	}
	// Back up at most 3 bytes if limit falls inside a valid multi-byte UTF-8 rune.
	cut := limit
	for back := 1; back <= 3 && limit-back >= 0; back++ {
		start := limit - back
		if !utf8.RuneStart(data[start]) {
			continue
		}
		_, size := utf8.DecodeRune(data[start:])
		if size > 1 && start+size > limit {
			cut = start
		}
		break
	}
	return data[:cut]
}

func deviceTruncateUTF8(s string, limit int) string {
	return string(deviceTruncateUTF8Bytes([]byte(s), limit))
}

var deviceSecretTokens = map[string]struct{}{
	"secret":      {},
	"secrets":     {},
	"password":    {},
	"passwords":   {},
	"passwd":      {},
	"passphrase":  {},
	"passphrases": {},
	"credential":  {},
	"credentials": {},
	"creds":       {},
	"token":       {},
	"tokens":      {},
	"apikey":      {},
	"apikeys":     {},
	"privatekey":  {},
	"privatekeys": {},
	"masterkey":   {},
	"keychain":    {},
	"keyring":     {},
	"keystore":    {},
	"truststore":  {},
	"vault":       {},
	"netrc":       {},
	"pgpass":      {},
	"htpasswd":    {},
	"shadow":      {},
	"ssh":         {},
	"gnupg":       {},
	"gpg":         {},
	"kubeconfig":  {},
	"dotenv":      {},
	"env":         {},
	"bearer":      {},
	"cookie":      {},
	"cookies":     {},
	"jwt":         {},
	"oauth":       {},
	"pem":         {},
	"pkcs":        {},
	"p12":         {},
	"pfx":         {},
}

var deviceSecretStandalone = map[string]struct{}{
	"key":     {},
	"keys":    {},
	"private": {},
	"auth":    {},
	"cert":    {},
	"certs":   {},
	"login":   {},
	"logins":  {},
}

var deviceSecretKeyQualifiers = map[string]struct{}{
	"api":        {},
	"private":    {},
	"secret":     {},
	"access":     {},
	"auth":       {},
	"ssh":        {},
	"gpg":        {},
	"pgp":        {},
	"signing":    {},
	"encryption": {},
	"master":     {},
	"host":       {},
	"tls":        {},
	"ssl":        {},
	"rsa":        {},
	"ed25519":    {},
	"ecdsa":      {},
	"dsa":        {},
	"aws":        {},
	"github":     {},
	"openai":     {},
	"stripe":     {},
	"client":     {},
	"recovery":   {},
	"session":    {},
	"authorized": {},
}

func deviceIsSecretSegment(seg string, isFile bool) bool {
	lower := strings.ToLower(seg)
	stem := lower
	if isFile {
		stem = strings.TrimSuffix(lower, path.Ext(lower))
	}
	if stem == "" {
		return true
	}
	tokens := deviceSplitTokens(stem)
	if len(tokens) == 0 {
		return false
	}
	if len(tokens) == 1 {
		if _, ok := deviceSecretStandalone[tokens[0]]; ok {
			return true
		}
	}

	hasKey := false
	hasKeyQualifier := false
	hasID := false
	hasKeyAlgo := false
	hasRecovery := false
	hasRecoveryPair := false

	for _, tok := range tokens {
		if _, ok := deviceSecretTokens[tok]; ok {
			return true
		}
		if tok == "key" || tok == "keys" {
			hasKey = true
		}
		if _, ok := deviceSecretKeyQualifiers[tok]; ok {
			hasKeyQualifier = true
		}
		if tok == "id" {
			hasID = true
		}
		if tok == "rsa" || tok == "ed25519" || tok == "ecdsa" || tok == "dsa" {
			hasKeyAlgo = true
		}
		if tok == "recovery" {
			hasRecovery = true
		}
		if tok == "code" || tok == "codes" || tok == "phrase" {
			hasRecoveryPair = true
		}
	}
	if hasKey && hasKeyQualifier {
		return true
	}
	if hasID && hasKeyAlgo {
		return true
	}
	if hasRecovery && hasRecoveryPair {
		return true
	}
	return false
}

func deviceSplitTokens(s string) []string {
	var tokens []string
	var cur strings.Builder
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur.WriteRune(r)
		} else if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

var deviceSecretContentRE = regexp.MustCompile(
	`(?m)(?:-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|-----BEGIN PGP PRIVATE KEY BLOCK-----|\b(?:CONTINUANT_TOKEN|CONTINUANT_DEVICE_TOKEN|CONTINUANT_BROWSER_TOKEN|CONTINUANT_API_KEY|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN|GH_TOKEN|DATABASE_PASSWORD)\s*=\s*\S+|\bAKIA[0-9A-Z]{16}\b|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b|\bsk-[A-Za-z0-9_-]{20,}\b)`,
)

func deviceHasSecretContent(data []byte, activeToken string) bool {
	if activeToken != "" && bytes.Contains(data, []byte(activeToken)) {
		return true
	}
	return deviceSecretContentRE.Match(data)
}
