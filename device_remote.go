package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	deviceRemoteMaxBatchBytes    = 16 * 1024
	deviceRemoteMaxEvents        = 64
	deviceRemoteMaxStoredBatches = 64
)

// DeviceDesktopBatch is a bounded, generation-bound remote desktop command batch
// polled by a paired device from /api/device/desktop/poll.
type DeviceDesktopBatch struct {
	SessionID    string              `json:"session_id"`
	ConnectionID string              `json:"connection_id"`
	AccountID    string              `json:"account_id"`
	TargetID     string              `json:"target_id"`
	Generation   uint64              `json:"generation"`
	Stop         bool                `json:"stop,omitempty"`
	StopReason   string              `json:"stop_reason,omitempty"`
	Events       []DesktopInputEvent `json:"events,omitempty"`
}

// DeviceDesktopRelayConfig configures an opt-in, fail-closed paired device remote desktop relay.
// Remote desktop control starts disabled and refuses all input until explicitly enabled
// with an authorized OwnerControlGate and an explicit DesktopDriver.
type DeviceDesktopRelayConfig struct {
	ServerURL    string
	Token        string
	ConnectionID string
	AccountID    string
	TargetID     string
	Generation   uint64
	Driver       DesktopDriver
	ControlGate  OwnerControlGate
	HTTPClient   *http.Client
	PollTimeout  time.Duration
	Now          func() time.Time
}

// DeviceDesktopRelay enforces fail-closed owner authorization, immutable target/generation
// binding, and immediate mouse/keyboard input release on disconnect, stop, or control loss.
type DeviceDesktopRelay struct {
	baseURL     string
	token       string
	httpClient  *http.Client
	pollTimeout time.Duration
	now         func() time.Time

	mu           sync.Mutex
	enabled      bool
	disconnected bool
	haltedReason string
	connectionID string
	accountID    string
	targetID     string
	generation   uint64
	driver       DesktopDriver
	gate         OwnerControlGate
	unsubStop    func()
	delivered    int
}

// NewDeviceDesktopRelay creates a fail-closed device desktop relay (disabled by default).
func NewDeviceDesktopRelay(cfg DeviceDesktopRelayConfig) (*DeviceDesktopRelay, error) {
	if err := deviceValidateToken(cfg.Token); err != nil {
		return nil, err
	}
	baseURL, err := deviceValidateServerURL(cfg.ServerURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.ConnectionID) == "" || strings.TrimSpace(cfg.AccountID) == "" || strings.TrimSpace(cfg.TargetID) == "" || cfg.Generation == 0 {
		return nil, errors.New("connection_id, account_id, target_id, and positive generation are required")
	}
	if cfg.Driver == nil {
		return nil, errors.New("desktop driver is required")
	}
	if cfg.Driver.Profile() != ProfileClientGranted {
		return nil, fmt.Errorf("%w: device relay requires %q driver profile", ErrTargetSwitchBlocked, ProfileClientGranted)
	}
	pollTimeout := cfg.PollTimeout
	if pollTimeout <= 0 {
		pollTimeout = deviceDefaultPollTimeout
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &DeviceDesktopRelay{
		baseURL:      baseURL,
		token:        cfg.Token,
		httpClient:   deviceBuildHTTPClient(cfg.HTTPClient, pollTimeout),
		pollTimeout:  pollTimeout,
		now:          nowFn,
		enabled:      false,
		connectionID: strings.TrimSpace(cfg.ConnectionID),
		accountID:    strings.TrimSpace(cfg.AccountID),
		targetID:     strings.TrimSpace(cfg.TargetID),
		generation:   cfg.Generation,
		driver:       cfg.Driver,
		gate:         cfg.ControlGate,
	}, nil
}

// Enable explicitly activates remote desktop input after verifying owner controls and target selection.
func (r *DeviceDesktopRelay) Enable() error {
	r.mu.Lock()
	gate := r.gate
	targetID := r.targetID
	r.mu.Unlock()

	if gate == nil {
		return ErrOwnerControlsUnauthorized
	}
	if err := gate.CheckTarget(r.now(), targetID); err != nil {
		return err
	}
	unsub := gate.SubscribeStop(func(reason string) {
		r.Halt("owner stop/control loss: " + reason)
	})

	r.mu.Lock()
	if r.unsubStop != nil {
		old := r.unsubStop
		r.unsubStop = nil
		r.mu.Unlock()
		old()
		r.mu.Lock()
	}
	r.unsubStop = unsub
	r.enabled = true
	r.disconnected = false
	r.haltedReason = ""
	r.mu.Unlock()
	return nil
}

// Halt immediately stops all input forwarding and releases every held mouse button and key.
func (r *DeviceDesktopRelay) Halt(reason string) {
	r.mu.Lock()
	r.enabled = false
	r.haltedReason = sanitizeActivityText(reason)
	driver := r.driver
	unsub := r.unsubStop
	r.unsubStop = nil
	r.mu.Unlock()

	if unsub != nil {
		unsub()
	}
	if driver != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = driver.ReleaseAllInputs(ctx)
		cancel()
	}
}

// Disconnect immediately halts input forwarding on network/transport disconnect and releases all inputs.
func (r *DeviceDesktopRelay) Disconnect(reason string) {
	r.mu.Lock()
	r.disconnected = true
	r.mu.Unlock()
	r.Halt(reason)
}

// Close detaches subscriptions, disables forwarding, and releases all inputs.
func (r *DeviceDesktopRelay) Close() {
	r.Halt("device desktop relay closed")
}

// DeliveredCount returns the count of input events forwarded to the local driver.
func (r *DeviceDesktopRelay) DeliveredCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.delivered
}

// ExecuteBatch validates target/generation binding, owner controls, connection state,
// and handback triggers before every single input event, stopping immediately on disconnect.
func (r *DeviceDesktopRelay) ExecuteBatch(ctx context.Context, batch DeviceDesktopBatch) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if batch.Stop {
		r.Halt(batch.StopReason)
		return 0, ErrOwnerStopped
	}
	if len(batch.Events) > deviceRemoteMaxEvents {
		r.Halt("remote desktop event batch exceeded limit")
		return 0, fmt.Errorf("%w: batch exceeds %d events", ErrDesktopInputBlocked, deviceRemoteMaxEvents)
	}

	r.mu.Lock()
	enabled := r.enabled
	disconnected := r.disconnected
	connID := r.connectionID
	acctID := r.accountID
	targetID := r.targetID
	gen := r.generation
	driver := r.driver
	gate := r.gate
	r.mu.Unlock()

	if disconnected {
		return 0, ErrDesktopDisconnected
	}
	if !enabled {
		return 0, ErrOwnerControlsUnauthorized
	}
	if batch.ConnectionID != connID || batch.AccountID != acctID || batch.TargetID != targetID || batch.Generation != gen {
		r.Halt("remote desktop target or generation mismatch")
		return 0, ErrTargetReplaced
	}

	sent := 0
	for _, ev := range batch.Events {
		if err := ctx.Err(); err != nil {
			r.Disconnect("context cancelled")
			return sent, err
		}
		if err := validateDesktopInputEvent(ev); err != nil {
			r.Halt("invalid remote input event")
			return sent, err
		}

		r.mu.Lock()
		stillEnabled := r.enabled && !r.disconnected
		r.mu.Unlock()
		if !stillEnabled {
			return sent, ErrDesktopDisconnected
		}
		if gate == nil {
			r.Halt("owner controls missing")
			return sent, ErrOwnerControlsUnauthorized
		}
		if err := gate.CheckTarget(r.now(), targetID); err != nil {
			r.Halt(err.Error())
			return sent, err
		}
		if !driver.Connected() {
			r.Disconnect("local desktop driver disconnected")
			return sent, ErrDesktopDisconnected
		}

		snap, err := driver.Inspect(ctx)
		if err != nil {
			r.Disconnect("desktop inspect failed")
			return sent, ErrDesktopDisconnected
		}
		if snap.TargetID != "" && snap.TargetID != targetID {
			r.Halt("desktop target drifted")
			return sent, ErrTargetSwitchBlocked
		}
		if hb, needHB := detectDesktopHandback(snap); needHB {
			r.Halt("handback required: " + string(hb))
			return sent, fmt.Errorf("%w: %s", ErrHandbackRequired, hb)
		}

		if err := driver.SendInput(ctx, ev); err != nil {
			r.Disconnect("driver input send failed")
			if errors.Is(err, ErrDesktopDisconnected) {
				return sent, ErrDesktopDisconnected
			}
			return sent, err
		}
		sent++
		r.mu.Lock()
		r.delivered++
		r.mu.Unlock()
	}
	return sent, nil
}

// PollAndExecuteOnce performs one authenticated outbound poll to /api/device/desktop/poll.
// Any disconnect, redirect, auth rejection, or conflict immediately halts and releases all inputs.
func (r *DeviceDesktopRelay) PollAndExecuteOnce(ctx context.Context) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	r.mu.Lock()
	enabled := r.enabled
	disconnected := r.disconnected
	targetID := r.targetID
	gate := r.gate
	r.mu.Unlock()

	if disconnected {
		return 0, ErrDesktopDisconnected
	}
	if !enabled || gate == nil {
		return 0, ErrOwnerControlsUnauthorized
	}
	if err := gate.CheckTarget(r.now(), targetID); err != nil {
		r.Halt(err.Error())
		return 0, err
	}

	reqCtx, cancel := context.WithTimeout(ctx, r.pollTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, r.baseURL+"/api/device/desktop/poll", nil)
	if err != nil {
		return 0, errors.New("failed to construct desktop poll request")
	}
	req.Header.Set("Authorization", "Bearer "+r.token)
	req.Header.Set("Accept", "application/json")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		r.Disconnect("desktop poll transport disconnected")
		return 0, deviceSanitizeTransportError("desktop poll", err, r.token)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNoContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, deviceMaxDrainBytes))
		return 0, nil
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, deviceMaxDrainBytes))
		r.Disconnect("redirect blocked")
		return 0, errDeviceRedirectBlocked
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, deviceMaxDrainBytes))
		r.Halt("server rejected device desktop authorization")
		return 0, errDeviceUnauthorized
	}
	if resp.StatusCode == http.StatusConflict {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, deviceMaxDrainBytes))
		r.Halt("session revoked or superseded by server")
		return 0, ErrSessionRevoked
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, deviceMaxDrainBytes))
		r.Disconnect("unexpected desktop poll status")
		return 0, fmt.Errorf("unexpected desktop poll status %s", deviceFormatHTTPStatus(resp.StatusCode))
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, deviceRemoteMaxBatchBytes+1))
	if err != nil {
		r.Disconnect("desktop poll read failed")
		return 0, deviceSanitizeTransportError("desktop poll read", err, r.token)
	}
	if len(raw) > deviceRemoteMaxBatchBytes {
		r.Halt("desktop batch exceeded size limit")
		return 0, errors.New("desktop batch exceeded size limit")
	}

	var batch DeviceDesktopBatch
	if err := json.Unmarshal(raw, &batch); err != nil {
		r.Halt("invalid desktop batch JSON")
		return 0, errors.New("invalid desktop batch JSON")
	}
	return r.ExecuteBatch(ctx, batch)
}

// ---------------------------------------------------------------------------
// Device Local Ambient Context Reporter & Bounded Server Batch Receiver (T020)
// ---------------------------------------------------------------------------

// DeviceAmbientReporterConfig configures local on-device ambient minimization and reporting.
// Collection starts completely disabled; no real host OS telemetry is gathered automatically.
type DeviceAmbientReporterConfig struct {
	ServerURL   string
	Token       string
	Collector   *AmbientCollector
	HTTPClient  *http.Client
	PostTimeout time.Duration
}

// DeviceAmbientReporter minimizes ambient observations strictly locally on the paired device
// via AmbientCollector and uploads only bounded, revoked-checked aggregate batches.
type DeviceAmbientReporter struct {
	baseURL     string
	token       string
	collector   *AmbientCollector
	httpClient  *http.Client
	postTimeout time.Duration
}

// NewDeviceAmbientReporter constructs a fail-closed on-device ambient reporter.
func NewDeviceAmbientReporter(cfg DeviceAmbientReporterConfig) (*DeviceAmbientReporter, error) {
	if err := deviceValidateToken(cfg.Token); err != nil {
		return nil, err
	}
	baseURL, err := deviceValidateServerURL(cfg.ServerURL)
	if err != nil {
		return nil, err
	}
	if cfg.Collector == nil {
		return nil, errors.New("ambient collector is required")
	}
	postTimeout := cfg.PostTimeout
	if postTimeout <= 0 {
		postTimeout = deviceDefaultPostTimeout
	}
	return &DeviceAmbientReporter{
		baseURL:     baseURL,
		token:       cfg.Token,
		collector:   cfg.Collector,
		httpClient:  deviceBuildHTTPClient(cfg.HTTPClient, postTimeout),
		postTimeout: postTimeout,
	}, nil
}

// Observe submits one local observation to on-device minimization. Raw observations never leave the device.
func (r *DeviceAmbientReporter) Observe(ev AmbientRawEvent) error {
	return r.collector.Ingest(ev)
}

// Disable immediately turns off local collection so zero new events are recorded or sent.
func (r *DeviceAmbientReporter) Disable(reason string) {
	r.collector.DisableAll(reason)
}

// RevokeSource disables one source and purges all unsent local buckets for that source.
func (r *DeviceAmbientReporter) RevokeSource(source AmbientSource, reason string) error {
	return r.collector.RevokeSource(source, reason)
}

// FlushAndPost flushes locally minimized aggregate buckets and posts them to /api/device/ambient.
// If collection is disabled or zero buckets are pending, no network request is sent.
func (r *DeviceAmbientReporter) FlushAndPost(ctx context.Context) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	batch, err := r.collector.FlushBatch()
	if err != nil {
		return 0, err
	}
	if len(batch.Buckets) == 0 {
		return 0, nil
	}

	payload, err := json.Marshal(batch)
	if err != nil {
		return 0, errors.New("failed to encode minimized ambient batch")
	}
	if len(payload) > ambientMaxBatchBytes {
		return 0, errors.New("minimized ambient batch exceeded size limit")
	}
	if deviceHasSecretContent(payload, r.token) {
		return 0, ErrAmbientForbiddenCollection
	}

	reqCtx, cancel := context.WithTimeout(ctx, r.postTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, r.baseURL+"/api/device/ambient", bytes.NewReader(payload))
	if err != nil {
		return 0, errors.New("failed to construct ambient post request")
	}
	req.Header.Set("Authorization", "Bearer "+r.token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return 0, deviceSanitizeTransportError("ambient post", err, r.token)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, deviceMaxDrainBytes))

	if revHeader := strings.TrimSpace(resp.Header.Get("X-Continuant-Ambient-Revoke")); revHeader != "" {
		if revHeader == "all" {
			r.collector.DisableAll("revoked by server")
		} else {
			_ = r.collector.RevokeSource(AmbientSource(revHeader), "revoked by server")
		}
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return len(batch.Buckets), nil
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return 0, errDeviceRedirectBlocked
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		r.collector.DisableAll("server rejected device ambient auth")
		return 0, errDeviceUnauthorized
	}
	if resp.StatusCode == http.StatusConflict {
		r.collector.DisableAll("ambient collection revoked on server")
		return 0, ErrAmbientDisabled
	}
	return 0, fmt.Errorf("unexpected ambient post status %s", deviceFormatHTTPStatus(resp.StatusCode))
}

// AmbientBatchReceiver validates and retains bounded locally minimized batches uploaded
// by paired devices to /api/device/ambient (mounted behind device Bearer auth in server.go).
type AmbientBatchReceiver struct {
	mu        sync.Mutex
	gate      OwnerControlGate
	collector *AmbientCollector
	enabled   bool
	revoked   map[AmbientSource]bool
	batches   []AmbientBatch
}

// NewAmbientBatchReceiver creates a fail-closed server-side receiver for minimized device ambient batches.
func NewAmbientBatchReceiver(gate OwnerControlGate) *AmbientBatchReceiver {
	return &AmbientBatchReceiver{
		gate:    gate,
		enabled: false,
		revoked: make(map[AmbientSource]bool),
	}
}

// SetCollector attaches an AmbientCollector so received device batches enforce the owner's
// per-source opt-ins, monotonic revocation versions, and distinct sensitive permissions.
func (r *AmbientBatchReceiver) SetCollector(c *AmbientCollector) {
	r.mu.Lock()
	r.collector = c
	r.mu.Unlock()
}

// AllowSource clears a prior per-source revocation when the owner explicitly re-opts in.
func (r *AmbientBatchReceiver) AllowSource(source AmbientSource) {
	r.mu.Lock()
	delete(r.revoked, source)
	r.mu.Unlock()
}

// SetEnabled enables or disables accepting minimized ambient batches on the server.
func (r *AmbientBatchReceiver) SetEnabled(enabled bool) error {
	if enabled {
		if r.gate == nil {
			return ErrOwnerControlsUnauthorized
		}
		if err := r.gate.Check(time.Time{}); err != nil {
			return err
		}
	}
	r.mu.Lock()
	r.enabled = enabled
	r.mu.Unlock()
	return nil
}

// RevokeSource revokes acceptance of a source and purges previously stored buckets for it.
func (r *AmbientBatchReceiver) RevokeSource(source AmbientSource) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.revoked[source] = true
	for i := range r.batches {
		srcBuckets := r.batches[i].Buckets
		kept := make([]AmbientAggregateBucket, 0, len(srcBuckets))
		for _, b := range srcBuckets {
			if b.Source != source {
				kept = append(kept, cloneAmbientBucket(b))
			}
		}
		r.batches[i].Buckets = kept
	}
}

// Batches returns a deep copy of accepted minimized batches.
func (r *AmbientBatchReceiver) Batches() []AmbientBatch {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]AmbientBatch, len(r.batches))
	for i, batch := range r.batches {
		out[i] = cloneAmbientBatch(batch)
	}
	return out
}

// Handler serves POST /api/device/ambient behind device Bearer auth in server.go.
func (r *AmbientBatchReceiver) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")

		if req.URL.Path != "/api/device/ambient" {
			ambientWriteJSONError(w, http.StatusNotFound, "not found")
			return
		}
		if req.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			ambientWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		r.mu.Lock()
		enabled := r.enabled
		gate := r.gate
		collector := r.collector
		r.mu.Unlock()
		if !enabled || gate == nil || gate.Check(time.Time{}) != nil {
			w.Header().Set("X-Continuant-Ambient-Revoke", "all")
			ambientWriteJSONError(w, http.StatusConflict, "ambient collection disabled or unauthorized")
			return
		}

		var batch AmbientBatch
		if err := ambientDecodeJSONBody(w, req, ambientMaxBatchBytes, &batch); err != nil {
			ambientWriteDecodeError(w, err)
			return
		}
		raw, _ := json.Marshal(batch)
		if deviceHasSecretContent(raw, "") || desktopSecretTextRe.Match(raw) {
			ambientWriteJSONError(w, http.StatusBadRequest, "secret content is not allowed")
			return
		}

		var perms map[AmbientSensitivePermission]bool
		var srcStatus map[AmbientSource]AmbientSourceStatus
		if collector != nil {
			perms = collector.SensitivePermissions()
			_, statuses, _ := collector.Status()
			srcStatus = make(map[AmbientSource]AmbientSourceStatus, len(statuses))
			for _, st := range statuses {
				srcStatus[st.Source] = st
			}
			for _, b := range batch.Buckets {
				if err := validateReceivedAmbientBucket(b, perms); err != nil {
					ambientWriteError(w, err)
					return
				}
			}
		}

		r.mu.Lock()
		filtered := make([]AmbientAggregateBucket, 0, len(batch.Buckets))
		var revokedSource AmbientSource
		for _, b := range batch.Buckets {
			if !ambientValidSource(b.Source) {
				continue
			}
			if r.revoked[b.Source] {
				revokedSource = b.Source
				continue
			}
			if srcStatus != nil {
				st, ok := srcStatus[b.Source]
				if !ok || !st.Enabled || (b.SourceVersion > 0 && b.SourceVersion < st.Version) {
					revokedSource = b.Source
					continue
				}
			}
			filtered = append(filtered, cloneAmbientBucket(b))
		}
		batch.Buckets = filtered
		if len(r.batches) >= deviceRemoteMaxStoredBatches {
			copy(r.batches, r.batches[1:])
			r.batches[len(r.batches)-1] = batch
		} else {
			r.batches = append(r.batches, batch)
		}
		r.mu.Unlock()

		if revokedSource != "" {
			w.Header().Set("X-Continuant-Ambient-Revoke", string(revokedSource))
		}
		ambientWriteJSON(w, http.StatusOK, map[string]any{"ok": true, "accepted": len(filtered)})
	})
}

func validateReceivedAmbientBucket(b AmbientAggregateBucket, perms map[AmbientSensitivePermission]bool) error {
	for _, perm := range b.allSensitiveClasses() {
		if !ambientValidSensitivePermission(perm) || !perms[perm] {
			return fmt.Errorf("%w: %s", ErrAmbientPermissionRequired, perm)
		}
	}
	probe := AmbientRawEvent{
		Source:      b.Source,
		AppName:     b.App,
		WindowTitle: b.WindowSummary,
		ProjectPath: b.Project,
	}
	if ambientContainsSecretOrVault(probe) {
		return ErrAmbientForbiddenCollection
	}
	if ambientIsSensitiveLocation(probe) && !perms[AmbientPermSensitiveLocations] {
		return fmt.Errorf("%w: %s", ErrAmbientPermissionRequired, AmbientPermSensitiveLocations)
	}
	if ambientIsHealthData(probe) && !perms[AmbientPermHealthData] {
		return fmt.Errorf("%w: %s", ErrAmbientPermissionRequired, AmbientPermHealthData)
	}
	if ambientIsFinancialData(probe) && !perms[AmbientPermFinancialData] {
		return fmt.Errorf("%w: %s", ErrAmbientPermissionRequired, AmbientPermFinancialData)
	}
	if b.Source == AmbientSourceActiveWindow && (b.App == "browser" || ambientIsBrowserApp(b.App)) && !perms[AmbientPermBrowserTitles] {
		return fmt.Errorf("%w: %s", ErrAmbientPermissionRequired, AmbientPermBrowserTitles)
	}
	return nil
}
