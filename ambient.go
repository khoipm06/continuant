package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/khoipm06/continuant/policy"
)

const (
	ambientDefaultBucketDuration = 15 * time.Minute
	ambientMaxBuckets            = 256
	ambientMaxBatchBytes         = 16 * 1024
	ambientMaxLabelBytes         = 64
	ambientMaxWindowSummaryBytes = 80
)

var (
	ErrAmbientDisabled            = errors.New("ambient context collection is disabled")
	ErrAmbientSourceDisabled      = errors.New("ambient source is not opted in")
	ErrAmbientPermissionRequired  = errors.New("distinct sensitive permission required")
	ErrAmbientForbiddenCollection = errors.New("forbidden ambient collection type (no keylogging, screenshots, implicit tabs, or credentials)")
	ErrIntegrationUnavailable     = errors.New("optional integration is unverified or disabled")
)

// AmbientSource identifies one independently opt-in core ambient context source (FR-9).
type AmbientSource string

const (
	AmbientSourceApp             AmbientSource = "app"
	AmbientSourceActiveWindow    AmbientSource = "active_window"
	AmbientSourceProject         AmbientSource = "project"
	AmbientSourceDocumentChanges AmbientSource = "document_changes"
	AmbientSourceUsageDurations  AmbientSource = "usage_durations"
)

// AmbientSensitivePermission identifies a distinct opt-in permission required before
// sensitive ambient classes may appear in minimized context (SC-9).
type AmbientSensitivePermission string

const (
	AmbientPermBrowserTitles      AmbientSensitivePermission = "browser_titles"
	AmbientPermSensitiveLocations AmbientSensitivePermission = "sensitive_locations"
	AmbientPermHealthData         AmbientSensitivePermission = "health_data"
	AmbientPermFinancialData      AmbientSensitivePermission = "financial_data"
)

// AmbientEventKind distinguishes allowed local signals from strictly forbidden captures.
type AmbientEventKind string

const (
	AmbientKindSignal      AmbientEventKind = ""
	AmbientKindKeylog      AmbientEventKind = "keylog"
	AmbientKindKeystroke   AmbientEventKind = "keystroke"
	AmbientKindScreenshot  AmbientEventKind = "screenshot"
	AmbientKindScreenFrame AmbientEventKind = "screen_capture"
	AmbientKindImplicitTab AmbientEventKind = "implicit_tab"
	AmbientKindTabScrape   AmbientEventKind = "tab_scrape"
	AmbientKindHistory     AmbientEventKind = "browser_history"
	AmbientKindCredential  AmbientEventKind = "credential"
)

// FutureIntegrationKind identifies the separate future life/work connections listed in FR-9.
type FutureIntegrationKind string

const (
	IntegrationMusic        FutureIntegrationKind = "music"
	IntegrationMaps         FutureIntegrationKind = "maps"
	IntegrationSmartHome    FutureIntegrationKind = "smart_home"
	IntegrationWearables    FutureIntegrationKind = "wearables"
	IntegrationSpending     FutureIntegrationKind = "spending"
	IntegrationDevTools     FutureIntegrationKind = "dev_tools"
	IntegrationNAS          FutureIntegrationKind = "nas"
	IntegrationCloudStorage FutureIntegrationKind = "cloud_storage"
)

// AmbientRawEvent is a strictly local, pre-minimization observation supplied by a caller
// or synthetic test fixture. Raw events are never stored verbatim or exported off-device.
type AmbientRawEvent struct {
	Timestamp      time.Time        `json:"timestamp"`
	Source         AmbientSource    `json:"source"`
	Kind           AmbientEventKind `json:"kind,omitempty"`
	PrivateSession bool             `json:"private_session,omitempty"`

	AppName        string   `json:"app_name,omitempty"`
	IsBrowser      bool     `json:"is_browser,omitempty"`
	WindowTitle    string   `json:"window_title,omitempty"`
	BrowserTitle   string   `json:"browser_title,omitempty"`
	URL            string   `json:"url,omitempty"`
	ProjectPath    string   `json:"project_path,omitempty"`
	DocumentPath   string   `json:"document_path,omitempty"`
	DocumentBody   string   `json:"document_body,omitempty"` // Always stripped; never stored or exported!
	DurationSec    int64    `json:"duration_sec,omitempty"`
	LocationLabel  string   `json:"location_label,omitempty"`
	Latitude       *float64 `json:"latitude,omitempty"`
	Longitude      *float64 `json:"longitude,omitempty"`
	HealthMetric   string   `json:"health_metric,omitempty"`
	FinancialLabel string   `json:"financial_label,omitempty"`
}

// AmbientAggregateBucket is a locally minimized, time-bucketed summary safe for bounded export.
type AmbientAggregateBucket struct {
	WindowStart      time.Time                    `json:"window_start"`
	WindowEnd        time.Time                    `json:"window_end"`
	Source           AmbientSource                `json:"source"`
	SourceVersion    uint64                       `json:"source_version"`
	App              string                       `json:"app,omitempty"`
	WindowSummary    string                       `json:"window_summary,omitempty"`
	Project          string                       `json:"project,omitempty"`
	FileExtensions   map[string]int               `json:"file_extensions,omitempty"`
	EventCount       int                          `json:"event_count"`
	DurationSec      int64                        `json:"duration_sec,omitempty"`
	SensitiveClass   AmbientSensitivePermission   `json:"sensitive_class,omitempty"`
	SensitiveClasses []AmbientSensitivePermission `json:"sensitive_classes,omitempty"`
}

func (b AmbientAggregateBucket) allSensitiveClasses() []AmbientSensitivePermission {
	var out []AmbientSensitivePermission
	if b.SensitiveClass != "" {
		out = append(out, b.SensitiveClass)
	}
	for _, perm := range b.SensitiveClasses {
		if perm != "" && !slices.Contains(out, perm) {
			out = append(out, perm)
		}
	}
	slices.Sort(out)
	return out
}

func (b AmbientAggregateBucket) hasSensitiveClass(perm AmbientSensitivePermission) bool {
	if perm == "" {
		return false
	}
	if b.SensitiveClass == perm {
		return true
	}
	return slices.Contains(b.SensitiveClasses, perm)
}

func joinSensitiveClasses(classes []AmbientSensitivePermission) string {
	if len(classes) == 0 {
		return ""
	}
	parts := make([]string, len(classes))
	for i, c := range classes {
		parts[i] = string(c)
	}
	return strings.Join(parts, ",")
}

func cloneAmbientBucket(b AmbientAggregateBucket) AmbientAggregateBucket {
	cp := b
	if b.FileExtensions != nil {
		cp.FileExtensions = make(map[string]int, len(b.FileExtensions))
		for k, v := range b.FileExtensions {
			cp.FileExtensions[k] = v
		}
	}
	if b.SensitiveClasses != nil {
		cp.SensitiveClasses = slices.Clone(b.SensitiveClasses)
	}
	return cp
}

func cloneAmbientBatch(batch AmbientBatch) AmbientBatch {
	cp := batch
	if batch.Buckets != nil {
		cp.Buckets = make([]AmbientAggregateBucket, len(batch.Buckets))
		for i, b := range batch.Buckets {
			cp.Buckets[i] = cloneAmbientBucket(b)
		}
	}
	return cp
}

// AmbientBatch is a bounded, locally minimized batch ready for optional upload or inspection.
type AmbientBatch struct {
	DeviceID    string                   `json:"device_id,omitempty"`
	GeneratedAt time.Time                `json:"generated_at"`
	Buckets     []AmbientAggregateBucket `json:"buckets"`
}

// AmbientSourceStatus reports per-source opt-in and monotonic revocation version.
type AmbientSourceStatus struct {
	Source  AmbientSource `json:"source"`
	Enabled bool          `json:"enabled"`
	Version uint64        `json:"version"`
}

// FutureIntegrationStatus tracks verification, advertisement, and opt-in state for FR-9 connectors.
type FutureIntegrationStatus struct {
	Kind               FutureIntegrationKind      `json:"kind"`
	RequiredPermission AmbientSensitivePermission `json:"required_permission,omitempty"`
	Verified           bool                       `json:"verified"`
	Advertised         bool                       `json:"advertised"`
	Enabled            bool                       `json:"enabled"`
	ConnectionID       string                     `json:"connection_id,omitempty"`
	AccountID          string                     `json:"account_id,omitempty"`
	Generation         uint64                     `json:"generation,omitempty"`
}

// AmbientConfig configures an AmbientCollector. All collection starts disabled by default.
type AmbientConfig struct {
	DeviceID       string
	BucketDuration time.Duration
	Policy         *policy.Store
	ControlGate    OwnerControlGate
	Now            func() time.Time
}

type ambientSourceState struct {
	enabled bool
	version uint64
}

type ambientBucketKey struct {
	windowStartUnix  int64
	source           AmbientSource
	app              string
	windowSummary    string
	project          string
	sensitiveClasses string
}

// AmbientCollector enforces fail-closed owner authorization, per-source opt-in,
// local minimization, sensitive-data exclusion, and immediate revocation/purging.
type AmbientCollector struct {
	mu             sync.Mutex
	deviceID       string
	bucketDuration time.Duration
	actions        *policy.Store
	gate           OwnerControlGate
	now            func() time.Time
	unsubStop      func()

	enabled      bool
	sources      map[AmbientSource]*ambientSourceState
	sensitive    map[AmbientSensitivePermission]bool
	integrations map[FutureIntegrationKind]*FutureIntegrationStatus
	buckets      map[ambientBucketKey]*AmbientAggregateBucket
	droppedCount int
}

// NewAmbientCollector creates a fail-closed, all-disabled local ambient context collector.
func NewAmbientCollector(cfg AmbientConfig) *AmbientCollector {
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	bucketDur := cfg.BucketDuration
	if bucketDur <= 0 {
		bucketDur = ambientDefaultBucketDuration
	}
	c := &AmbientCollector{
		deviceID:       strings.TrimSpace(cfg.DeviceID),
		bucketDuration: bucketDur,
		actions:        cfg.Policy,
		gate:           cfg.ControlGate,
		now:            nowFn,
		enabled:        false,
		sources: map[AmbientSource]*ambientSourceState{
			AmbientSourceApp:             {enabled: false, version: 1},
			AmbientSourceActiveWindow:    {enabled: false, version: 1},
			AmbientSourceProject:         {enabled: false, version: 1},
			AmbientSourceDocumentChanges: {enabled: false, version: 1},
			AmbientSourceUsageDurations:  {enabled: false, version: 1},
		},
		sensitive: map[AmbientSensitivePermission]bool{
			AmbientPermBrowserTitles:      false,
			AmbientPermSensitiveLocations: false,
			AmbientPermHealthData:         false,
			AmbientPermFinancialData:      false,
		},
		integrations: defaultFutureIntegrations(),
		buckets:      make(map[ambientBucketKey]*AmbientAggregateBucket),
	}
	if cfg.Policy != nil {
		for src, st := range c.sources {
			if v := cfg.Policy.SourceVersion("ambient:" + string(src)); v > st.version {
				st.version = v
			}
		}
	}
	if cfg.ControlGate != nil {
		c.unsubStop = cfg.ControlGate.SubscribeStop(func(reason string) {
			c.DisableAll("owner stop/control loss: " + reason)
		})
	}
	return c
}

// Close detaches stop subscriptions and disables further collection.
func (c *AmbientCollector) Close() {
	c.mu.Lock()
	unsub := c.unsubStop
	c.unsubStop = nil
	c.enabled = false
	c.mu.Unlock()
	if unsub != nil {
		unsub()
	}
}

func defaultFutureIntegrations() map[FutureIntegrationKind]*FutureIntegrationStatus {
	return map[FutureIntegrationKind]*FutureIntegrationStatus{
		IntegrationMusic:        {Kind: IntegrationMusic},
		IntegrationMaps:         {Kind: IntegrationMaps, RequiredPermission: AmbientPermSensitiveLocations},
		IntegrationSmartHome:    {Kind: IntegrationSmartHome},
		IntegrationWearables:    {Kind: IntegrationWearables, RequiredPermission: AmbientPermHealthData},
		IntegrationSpending:     {Kind: IntegrationSpending, RequiredPermission: AmbientPermFinancialData},
		IntegrationDevTools:     {Kind: IntegrationDevTools},
		IntegrationNAS:          {Kind: IntegrationNAS},
		IntegrationCloudStorage: {Kind: IntegrationCloudStorage},
	}
}

// SetEnabled enables or disables global ambient collection.
// Enabling fails closed unless OwnerControlGate is authorized.
func (c *AmbientCollector) SetEnabled(enabled bool) error {
	if enabled {
		if c.gate == nil {
			return ErrOwnerControlsUnauthorized
		}
		if err := c.gate.Check(c.now()); err != nil {
			return err
		}
	}
	c.mu.Lock()
	c.enabled = enabled
	c.mu.Unlock()
	if c.gate != nil {
		state := "disabled"
		if enabled {
			state = "enabled"
		}
		c.gate.RecordActivity(ActivityEvent{
			Subsystem: "ambient",
			Operation: "set_collection",
			State:     state,
		})
	}
	return nil
}

// DisableAll immediately disables ambient collection so zero new events are recorded.
func (c *AmbientCollector) DisableAll(reason string) {
	c.mu.Lock()
	c.enabled = false
	c.mu.Unlock()
	if c.gate != nil {
		c.gate.RecordActivity(ActivityEvent{
			Subsystem: "ambient",
			Operation: "disable_all",
			State:     "disabled",
			Detail:    reason,
		})
	}
}

// SetSourceOptIn toggles one individual ambient source. Enabling requires authorized owner controls.
// Disabling immediately revokes and purges buffered local aggregates for that source.
func (c *AmbientCollector) SetSourceOptIn(source AmbientSource, enabled bool) error {
	if !ambientValidSource(source) {
		return fmt.Errorf("unknown ambient source %q", source)
	}
	if !enabled {
		return c.RevokeSource(source, "source disabled by owner")
	}
	if c.gate == nil {
		return ErrOwnerControlsUnauthorized
	}
	if err := c.gate.Check(c.now()); err != nil {
		return err
	}
	c.mu.Lock()
	st := c.sources[source]
	st.enabled = true
	ver := st.version
	c.mu.Unlock()
	if c.actions != nil {
		_ = c.actions.SetSourceVersion("ambient:"+string(source), ver)
	}
	c.gate.RecordActivity(ActivityEvent{
		Subsystem: "ambient",
		Target:    string(source),
		Operation: "opt_in_source",
		State:     "enabled",
	})
	return nil
}

// RevokeSource disables one source, advances its version, tombstones it in policy.Store
// if configured, and purges all locally buffered aggregates for that source.
func (c *AmbientCollector) RevokeSource(source AmbientSource, reason string) error {
	if !ambientValidSource(source) {
		return fmt.Errorf("unknown ambient source %q", source)
	}
	c.mu.Lock()
	st := c.sources[source]
	st.enabled = false
	st.version++
	purged := 0
	for k := range c.buckets {
		if k.source == source {
			delete(c.buckets, k)
			purged++
		}
	}
	c.mu.Unlock()
	if c.actions != nil {
		_ = c.actions.ForgetOwner("ambient:" + string(source))
	}
	if c.gate != nil {
		c.gate.RecordActivity(ActivityEvent{
			Subsystem:     "ambient",
			Target:        string(source),
			Operation:     "revoke_source",
			State:         "revoked",
			Detail:        fmt.Sprintf("%s (purged %d buckets)", sanitizeActivityText(reason), purged),
			StoppedTarget: string(source),
		})
	}
	return nil
}

// SetSensitivePermission explicitly grants or revokes a distinct sensitive permission.
func (c *AmbientCollector) SetSensitivePermission(perm AmbientSensitivePermission, enabled bool) error {
	if !ambientValidSensitivePermission(perm) {
		return fmt.Errorf("unknown sensitive permission %q", perm)
	}
	if !enabled {
		return c.RevokeSensitivePermission(perm, "sensitive permission revoked")
	}
	if c.gate == nil {
		return ErrOwnerControlsUnauthorized
	}
	if err := c.gate.Check(c.now()); err != nil {
		return err
	}
	c.mu.Lock()
	c.sensitive[perm] = true
	c.mu.Unlock()
	c.gate.RecordActivity(ActivityEvent{
		Subsystem: "ambient",
		Target:    string(perm),
		Operation: "grant_sensitive_permission",
		State:     "enabled",
	})
	return nil
}

// RevokeSensitivePermission immediately revokes a distinct sensitive permission,
// disables dependent future integrations, and purges any aggregates tagged with it.
func (c *AmbientCollector) RevokeSensitivePermission(perm AmbientSensitivePermission, reason string) error {
	if !ambientValidSensitivePermission(perm) {
		return fmt.Errorf("unknown sensitive permission %q", perm)
	}
	c.mu.Lock()
	c.sensitive[perm] = false
	for _, integ := range c.integrations {
		if integ.RequiredPermission == perm {
			integ.Enabled = false
		}
	}
	for k, b := range c.buckets {
		if b.hasSensitiveClass(perm) {
			delete(c.buckets, k)
		}
	}
	c.mu.Unlock()
	if c.actions != nil {
		_ = c.actions.ForgetOwner("ambient_perm:" + string(perm))
	}
	if c.gate != nil {
		c.gate.RecordActivity(ActivityEvent{
			Subsystem:     "ambient",
			Target:        string(perm),
			Operation:     "revoke_sensitive_permission",
			State:         "revoked",
			Detail:        reason,
			StoppedTarget: string(perm),
		})
	}
	return nil
}

// MarkIntegrationVerified marks a future connection as verified so it may be advertised,
// while still keeping it disabled by default until explicitly enabled.
func (c *AmbientCollector) MarkIntegrationVerified(kind FutureIntegrationKind) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	integ, ok := c.integrations[kind]
	if !ok {
		return fmt.Errorf("unknown integration %q", kind)
	}
	integ.Verified = true
	integ.Advertised = true
	return nil
}

// AdvertisedIntegrations returns only verified future connections (empty by default).
func (c *AmbientCollector) AdvertisedIntegrations() []FutureIntegrationStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []FutureIntegrationStatus
	for _, integ := range c.integrations {
		if integ.Verified && integ.Advertised {
			out = append(out, *integ)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}

// EnableIntegration enables one verified future connection behind owner controls and
// any distinct sensitive permission required by that connector.
func (c *AmbientCollector) EnableIntegration(kind FutureIntegrationKind, connectionID, accountID string, generation uint64) error {
	if c.gate == nil {
		return ErrOwnerControlsUnauthorized
	}
	if err := c.gate.Check(c.now()); err != nil {
		return err
	}
	connectionID = strings.TrimSpace(connectionID)
	accountID = strings.TrimSpace(accountID)
	if connectionID == "" || accountID == "" || generation == 0 {
		return errors.New("connection_id, account_id, and positive generation are required")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	integ, ok := c.integrations[kind]
	if !ok {
		return fmt.Errorf("unknown integration %q", kind)
	}
	if !integ.Verified {
		return fmt.Errorf("%w: %s is unverified", ErrIntegrationUnavailable, kind)
	}
	if integ.RequiredPermission != "" && !c.sensitive[integ.RequiredPermission] {
		return fmt.Errorf("%w: %s requires %s", ErrAmbientPermissionRequired, kind, integ.RequiredPermission)
	}
	integ.Enabled = true
	integ.ConnectionID = connectionID
	integ.AccountID = accountID
	integ.Generation = generation
	return nil
}

// RevokeIntegration immediately disables one future connection and advances its generation.
func (c *AmbientCollector) RevokeIntegration(kind FutureIntegrationKind) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	integ, ok := c.integrations[kind]
	if !ok {
		return fmt.Errorf("unknown integration %q", kind)
	}
	integ.Enabled = false
	integ.Generation++
	return nil
}

// Ingest validates, enforces opt-in and sensitive exclusions, locally minimizes, and
// aggregates one raw local event into a time bucket. Raw text/paths/secrets never persist.
func (c *AmbientCollector) Ingest(ev AmbientRawEvent) error {
	// 1. Always forbid keylogging, continuous screenshots, implicit tab access, credentials, and private sessions.
	if ambientIsForbiddenKind(ev.Kind) || ev.PrivateSession {
		c.bumpDropped()
		return ErrAmbientForbiddenCollection
	}
	if !ambientValidSource(ev.Source) {
		c.bumpDropped()
		return fmt.Errorf("unknown ambient source %q", ev.Source)
	}

	// 2. Fail closed unless owner controls are authorized and alive.
	if c.gate == nil {
		c.bumpDropped()
		return ErrOwnerControlsUnauthorized
	}
	if err := c.gate.Check(c.now()); err != nil {
		c.bumpDropped()
		return err
	}

	c.mu.Lock()
	if !c.enabled {
		c.droppedCount++
		c.mu.Unlock()
		return ErrAmbientDisabled
	}
	srcState := c.sources[ev.Source]
	if srcState == nil || !srcState.enabled {
		c.droppedCount++
		c.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrAmbientSourceDisabled, ev.Source)
	}
	allowBrowserTitles := c.sensitive[AmbientPermBrowserTitles]
	allowLocations := c.sensitive[AmbientPermSensitiveLocations]
	allowHealth := c.sensitive[AmbientPermHealthData]
	allowFinancial := c.sensitive[AmbientPermFinancialData]
	srcVersion := srcState.version
	c.mu.Unlock()

	// 3. Reject any credential/secret/password-manager content unconditionally.
	if ambientContainsSecretOrVault(ev) {
		c.bumpDropped()
		return ErrAmbientForbiddenCollection
	}

	// 4. Enforce distinct sensitive permissions (SC-9: browser titles, sensitive locations, health, financial).
	var matchedClasses []AmbientSensitivePermission
	addSensitiveClass := func(perm AmbientSensitivePermission) {
		if perm != "" && !slices.Contains(matchedClasses, perm) {
			matchedClasses = append(matchedClasses, perm)
		}
	}

	if ambientIsSensitiveLocation(ev) {
		if !allowLocations {
			c.bumpDropped()
			return fmt.Errorf("%w: %s", ErrAmbientPermissionRequired, AmbientPermSensitiveLocations)
		}
		addSensitiveClass(AmbientPermSensitiveLocations)
	}
	if ambientIsHealthData(ev) {
		if !allowHealth {
			c.bumpDropped()
			return fmt.Errorf("%w: %s", ErrAmbientPermissionRequired, AmbientPermHealthData)
		}
		addSensitiveClass(AmbientPermHealthData)
	}
	if ambientIsFinancialData(ev) {
		if !allowFinancial {
			c.bumpDropped()
			return fmt.Errorf("%w: %s", ErrAmbientPermissionRequired, AmbientPermFinancialData)
		}
		addSensitiveClass(AmbientPermFinancialData)
	}

	isBrowser := ev.IsBrowser || ev.BrowserTitle != "" || strings.TrimSpace(ev.URL) != "" || ambientIsBrowserApp(ev.AppName)

	// 5. Minimize strictly according to the opted-in source.
	ts := ev.Timestamp
	if ts.IsZero() {
		ts = c.now()
	}
	ts = ts.UTC()
	winStart := ts.Truncate(c.bucketDuration)
	winEnd := winStart.Add(c.bucketDuration)

	var appLabel, windowSummary, projectLabel, docExt string
	var durSec int64

	switch ev.Source {
	case AmbientSourceApp:
		appLabel = ambientMinimizeAppName(ev.AppName, isBrowser)
		if appLabel == "" {
			c.bumpDropped()
			return errors.New("app_name is required for app source")
		}

	case AmbientSourceActiveWindow:
		if isBrowser {
			if !allowBrowserTitles {
				// SC-9: browser titles stay absent without distinct permission!
				c.bumpDropped()
				return fmt.Errorf("%w: %s", ErrAmbientPermissionRequired, AmbientPermBrowserTitles)
			}
			addSensitiveClass(AmbientPermBrowserTitles)
			rawTitle := ev.BrowserTitle
			if strings.TrimSpace(rawTitle) == "" {
				rawTitle = ev.WindowTitle
			}
			windowSummary = ambientMinimizeLabel(rawTitle, ambientMaxWindowSummaryBytes)
			appLabel = "browser"
		} else {
			appLabel = ambientMinimizeAppName(ev.AppName, false)
			windowSummary = ambientMinimizeLabel(ev.WindowTitle, ambientMaxWindowSummaryBytes)
		}
		if windowSummary == "" {
			c.bumpDropped()
			return errors.New("minimized window title is empty")
		}

	case AmbientSourceProject:
		projectLabel = ambientMinimizeProjectName(ev.ProjectPath)
		if projectLabel == "" {
			c.bumpDropped()
			return errors.New("project_path is required for project source")
		}

	case AmbientSourceDocumentChanges:
		ext, ok := ambientMinimizeDocExtension(ev.DocumentPath)
		if !ok {
			c.bumpDropped()
			return ErrAmbientForbiddenCollection
		}
		docExt = ext
		projectLabel = ambientMinimizeProjectName(ev.ProjectPath)

	case AmbientSourceUsageDurations:
		if ev.DurationSec <= 0 {
			c.bumpDropped()
			return errors.New("positive duration_sec is required for usage_durations source")
		}
		durSec = ev.DurationSec
		if durSec > int64(c.bucketDuration.Seconds()) {
			durSec = int64(c.bucketDuration.Seconds())
		}
		appLabel = ambientMinimizeAppName(ev.AppName, isBrowser)
		if appLabel == "" {
			appLabel = "other"
		}
	}

	slices.Sort(matchedClasses)
	var primarySensitiveClass AmbientSensitivePermission
	if len(matchedClasses) > 0 {
		primarySensitiveClass = matchedClasses[0]
	}

	// 6. Store only locally minimized bucket aggregate; re-check enabled/source version under lock!
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.enabled || !c.sources[ev.Source].enabled || c.sources[ev.Source].version != srcVersion {
		c.droppedCount++
		return ErrAmbientDisabled
	}
	for _, perm := range matchedClasses {
		if !c.sensitive[perm] {
			c.droppedCount++
			return fmt.Errorf("%w: %s", ErrAmbientPermissionRequired, perm)
		}
	}

	key := ambientBucketKey{
		windowStartUnix:  winStart.Unix(),
		source:           ev.Source,
		app:              appLabel,
		windowSummary:    windowSummary,
		project:          projectLabel,
		sensitiveClasses: joinSensitiveClasses(matchedClasses),
	}
	bucket, ok := c.buckets[key]
	if !ok {
		if len(c.buckets) >= ambientMaxBuckets {
			c.evictOldestBucketLocked()
		}
		bucket = &AmbientAggregateBucket{
			WindowStart:      winStart,
			WindowEnd:        winEnd,
			Source:           ev.Source,
			SourceVersion:    srcVersion,
			App:              appLabel,
			WindowSummary:    windowSummary,
			Project:          projectLabel,
			SensitiveClass:   primarySensitiveClass,
			SensitiveClasses: slices.Clone(matchedClasses),
		}
		c.buckets[key] = bucket
	}
	bucket.EventCount++
	bucket.DurationSec += durSec
	if docExt != "" {
		if bucket.FileExtensions == nil {
			bucket.FileExtensions = make(map[string]int)
		}
		bucket.FileExtensions[docExt]++
	}
	return nil
}

// Snapshot returns a bounded, sorted copy of currently permitted local minimized buckets
// without clearing them. Any revoked source or sensitive class is filtered out.
func (c *AmbientCollector) Snapshot() AmbientBatch {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buildBoundedBatchLocked(false)
}

// FlushBatch returns a bounded, minimized batch and clears the flushed local buckets.
func (c *AmbientCollector) FlushBatch() (AmbientBatch, error) {
	if c.gate == nil {
		return AmbientBatch{}, ErrOwnerControlsUnauthorized
	}
	if err := c.gate.Check(c.now()); err != nil {
		return AmbientBatch{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.enabled {
		return AmbientBatch{}, ErrAmbientDisabled
	}
	return c.buildBoundedBatchLocked(true), nil
}

// Status returns per-source opt-in status and version numbers.
func (c *AmbientCollector) Status() (enabled bool, sources []AmbientSourceStatus, dropped int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sources = make([]AmbientSourceStatus, 0, len(c.sources))
	for src, st := range c.sources {
		sources = append(sources, AmbientSourceStatus{
			Source:  src,
			Enabled: st.enabled,
			Version: st.version,
		})
	}
	sort.Slice(sources, func(i, j int) bool { return sources[i].Source < sources[j].Source })
	return c.enabled, sources, c.droppedCount
}

func (c *AmbientCollector) buildBoundedBatchLocked(clearFlushed bool) AmbientBatch {
	all := make([]AmbientAggregateBucket, 0, len(c.buckets))
	for _, b := range c.buckets {
		st := c.sources[b.Source]
		if st == nil || !st.enabled || st.version != b.SourceVersion {
			continue
		}
		revokedClass := false
		for _, perm := range b.allSensitiveClasses() {
			if !c.sensitive[perm] {
				revokedClass = true
				break
			}
		}
		if revokedClass {
			continue
		}
		all = append(all, cloneAmbientBucket(*b))
	}
	sort.Slice(all, func(i, j int) bool {
		if !all[i].WindowStart.Equal(all[j].WindowStart) {
			return all[i].WindowStart.Before(all[j].WindowStart)
		}
		if all[i].Source != all[j].Source {
			return all[i].Source < all[j].Source
		}
		if all[i].App != all[j].App {
			return all[i].App < all[j].App
		}
		return all[i].Project < all[j].Project
	})

	batch := AmbientBatch{
		DeviceID:    c.deviceID,
		GeneratedAt: c.now().UTC(),
		Buckets:     make([]AmbientAggregateBucket, 0, len(all)),
	}
	for _, item := range all {
		candidate := append(batch.Buckets, item)
		raw, err := json.Marshal(AmbientBatch{
			DeviceID:    batch.DeviceID,
			GeneratedAt: batch.GeneratedAt,
			Buckets:     candidate,
		})
		if err != nil || len(raw) > ambientMaxBatchBytes {
			break
		}
		batch.Buckets = candidate
	}
	if clearFlushed {
		clear(c.buckets)
	}
	return batch
}

func (c *AmbientCollector) evictOldestBucketLocked() {
	var oldestKey ambientBucketKey
	var oldestTime time.Time
	first := true
	for k, b := range c.buckets {
		if first || b.WindowStart.Before(oldestTime) {
			first = false
			oldestKey = k
			oldestTime = b.WindowStart
		}
	}
	if !first {
		delete(c.buckets, oldestKey)
	}
}

func (c *AmbientCollector) bumpDropped() {
	c.mu.Lock()
	c.droppedCount++
	c.mu.Unlock()
}

// ---------------------------------------------------------------------------
// Classification & Local Minimization Helpers (SC-9)
// ---------------------------------------------------------------------------

func ambientValidSource(s AmbientSource) bool {
	switch s {
	case AmbientSourceApp, AmbientSourceActiveWindow, AmbientSourceProject, AmbientSourceDocumentChanges, AmbientSourceUsageDurations:
		return true
	default:
		return false
	}
}

func ambientValidSensitivePermission(p AmbientSensitivePermission) bool {
	switch p {
	case AmbientPermBrowserTitles, AmbientPermSensitiveLocations, AmbientPermHealthData, AmbientPermFinancialData:
		return true
	default:
		return false
	}
}

func ambientIsForbiddenKind(k AmbientEventKind) bool {
	switch AmbientEventKind(strings.ToLower(strings.TrimSpace(string(k)))) {
	case AmbientKindKeylog, AmbientKindKeystroke, AmbientKindScreenshot, AmbientKindScreenFrame,
		AmbientKindImplicitTab, AmbientKindTabScrape, AmbientKindHistory, AmbientKindCredential:
		return true
	default:
		return false
	}
}

var (
	ambientBrowserApps = map[string]struct{}{
		"chrome": {}, "google chrome": {}, "chromium": {}, "chromium-browser": {},
		"firefox": {}, "mozilla firefox": {}, "librewolf": {}, "waterfox": {},
		"safari": {}, "edge": {}, "microsoft edge": {}, "msedge": {},
		"brave": {}, "brave browser": {}, "arc": {}, "vivaldi": {}, "opera": {},
		"zen": {}, "zen browser": {}, "tor": {}, "tor browser": {}, "epiphany": {},
		"falkon": {}, "orion": {}, "webkit": {},
	}

	ambientVaultApps = []string{
		"1password", "bitwarden", "keepass", "keepassxc", "lastpass", "dashlane",
		"keychain", "seahorse", "gnome-keyring", "pass", "vault", "authenticator", "authy",
	}

	ambientLatLonRe   = regexp.MustCompile(`(?i)(?:^|[^0-9])[-+]?(?:[1-8]?\d\.\d{3,}|90\.0+)\s*,\s*[-+]?(?:1[0-7]\d\.\d{3,}|[1-9]?\d\.\d{3,}|180\.0+)`)
	ambientIPv4Re     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ambientBSSIDRe    = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b`)
	ambientAddressRe  = regexp.MustCompile(`(?i)\b\d{1,5}\s+[a-z0-9.\- ]{2,30}\s+(?:street|st\.?|avenue|ave\.?|road|rd\.?|boulevard|blvd\.?|drive|dr\.?|lane|ln\.?|way|court|ct\.?)\b`)
	ambientCurrencyRe = regexp.MustCompile(`(?i)(?:[$€£¥]\s*\d[\d,]*(?:\.\d{2})?|\b(?:usd|eur|gbp|vnd|jpy|btc|eth)\s*\d[\d,]*(?:\.\d+)?)`)
	ambientCardRe     = regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`)
	ambientIBANRe     = regexp.MustCompile(`(?i)\b[a-z]{2}\d{2}[a-z0-9]{10,30}\b`)
	ambientSSNRe      = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	ambientURLStripRe = regexp.MustCompile(`(?i)https?://\S+`)
)

func ambientIsBrowserApp(appName string) bool {
	norm := strings.ToLower(strings.TrimSpace(appName))
	if norm == "" {
		return false
	}
	if _, ok := ambientBrowserApps[norm]; ok {
		return true
	}
	tokens := deviceSplitTokens(norm)
	for _, tok := range tokens {
		switch tok {
		case "chrome", "chromium", "firefox", "safari", "edge", "msedge",
			"brave", "vivaldi", "opera", "librewolf", "waterfox", "epiphany",
			"falkon", "webkit", "orion":
			return true
		}
	}
	return false
}

func ambientCombinedText(ev AmbientRawEvent) string {
	return strings.ToLower(strings.Join([]string{
		ev.AppName, ev.WindowTitle, ev.BrowserTitle, ev.URL,
		ev.ProjectPath, ev.DocumentPath, ev.LocationLabel,
		ev.HealthMetric, ev.FinancialLabel,
	}, " "))
}

func ambientContainsSecretOrVault(ev AmbientRawEvent) bool {
	rawAll := strings.Join([]string{
		ev.AppName, ev.WindowTitle, ev.BrowserTitle, ev.URL,
		ev.ProjectPath, ev.DocumentPath, ev.DocumentBody,
		ev.LocationLabel, ev.HealthMetric, ev.FinancialLabel,
	}, "\n")
	if deviceHasSecretContent([]byte(rawAll), "") || desktopSecretTextRe.MatchString(rawAll) {
		return true
	}
	lowerApp := strings.ToLower(strings.TrimSpace(ev.AppName))
	appTokens := deviceSplitTokens(lowerApp)
	for _, v := range ambientVaultApps {
		if lowerApp == v {
			return true
		}
		if len(v) >= 5 && strings.Contains(lowerApp, v) {
			return true
		}
		for _, tok := range appTokens {
			if tok == v {
				return true
			}
		}
	}
	lowerTitle := strings.ToLower(ev.WindowTitle + " " + ev.BrowserTitle)
	for _, kw := range []string{"incognito", "inprivate", "private browsing", "private window", "password manager", "recovery key", "seed phrase"} {
		if strings.Contains(lowerTitle, kw) {
			return true
		}
	}
	return false
}

func ambientIsSensitiveLocation(ev AmbientRawEvent) bool {
	if ev.Latitude != nil || ev.Longitude != nil || strings.TrimSpace(ev.LocationLabel) != "" {
		return true
	}
	combined := ambientCombinedText(ev)
	if ambientLatLonRe.MatchString(combined) || ambientBSSIDRe.MatchString(combined) || ambientAddressRe.MatchString(combined) || ambientIPv4Re.MatchString(combined) {
		return true
	}
	for _, kw := range []string{
		"google maps", "apple maps", "openstreetmap", "waze", "gps", "geofence",
		"home address", "hospital", "medical clinic", "pharmacy", "therapist",
		"psychiatrist", "courthouse", "police station", "shelter", "wifi ssid", "bssid",
	} {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	return false
}

func ambientIsHealthData(ev AmbientRawEvent) bool {
	if strings.TrimSpace(ev.HealthMetric) != "" {
		return true
	}
	combined := ambientCombinedText(ev)
	for _, kw := range []string{
		"apple health", "google fit", "samsung health", "garmin", "oura", "fitbit",
		"whoop", "mychart", "dexcom", "heart rate", "bpm", "spo2", "blood pressure",
		"blood glucose", "insulin", "prescription", "diagnosis", "medication",
		"medical record", "lab result", "sleep score", "hrv", "therapy session",
		"symptom", "patient portal", "wearable",
	} {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	return false
}

func ambientIsFinancialData(ev AmbientRawEvent) bool {
	if strings.TrimSpace(ev.FinancialLabel) != "" {
		return true
	}
	combined := ambientCombinedText(ev)
	if ambientCurrencyRe.MatchString(combined) || ambientCardRe.MatchString(combined) || ambientIBANRe.MatchString(combined) || ambientSSNRe.MatchString(combined) {
		return true
	}
	for _, kw := range []string{
		"chase", "wells fargo", "bank of america", "citibank", "capital one", "amex",
		"robinhood", "fidelity", "vanguard", "schwab", "coinbase", "kraken", "binance",
		"paypal", "venmo", "wise", "revolut", "quickbooks", "turbotax", "ynab", "mint",
		"bank balance", "checking account", "savings account", "credit card", "net worth",
		"wire transfer", "tax return", "brokerage", "portfolio balance", "payroll",
		"salary", "routing number", "account balance", "spending",
	} {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	return false
}

func ambientMinimizeAppName(raw string, isBrowser bool) string {
	if isBrowser {
		return "browser"
	}
	return ambientMinimizeLabel(raw, ambientMaxLabelBytes)
}

func ambientMinimizeProjectName(rawPath string) string {
	s := strings.TrimSpace(strings.ReplaceAll(rawPath, "\\", "/"))
	if s == "" {
		return ""
	}
	base := path.Base(strings.TrimRight(s, "/"))
	if base == "" || base == "." || base == "/" || strings.HasPrefix(base, ".") {
		return ""
	}
	if deviceIsSecretSegment(base, false) {
		return ""
	}
	return ambientMinimizeLabel(base, ambientMaxLabelBytes)
}

func ambientMinimizeDocExtension(rawPath string) (string, bool) {
	s := strings.TrimSpace(strings.ReplaceAll(rawPath, "\\", "/"))
	if s == "" {
		return "", false
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if strings.HasPrefix(seg, ".") {
			return "", false
		}
		if deviceIsSecretSegment(seg, seg == path.Base(s)) {
			return "", false
		}
	}
	ext := strings.ToLower(path.Ext(path.Base(s)))
	if ext == "" || len(ext) > 12 {
		ext = ".other"
	}
	return ext, true
}

func ambientMinimizeLabel(raw string, maxBytes int) string {
	s := ambientURLStripRe.ReplaceAllString(raw, "")
	s = desktopSecretTextRe.ReplaceAllString(s, "")
	s = strings.Map(func(r rune) rune {
		if r == '\t' || r == ' ' {
			return ' '
		}
		if unicode.IsControl(r) || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > maxBytes {
		s = desktopTruncateUTF8(s, maxBytes)
	}
	return strings.TrimSpace(s)
}

// SensitivePermissions returns a copy of the distinct sensitive permission states.
func (c *AmbientCollector) SensitivePermissions() map[AmbientSensitivePermission]bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[AmbientSensitivePermission]bool, len(c.sensitive))
	for k, v := range c.sensitive {
		out[k] = v
	}
	return out
}

// Handler returns an HTTP handler for owner-authenticated ambient context management.
// Mount under /api/ambient and /api/ambient/ behind owner authentication in server.go.
func (c *AmbientCollector) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")

		switch r.URL.Path {
		case "/api/ambient", "/api/ambient/", "/api/ambient/status":
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", "GET")
				ambientWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			enabled, sources, dropped := c.Status()
			ambientWriteJSON(w, http.StatusOK, map[string]any{
				"enabled":                 enabled,
				"sources":                 sources,
				"sensitive_permissions":   c.SensitivePermissions(),
				"advertised_integrations": c.AdvertisedIntegrations(),
				"dropped":                 dropped,
			})

		case "/api/ambient/collection":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				ambientWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			var req struct {
				Enabled bool   `json:"enabled"`
				Reason  string `json:"reason"`
			}
			if err := ambientDecodeJSONBody(w, r, 4096, &req); err != nil {
				ambientWriteDecodeError(w, err)
				return
			}
			if !req.Enabled {
				c.DisableAll(req.Reason)
				ambientWriteJSON(w, http.StatusOK, map[string]any{"enabled": false})
				return
			}
			if err := c.SetEnabled(true); err != nil {
				ambientWriteError(w, err)
				return
			}
			ambientWriteJSON(w, http.StatusOK, map[string]any{"enabled": true})

		case "/api/ambient/sources":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				ambientWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			var req struct {
				Source  AmbientSource `json:"source"`
				Enabled bool          `json:"enabled"`
				Reason  string        `json:"reason"`
			}
			if err := ambientDecodeJSONBody(w, r, 4096, &req); err != nil {
				ambientWriteDecodeError(w, err)
				return
			}
			var err error
			if req.Enabled {
				err = c.SetSourceOptIn(req.Source, true)
			} else {
				err = c.RevokeSource(req.Source, req.Reason)
			}
			if err != nil {
				ambientWriteError(w, err)
				return
			}
			_, sources, _ := c.Status()
			ambientWriteJSON(w, http.StatusOK, map[string]any{"sources": sources})

		case "/api/ambient/permissions":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				ambientWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			var req struct {
				Permission AmbientSensitivePermission `json:"permission"`
				Enabled    bool                       `json:"enabled"`
				Reason     string                     `json:"reason"`
			}
			if err := ambientDecodeJSONBody(w, r, 4096, &req); err != nil {
				ambientWriteDecodeError(w, err)
				return
			}
			var err error
			if req.Enabled {
				err = c.SetSensitivePermission(req.Permission, true)
			} else {
				err = c.RevokeSensitivePermission(req.Permission, req.Reason)
			}
			if err != nil {
				ambientWriteError(w, err)
				return
			}
			ambientWriteJSON(w, http.StatusOK, map[string]any{"sensitive_permissions": c.SensitivePermissions()})

		case "/api/ambient/integrations":
			switch r.Method {
			case http.MethodGet:
				ambientWriteJSON(w, http.StatusOK, map[string]any{"integrations": c.AdvertisedIntegrations()})
			case http.MethodPost:
				var req struct {
					Kind         FutureIntegrationKind `json:"kind"`
					Enabled      bool                  `json:"enabled"`
					ConnectionID string                `json:"connection_id"`
					AccountID    string                `json:"account_id"`
					Generation   uint64                `json:"generation"`
				}
				if err := ambientDecodeJSONBody(w, r, 4096, &req); err != nil {
					ambientWriteDecodeError(w, err)
					return
				}
				var err error
				if req.Enabled {
					err = c.EnableIntegration(req.Kind, req.ConnectionID, req.AccountID, req.Generation)
				} else {
					err = c.RevokeIntegration(req.Kind)
				}
				if err != nil {
					ambientWriteError(w, err)
					return
				}
				ambientWriteJSON(w, http.StatusOK, map[string]any{"integrations": c.AdvertisedIntegrations()})
			default:
				w.Header().Set("Allow", "GET, POST")
				ambientWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			}

		case "/api/ambient/ingest":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				ambientWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			var ev AmbientRawEvent
			if err := ambientDecodeJSONBody(w, r, ambientMaxBatchBytes, &ev); err != nil {
				ambientWriteDecodeError(w, err)
				return
			}
			if err := c.Ingest(ev); err != nil {
				ambientWriteError(w, err)
				return
			}
			ambientWriteJSON(w, http.StatusOK, map[string]any{"ok": true})

		case "/api/ambient/snapshot":
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", "GET")
				ambientWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			ambientWriteJSON(w, http.StatusOK, c.Snapshot())

		case "/api/ambient/flush":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				ambientWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			batch, err := c.FlushBatch()
			if err != nil {
				ambientWriteError(w, err)
				return
			}
			ambientWriteJSON(w, http.StatusOK, batch)

		default:
			ambientWriteJSONError(w, http.StatusNotFound, "not found")
		}
	})
}

func ambientWriteError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrOwnerControlsUnauthorized), errors.Is(err, ErrOwnerStopped), errors.Is(err, ErrControlLoss):
		ambientWriteJSONError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrAmbientDisabled), errors.Is(err, ErrAmbientSourceDisabled),
		errors.Is(err, ErrAmbientPermissionRequired), errors.Is(err, ErrAmbientForbiddenCollection),
		errors.Is(err, ErrIntegrationUnavailable):
		ambientWriteJSONError(w, http.StatusForbidden, err.Error())
	default:
		ambientWriteJSONError(w, http.StatusBadRequest, err.Error())
	}
}

func ambientWriteJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		ambientWriteJSONError(w, http.StatusInternalServerError, "failed to encode response")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func ambientWriteJSONError(w http.ResponseWriter, status int, msg string) {
	data, _ := json.Marshal(map[string]string{"error": msg})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func ambientDecodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("request body must contain a single json object")
	}
	return nil
}

func ambientWriteDecodeError(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		ambientWriteJSONError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	ambientWriteJSONError(w, http.StatusBadRequest, "invalid json body")
}
