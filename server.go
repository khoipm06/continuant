package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/khoipm06/continuant/policy"
)

const (
	coordDefaultMaxConcurrent = 4
	coordDefaultJobLease      = 30 * time.Second
	coordDefaultStepTimeout   = 60 * time.Second
	coordDefaultReviewTimeout = 3 * time.Minute
	coordMaxGoalBodyBytes     = 16 * 1024
	coordMaxDeviceBodyBytes   = 64 * 1024
)

type ServerConfig struct {
	OwnerToken        string
	DeviceToken       string
	UIHTML            []byte
	ActivityHTML      []byte
	RPID              string
	RPOrigins         []string
	RequirePasskeyUV  bool
	TrustProxyHeaders bool
	AllowExternalPush bool
	PushSubject       string
	MaxConcurrent     int
	JobLease          time.Duration
	StepTimeout       time.Duration
	ReviewTimeout     time.Duration
	Now               func() time.Time
	Decide            func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error)
	FetchPage         func(ctx context.Context, raw string) (string, error)
	ReadBrowser       func(ctx context.Context, query, openURL string) (string, error)
	HandleBrowser     func(w http.ResponseWriter, r *http.Request)
	ActionDispatcher  func(ctx context.Context, intentID string, action policy.Action) (string, error)
}

type SettingsView struct {
	Profile string `json:"profile"`
	Paused  bool   `json:"paused"`
	Browser bool   `json:"browser"`
	Device  bool   `json:"device"`
	Model   string `json:"model"`
}

type Server struct {
	actions                  *policy.Store
	memory                   http.Handler
	initiative               *InitiativeEngine
	media                    MediaSubsystem
	skills                   http.Handler
	connectors               *ConnectorsHandler
	research                 *ResearchHandler
	controlHub               *OwnerControlHub
	desktop                  *DesktopSessionManager
	isoDesktopDriver         *IsolatedOfficeDesktopDriver
	browserSessions          *BrowserSessionManager
	browserBroker            *browserBroker
	usesDefaultBrowserBroker bool
	ambient                  *AmbientCollector
	ambientReceiver          *AmbientBatchReceiver
	passkeys                 *ownerPasskeyManager
	activity                 *activityHub
	store                    *Store
	ownerToken               string
	deviceToken              string
	uiHTML                   []byte
	activityHTML             []byte
	jobLease                 time.Duration
	stepTimeout              time.Duration
	reviewTimeout            time.Duration
	now                      func() time.Time
	decideFn                 func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error)
	fetchPageFn              func(ctx context.Context, raw string) (string, error)
	readBrowserFn            func(ctx context.Context, query, openURL string) (string, error)
	handleBrowserFn          func(w http.ResponseWriter, r *http.Request)
	actionDispatcher         func(ctx context.Context, intentID string, action policy.Action) (string, error)

	ctx       context.Context
	cancel    context.CancelFunc
	startOnce sync.Once
	closeOnce sync.Once
	wg        sync.WaitGroup
	wakeCh    chan struct{}
	sem       chan struct{}

	runMu      sync.Mutex
	activeRuns map[string]map[int64]context.CancelCauseFunc
	minRev     map[string]int64
}

type ownerVerifiedContextKey struct{}

func withOwnerVerified(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), ownerVerifiedContextKey{}, true))
}

func isOwnerVerifiedContext(r *http.Request) bool {
	v, _ := r.Context().Value(ownerVerifiedContextKey{}).(bool)
	return v
}

func validateServerTokens(ownerToken, deviceToken string) error {
	if len(ownerToken) < coordMinTokenBytes {
		return fmt.Errorf("CONTINUANT_TOKEN must be at least %d bytes", coordMinTokenBytes)
	}
	for _, r := range ownerToken {
		if r < 0x21 || r > 0x7e {
			return errors.New("CONTINUANT_TOKEN must contain printable ASCII characters without spaces")
		}
	}
	if deviceToken != "" {
		if err := deviceValidateToken(deviceToken); err != nil {
			return err
		}
		if coordTokensEqual(ownerToken, deviceToken) {
			return errors.New("CONTINUANT_DEVICE_TOKEN must be distinct from CONTINUANT_TOKEN")
		}
	}
	if browserToken := os.Getenv("CONTINUANT_BROWSER_TOKEN"); browserToken != "" {
		if err := browserValidateToken(browserToken, ownerToken, deviceToken); err != nil {
			return err
		}
	}
	return nil
}

func newServer(store *Store, cfg ServerConfig) (*Server, error) {
	if store == nil {
		return nil, errors.New("store is required")
	}
	if err := validateServerTokens(cfg.OwnerToken, cfg.DeviceToken); err != nil {
		return nil, err
	}
	maxConc := cfg.MaxConcurrent
	if maxConc <= 0 {
		maxConc = coordDefaultMaxConcurrent
	}
	jobLease := cfg.JobLease
	if jobLease <= 0 {
		jobLease = coordDefaultJobLease
	}
	stepTimeout := cfg.StepTimeout
	if stepTimeout <= 0 {
		stepTimeout = coordDefaultStepTimeout
	}
	reviewTimeout := cfg.ReviewTimeout
	if reviewTimeout <= 0 {
		reviewTimeout = coordDefaultReviewTimeout
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = store.now
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	decideFn := cfg.Decide
	if decideFn == nil {
		decideFn = decide
	}
	fetchPageFn := cfg.FetchPage
	if fetchPageFn == nil {
		fetchPageFn = fetchPage
	}
	readBrowserFn := cfg.ReadBrowser
	if readBrowserFn == nil {
		readBrowserFn = readBrowser
	}
	handleBrowserFn := cfg.HandleBrowser
	if handleBrowserFn == nil {
		handleBrowserFn = handleBrowser
	}

	actions, err := policy.Open(filepath.Join(store.dir, "actions.json"))
	if err != nil {
		return nil, err
	}
	actions.SetClock(nowFn)
	redactionSecrets := []string{
		cfg.OwnerToken,
		cfg.DeviceToken,
		os.Getenv(browserTokenEnvVar),
		os.Getenv("CONTINUANT_API_KEY"),
	}
	actions.SetRedactionSecrets(redactionSecrets...)
	memory, err := newMemoryHandler(store.dir)
	if err != nil {
		return nil, err
	}
	if err := memoryAttachPolicyStore(memory, actions); err != nil {
		return nil, err
	}
	if mh, ok := memoryHandlerFromHTTP(memory); ok {
		mh.SetClock(nowFn)
	}
	ie, _ := memoryInitiative(memory)

	var skillsH http.Handler
	if cfg.Now != nil {
		skillsH, err = newSkillsHandlerWithOptions(store.dir, strings.TrimSpace(os.Getenv(skillsRehearsalEnv)), actions, nowFn)
	} else {
		skillsH, err = newSkillsHandler(store.dir, actions)
	}
	if err != nil {
		return nil, err
	}
	connectorsH, err := newConnectorsHandler(ConnectorsConfig{
		Dir:        store.dir,
		OwnerToken: cfg.OwnerToken,
		Actions:    actions,
		Now:        nowFn,
	})
	if err != nil {
		return nil, err
	}
	researchH, err := newResearchHandler(ResearchConfig{
		Dir:        store.dir,
		OwnerToken: cfg.OwnerToken,
		Now:        nowFn,
		Social:     connectorsH.SocialService(),
	})
	if err != nil {
		return nil, err
	}
	controlHub := NewOwnerControlHub(nowFn)
	desktopMgr := NewDesktopSessionManager(actions, controlHub, nowFn)
	isoDesktopDriver, err := NewIsolatedOfficeDesktopDriver("office-isolated", "Isolated Office Desktop")
	if err != nil {
		return nil, err
	}
	if _, err := desktopMgr.RegisterTarget(DesktopTargetRegistration{
		ConnectionID: "desktop:isolated",
		Profile:      ProfileServerIsolated,
		AccountID:    "server-sandbox",
		DisplayName:  "Isolated Office Desktop",
		TargetID:     "office-isolated",
		Driver:       isoDesktopDriver,
	}); err != nil {
		_ = isoDesktopDriver.Close()
		return nil, err
	}
	browserMgr := NewBrowserSessionManager(actions, controlHub, nowFn)
	if _, err := browserMgr.RegisterConnection(BrowserConnectionConfig{
		ConnectionID:   "browser:isolated",
		Profile:        ProfileServerIsolated,
		AccountID:      "server-sandbox",
		DisplayName:    "Isolated Server Browser",
		TargetID:       "browser-isolated",
		IsolatedRunner: &ServerIsolatedHTTPBrowser{},
	}); err != nil {
		_ = isoDesktopDriver.Close()
		return nil, err
	}
	clientBrowserBroker := newBrowserBroker(browserBrokerConfig{
		ControlGate: controlHub,
		Now:         nowFn,
	})
	usesDefaultBrowserBroker := false
	if cfg.ReadBrowser == nil {
		readBrowserFn = clientBrowserBroker.read
	} else if reflect.ValueOf(cfg.ReadBrowser).Pointer() == reflect.ValueOf(readBrowser).Pointer() {
		usesDefaultBrowserBroker = true
	}
	if cfg.HandleBrowser == nil {
		handleBrowserFn = clientBrowserBroker.serveHTTP
	} else if reflect.ValueOf(cfg.HandleBrowser).Pointer() == reflect.ValueOf(handleBrowser).Pointer() {
		usesDefaultBrowserBroker = true
	}
	ambientCol := NewAmbientCollector(AmbientConfig{
		Policy:      actions,
		ControlGate: controlHub,
		Now:         nowFn,
	})
	ambientRecv := NewAmbientBatchReceiver(controlHub)
	ambientRecv.SetCollector(ambientCol)

	passkeys, err := newOwnerPasskeyManager(store.dir, ownerPasskeyConfig{
		RPID:              cfg.RPID,
		RPOrigins:         cfg.RPOrigins,
		RequireUV:         cfg.RequirePasskeyUV,
		TrustProxyHeaders: cfg.TrustProxyHeaders,
		Now:               nowFn,
	})
	if err != nil {
		ambientCol.Close()
		_ = isoDesktopDriver.Close()
		return nil, err
	}
	activity, err := newActivityHub(store.dir, nowFn, redactionSecrets...)
	if err != nil {
		ambientCol.Close()
		_ = isoDesktopDriver.Close()
		return nil, err
	}
	actHTML := cfg.ActivityHTML
	if len(actHTML) == 0 {
		actHTML = embeddedActivityHTML
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv := &Server{
		actions:                  actions,
		memory:                   memory,
		initiative:               ie,
		skills:                   skillsH,
		connectors:               connectorsH,
		research:                 researchH,
		controlHub:               controlHub,
		desktop:                  desktopMgr,
		isoDesktopDriver:         isoDesktopDriver,
		browserSessions:          browserMgr,
		browserBroker:            clientBrowserBroker,
		usesDefaultBrowserBroker: usesDefaultBrowserBroker,
		ambient:                  ambientCol,
		ambientReceiver:          ambientRecv,
		passkeys:                 passkeys,
		activity:                 activity,
		store:                    store,
		ownerToken:               cfg.OwnerToken,
		deviceToken:              cfg.DeviceToken,
		uiHTML:                   cfg.UIHTML,
		activityHTML:             actHTML,
		jobLease:                 jobLease,
		stepTimeout:              stepTimeout,
		reviewTimeout:            reviewTimeout,
		now:                      nowFn,
		decideFn:                 decideFn,
		fetchPageFn:              fetchPageFn,
		readBrowserFn:            readBrowserFn,
		handleBrowserFn:          handleBrowserFn,
		actionDispatcher:         cfg.ActionDispatcher,
		ctx:                      ctx,
		cancel:                   cancel,
		wakeCh:                   make(chan struct{}, 1),
		sem:                      make(chan struct{}, maxConc),
		activeRuns:               make(map[string]map[int64]context.CancelCauseFunc),
		minRev:                   store.RevokedRevisions(),
	}
	activity.onControlAttached = srv.onActivityControlAttached
	activity.onControlLost = srv.onActivityControlLost
	mediaSub, err := NewMediaSubsystem(MediaMountConfig{
		DataDir:             store.dir,
		OwnerToken:          cfg.OwnerToken,
		Now:                 nowFn,
		Actions:             actions,
		Passkeys:            passkeys,
		RequirePasskeyUV:    cfg.RequirePasskeyUV,
		TrustProxyHeaders:   cfg.TrustProxyHeaders,
		AllowExternalPush:   cfg.AllowExternalPush,
		PushSubject:         cfg.PushSubject,
		AllowedOrigins:      cfg.RPOrigins,
		OnStopAll:           srv.emergencyStopAll,
		OnRevokeSession:     srv.onMediaConnectionRevoked,
		OnTakeoverStart:     srv.onMediaTakeoverStart,
		OnTakeoverHandback:  srv.onMediaTakeoverHandback,
		OnReplaceConnection: srv.onMediaConnectionReplaced,
	})
	if err != nil {
		ambientCol.Close()
		_ = isoDesktopDriver.Close()
		cancel()
		return nil, err
	}
	srv.media = mediaSub

	if mh, ok := memoryHandlerFromHTTP(memory); ok {
		mh.addSourceChangedHook(func(changes []memorySourceChange) {
			forgottenKeys := make(map[string]struct{})
			for _, c := range changes {
				if !c.Forgotten {
					continue
				}
				if key := strings.TrimSpace(c.Key); key != "" {
					forgottenKeys[key] = struct{}{}
				}
				if ws, src := strings.TrimSpace(c.Workspace), strings.TrimSpace(c.Source); ws != "" && src != "" {
					forgottenKeys[memoryLogicalSourceKey(ws, src)] = struct{}{}
					// Also match legacy pre-hash logical keys in memory for pre-upgrade state.json records.
					forgottenKeys[memoryLegacyLogicalSourceKey(ws, src)] = struct{}{}
				}
			}
			if len(forgottenKeys) > 0 {
				srv.scrubForgottenMemoryFromGoals(forgottenKeys)
			}
		})
	}
	if ie != nil {
		ie.RegisterEventHook(func(_ InitiativeEvent, res InitiativeIngestResult) {
			if srv.ctx.Err() != nil {
				return
			}
			_, paused := srv.store.Settings()
			if paused {
				return
			}
			if !res.Deduplicated && res.Notification != nil {
				switch res.Notification.Route {
				case RouteInterrupt, RouteDeliverNow:
					_ = srv.deliverInitiativeNotification(*res.Notification)
				case RouteWaitAvailable:
					srv.wake()
				}
			}
		})
	}
	return srv, nil
}

func (s *Server) settingsView() SettingsView {
	profile, paused := s.store.Settings()
	return SettingsView{
		Profile: profile,
		Paused:  paused,
		Browser: os.Getenv(browserTokenEnvVar) != "",
		Device:  s.deviceToken != "",
		Model:   strings.TrimSpace(os.Getenv("CONTINUANT_MODEL")),
	}
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

func (s *Server) authorizeOwner(r *http.Request) (string, pkSessionInfo, bool) {
	if coordAuthorizeBearer(r, s.ownerToken) {
		return "token", pkSessionInfo{}, true
	}
	if s.passkeys != nil {
		requireCSRF := r.Method != http.MethodGet && r.Method != http.MethodHead
		if info, ok := s.passkeys.AuthorizeRequest(r, requireCSRF); ok {
			return "passkey", info, true
		}
	}
	return "", pkSessionInfo{}, false
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Cache-Control", "no-store")

	p := r.URL.Path
	if s.media != nil && s.media.HandlesPublicPath(p) {
		s.media.PublicHandler().ServeHTTP(w, r)
		return
	}

	if p == "/" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; worker-src 'self'; manifest-src 'self'; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(s.uiHTML)
		}
		return
	}

	if p == "/activity" || p == "/activity/" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(s.activityHTML)
		}
		return
	}

	if p == "/api/auth/session" || p == "/api/auth/logout" || strings.HasPrefix(p, "/api/auth/passkey") {
		s.handleAuth(w, r)
		return
	}

	if p == "/api/activity" || strings.HasPrefix(p, "/api/activity/") {
		if _, _, ok := s.authorizeOwner(r); !ok {
			coordWriteUnauthorized(w)
			return
		}
		s.handleActivity(w, r)
		return
	}

	if p == "/api/connections" || strings.HasPrefix(p, "/api/connections/") {
		if _, _, ok := s.authorizeOwner(r); !ok {
			coordWriteUnauthorized(w)
			return
		}
		s.handleConnections(w, r)
		return
	}

	if p == "/api/policy/grants" || strings.HasPrefix(p, "/api/policy/grants/") {
		if _, _, ok := s.authorizeOwner(r); !ok {
			coordWriteUnauthorized(w)
			return
		}
		s.handlePolicyGrants(w, r)
		return
	}

	if p == "/api/actions" || strings.HasPrefix(p, "/api/actions/") {
		if _, _, ok := s.authorizeOwner(r); !ok {
			coordWriteUnauthorized(w)
			return
		}
		s.handleActions(w, r)
		return
	}

	if p == "/api/memory" || strings.HasPrefix(p, "/api/memory/") {
		if _, _, ok := s.authorizeOwner(r); !ok {
			coordWriteUnauthorized(w)
			return
		}
		s.serveMemoryHTTP(w, r)
		if r.Method == http.MethodPost && strings.HasPrefix(p, "/api/memory/initiative/") {
			s.wake()
		}
		return
	}

	if p == "/api/initiative" || strings.HasPrefix(p, "/api/initiative/") {
		if _, _, ok := s.authorizeOwner(r); !ok {
			coordWriteUnauthorized(w)
			return
		}
		if s.initiative == nil {
			coordWriteJSONError(w, http.StatusNotFound, "not found")
			return
		}
		s.initiative.Handler().ServeHTTP(w, r)
		if r.Method == http.MethodPost {
			s.wake()
		}
		return
	}

	if s.media != nil && s.media.HandlesAPIPath(p) {
		if _, _, ok := s.authorizeOwner(r); !ok {
			coordWriteUnauthorized(w)
			return
		}
		s.media.APIHandler().ServeHTTP(w, withOwnerVerified(r))
		return
	}

	if p == "/api/skills" || strings.HasPrefix(p, "/api/skills/") {
		if _, _, ok := s.authorizeOwner(r); !ok {
			coordWriteUnauthorized(w)
			return
		}
		if s.skills == nil {
			coordWriteJSONError(w, http.StatusNotFound, "not found")
			return
		}
		s.skills.ServeHTTP(w, r)
		return
	}

	if p == "/api/connectors" || strings.HasPrefix(p, "/api/connectors/") {
		if _, _, ok := s.authorizeOwner(r); !ok {
			coordWriteUnauthorized(w)
			return
		}
		if s.connectors == nil {
			coordWriteJSONError(w, http.StatusNotFound, "not found")
			return
		}
		s.connectors.ServeHTTP(w, withOwnerVerified(r))
		return
	}

	if p == "/api/research" || strings.HasPrefix(p, "/api/research/") {
		if _, _, ok := s.authorizeOwner(r); !ok {
			coordWriteUnauthorized(w)
			return
		}
		if s.research == nil {
			coordWriteJSONError(w, http.StatusNotFound, "not found")
			return
		}
		s.research.ServeHTTP(w, withOwnerVerified(r))
		return
	}

	if p == "/api/desktop" || strings.HasPrefix(p, "/api/desktop/") {
		if _, _, ok := s.authorizeOwner(r); !ok {
			coordWriteUnauthorized(w)
			return
		}
		if s.desktop == nil {
			coordWriteJSONError(w, http.StatusNotFound, "not found")
			return
		}
		s.desktop.Handler().ServeHTTP(w, r)
		return
	}

	if p == "/api/browser-sessions" || strings.HasPrefix(p, "/api/browser-sessions/") {
		if _, _, ok := s.authorizeOwner(r); !ok {
			coordWriteUnauthorized(w)
			return
		}
		if s.browserSessions == nil {
			coordWriteJSONError(w, http.StatusNotFound, "not found")
			return
		}
		s.browserSessions.Handler().ServeHTTP(w, r)
		return
	}

	if p == "/api/ambient" || strings.HasPrefix(p, "/api/ambient/") {
		if _, _, ok := s.authorizeOwner(r); !ok {
			coordWriteUnauthorized(w)
			return
		}
		if s.ambient == nil {
			coordWriteJSONError(w, http.StatusNotFound, "not found")
			return
		}
		s.handleAmbient(w, r)
		return
	}
	if p == "/api/settings" {
		if _, _, ok := s.authorizeOwner(r); !ok {
			coordWriteUnauthorized(w)
			return
		}
		s.handleSettings(w, r)
		return
	}

	if p == "/api/goals" || strings.HasPrefix(p, "/api/goals/") {
		if _, _, ok := s.authorizeOwner(r); !ok {
			coordWriteUnauthorized(w)
			return
		}
		s.handleGoals(w, r)
		return
	}

	if strings.HasPrefix(p, "/api/device/") {
		if s.deviceToken == "" || !coordAuthorizeBearer(r, s.deviceToken) || s.store.IsConnectionRevoked("device") {
			coordWriteUnauthorized(w)
			return
		}
		s.handleDevice(w, r)
		return
	}

	if strings.HasPrefix(p, "/api/browser/") {
		if s.store.IsConnectionRevoked("browser") {
			coordWriteUnauthorized(w)
			return
		}
		s.handleBrowserFn(w, r)
		return
	}

	if strings.HasPrefix(p, "/api/") {
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}

	http.NotFound(w, r)
}

type updateSettingsRequest struct {
	Profile *string `json:"profile"`
	Paused  *bool   `json:"paused"`
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		coordWriteJSON(w, http.StatusOK, s.settingsView())
	case http.MethodPost:
		var req updateSettingsRequest
		if err := coordDecodeJSONBody(w, r, coordMaxGoalBodyBytes, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		if req.Profile != nil {
			if strings.ContainsRune(*req.Profile, '\x00') {
				coordWriteJSONError(w, http.StatusBadRequest, "profile contains NUL byte")
				return
			}
			clean := strings.TrimSpace(*req.Profile)
			if len(clean) > coordMaxProfileBytes {
				coordWriteJSONError(w, http.StatusBadRequest, fmt.Sprintf("profile exceeds %d bytes", coordMaxProfileBytes))
				return
			}
			req.Profile = &clean
		}
		revokedRevs, resumed, err := s.store.UpdateSettings(req.Profile, req.Paused)
		if err != nil {
			s.writeStoreError(w, err)
			return
		}
		for id, rev := range revokedRevs {
			s.cancelGoalRunsBefore(id, rev)
			if s.actions != nil {
				_ = s.actions.SetTaskRevision(id, rev)
			}
		}
		if req.Paused != nil && *req.Paused {
			if s.activity != nil {
				_, _ = s.activity.StopAll("globally_paused")
			}
			s.stopInteractiveSubsystems("globally_paused", false)
		}
		if resumed {
			s.wake()
		}
		coordWriteJSON(w, http.StatusOK, s.settingsView())
	default:
		w.Header().Set("Allow", "GET, POST")
		coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleGoals(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if p == "/api/goals" {
		switch r.Method {
		case http.MethodGet:
			coordWriteJSON(w, http.StatusOK, s.store.ListGoals())
		case http.MethodPost:
			s.handleCreateGoal(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return
	}

	rest := strings.TrimPrefix(p, "/api/goals/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	id, action := parts[0], parts[1]
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	switch action {
	case "pause":
		view, rev, err := s.store.PauseGoal(id)
		if err != nil {
			s.writeStoreError(w, err)
			return
		}
		s.cancelGoalRunsBefore(id, rev)
		if s.actions != nil {
			_ = s.actions.SetTaskRevision(id, rev)
		}
		coordWriteJSON(w, http.StatusOK, view)

	case "resume":
		view, err := s.store.ResumeGoal(id)
		if err != nil {
			s.writeStoreError(w, err)
			return
		}
		s.wake()
		coordWriteJSON(w, http.StatusOK, view)

	case "run":
		view, rev, err := s.store.TriggerRun(id)
		if err != nil {
			s.writeStoreError(w, err)
			return
		}
		s.cancelGoalRunsBefore(id, rev)
		s.wake()
		coordWriteJSON(w, http.StatusOK, view)

	case "message":
		s.handleGoalMessage(w, r, id)

	case "delete":
		lastRev, err := s.store.DeleteGoal(id)
		if err != nil {
			s.writeStoreError(w, err)
			return
		}
		s.cancelGoalRunsBefore(id, lastRev+1)
		coordWriteJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})

	default:
		coordWriteJSONError(w, http.StatusNotFound, "not found")
	}
}

type messageGoalRequest struct {
	Text string `json:"text"`
}

func (s *Server) handleGoalMessage(w http.ResponseWriter, r *http.Request, id string) {
	var req messageGoalRequest
	if err := coordDecodeJSONBody(w, r, coordMaxGoalBodyBytes, &req); err != nil {
		coordWriteDecodeError(w, err)
		return
	}
	if strings.ContainsRune(req.Text, '\x00') {
		coordWriteJSONError(w, http.StatusBadRequest, "message contains NUL byte")
		return
	}
	text := strings.TrimSpace(req.Text)
	if text == "" {
		coordWriteJSONError(w, http.StatusBadRequest, "message text is required")
		return
	}
	if len(text) > coordMaxMessageBytes {
		coordWriteJSONError(w, http.StatusBadRequest, fmt.Sprintf("message exceeds %d bytes", coordMaxMessageBytes))
		return
	}

	view, rev, err := s.store.AddGoalMessage(id, text)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.cancelGoalRunsBefore(id, rev)
	s.wake()
	coordWriteJSON(w, http.StatusOK, view)
}

type createGoalRequest struct {
	Goal      string `json:"goal"`
	Workspace string `json:"workspace"`
	URL       string `json:"url"`
	Interval  int    `json:"interval"`
	Device    bool   `json:"device"`
	Once      bool   `json:"once"`
	Browser   bool   `json:"browser"`
	OpenPage  bool   `json:"open_page"`
}

func (s *Server) handleCreateGoal(w http.ResponseWriter, r *http.Request) {
	var req createGoalRequest
	if err := coordDecodeJSONBody(w, r, coordMaxGoalBodyBytes, &req); err != nil {
		coordWriteDecodeError(w, err)
		return
	}

	if strings.ContainsRune(req.Goal, '\x00') {
		coordWriteJSONError(w, http.StatusBadRequest, "goal contains NUL byte")
		return
	}
	if strings.ContainsRune(req.Workspace, '\x00') {
		coordWriteJSONError(w, http.StatusBadRequest, "workspace contains NUL byte")
		return
	}
	workspace := strings.TrimSpace(req.Workspace)
	if len(workspace) > 128 {
		coordWriteJSONError(w, http.StatusBadRequest, "workspace exceeds 128 bytes")
		return
	}
	goalText := strings.TrimSpace(req.Goal)
	if goalText == "" {
		coordWriteJSONError(w, http.StatusBadRequest, "goal is required")
		return
	}
	if len(goalText) > coordMaxGoalLen {
		coordWriteJSONError(w, http.StatusBadRequest, fmt.Sprintf("goal exceeds %d bytes", coordMaxGoalLen))
		return
	}
	cleanURL, err := coordValidateGoalURL(req.URL)
	if err != nil {
		coordWriteJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	interval := req.Interval
	if req.Once {
		if interval < 0 {
			coordWriteJSONError(w, http.StatusBadRequest, "interval must be 0 for one-time goals")
			return
		}
		interval = 0
	} else if interval < coordMinIntervalSec || interval > coordMaxIntervalSec {
		coordWriteJSONError(w, http.StatusBadRequest, fmt.Sprintf("interval must be between %d and %d seconds", coordMinIntervalSec, coordMaxIntervalSec))
		return
	}
	if req.OpenPage && (!req.Once || !req.Browser || cleanURL == "") {
		coordWriteJSONError(w, http.StatusBadRequest, "opening a page requires a one-time browser request and a source URL")
		return
	}
	if req.Browser && (os.Getenv(browserTokenEnvVar) == "" || s.store.IsConnectionRevoked("browser")) {
		coordWriteJSONError(w, http.StatusBadRequest, "browser access is not available")
		return
	}

	binding := browserBinding(req.Browser)
	var browserGen uint64
	if req.Browser && binding != "" {
		browserGen = s.currentBrowserGeneration(binding)
	}
	view, err := s.store.CreateGoalWithOptions(goalText, cleanURL, interval, GoalOptions{
		Workspace:         workspace,
		Once:              req.Once,
		Device:            req.Device,
		Browser:           req.Browser,
		OpenPage:          req.OpenPage,
		BrowserBinding:    binding,
		BrowserGeneration: browserGen,
	})
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.wake()
	coordWriteJSON(w, http.StatusCreated, view)
}

type deviceJobResponse struct {
	ID   string `json:"id"`
	Path string `json:"path"`
}

type deviceResultRequest struct {
	ID    string `json:"id"`
	Text  string `json:"text"`
	Error string `json:"error"`
}

func (s *Server) handleDevice(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/device/job":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		id, relPath, ok := s.store.LeaseDeviceJob(s.jobLease)
		if !ok {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		coordWriteJSON(w, http.StatusOK, deviceJobResponse{
			ID:   id,
			Path: relPath,
		})

	case "/api/device/result":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var req deviceResultRequest
		if err := coordDecodeJSONBody(w, r, coordMaxDeviceBodyBytes, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		req.ID = strings.TrimSpace(req.ID)
		if req.ID == "" {
			coordWriteJSONError(w, http.StatusBadRequest, "job id is required")
			return
		}
		if len(req.Text) > coordMaxDeviceTextBytes {
			coordWriteJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("text exceeds %d bytes", coordMaxDeviceTextBytes))
			return
		}
		if len(req.Error) > coordMaxDeviceErrorBytes {
			coordWriteJSONError(w, http.StatusBadRequest, fmt.Sprintf("error exceeds %d bytes", coordMaxDeviceErrorBytes))
			return
		}

		applied, err := s.store.CompleteDeviceJob(req.ID, req.Text, strings.TrimSpace(req.Error))
		if err != nil {
			log.Printf("continuant: complete device job %s: %v", req.ID, err)
			coordWriteJSONError(w, http.StatusInternalServerError, "failed to persist device result")
			return
		}
		if !applied {
			coordWriteJSONError(w, http.StatusConflict, "stale or unknown job")
			return
		}
		s.wake()
		coordWriteJSON(w, http.StatusOK, map[string]bool{"ok": true})

	case "/api/device/ambient":
		if s.ambientReceiver == nil {
			coordWriteJSONError(w, http.StatusNotFound, "not found")
			return
		}
		s.ambientReceiver.Handler().ServeHTTP(w, r)

	default:
		coordWriteJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errGoalNotFound):
		coordWriteJSONError(w, http.StatusNotFound, "goal not found")
	case errors.Is(err, errGoalLimit):
		coordWriteJSONError(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, errStateTooLarge):
		coordWriteJSONError(w, http.StatusInsufficientStorage, err.Error())
	case errors.Is(err, errConnectionRevoked):
		coordWriteJSONError(w, http.StatusConflict, err.Error())
	default:
		log.Printf("continuant: store error: %v", err)
		coordWriteJSONError(w, http.StatusInternalServerError, "internal server error")
	}
}

func coordAuthorizeBearer(r *http.Request, want string) bool {
	if want == "" {
		return false
	}
	auth := r.Header.Get("Authorization")
	scheme, token, ok := strings.Cut(auth, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return false
	}
	return coordTokensEqual(token, want)
}

func coordWriteUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	coordWriteJSONError(w, http.StatusUnauthorized, "unauthorized")
}

func coordWriteJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		coordWriteJSONError(w, http.StatusInternalServerError, "failed to encode response")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func coordWriteJSONError(w http.ResponseWriter, status int, msg string) {
	data, _ := json.Marshal(map[string]string{"error": msg})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func coordDecodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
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

func coordWriteDecodeError(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		coordWriteJSONError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	coordWriteJSONError(w, http.StatusBadRequest, "invalid json body")
}

func coordDecodeOptionalJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	if r.Body == nil {
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("request body must contain a single json object")
	}
	return nil
}

func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/api/auth/session":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		method, info, ok := s.authorizeOwner(r)
		resp := map[string]any{
			"authenticated": ok,
			"method":        "none",
			"passkey_count": s.passkeys.ActiveCount(),
		}
		if ok {
			resp["method"] = method
			if method == "passkey" {
				resp["csrf_token"] = info.CSRFToken
				resp["credential_id"] = info.CredentialID
				resp["expires_at"] = info.ExpiresAt.UTC().Format(time.RFC3339)
			}
		}
		coordWriteJSON(w, http.StatusOK, resp)

	case p == "/api/auth/logout":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if _, hasCookie := r.Cookie(pkSessionCookieName); hasCookie == nil {
			// If a valid passkey session cookie is present, require owner auth (CSRF or Bearer) to block logout CSRF.
			if _, ok := s.passkeys.AuthorizeRequest(r, false); ok {
				if _, _, authOK := s.authorizeOwner(r); !authOK {
					coordWriteUnauthorized(w)
					return
				}
			}
		}
		_ = s.passkeys.Logout(r)
		s.passkeys.ClearSessionCookie(w, r)
		coordWriteJSON(w, http.StatusOK, map[string]bool{"ok": true})

	case p == "/api/auth/passkey/login/options":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		opts, err := s.passkeys.BeginLogin(r)
		if err != nil {
			s.writePasskeyError(w, err)
			return
		}
		coordWriteJSON(w, http.StatusOK, opts)

	case p == "/api/auth/passkey/login/finish":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var req pkLoginFinishRequest
		if err := coordDecodeJSONBody(w, r, coordMaxGoalBodyBytes, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		rawCookie, info, err := s.passkeys.FinishLogin(r, req)
		if err != nil {
			s.writePasskeyError(w, err)
			return
		}
		s.passkeys.SetSessionCookie(w, r, rawCookie, info.ExpiresAt)
		if s.activity != nil {
			s.activity.RecordEvent("owner", "passkey_login", "", "", "Owner signed in with passkey")
		}
		coordWriteJSON(w, http.StatusOK, map[string]any{
			"authenticated": true,
			"method":        "passkey",
			"credential_id": info.CredentialID,
			"csrf_token":    info.CSRFToken,
			"expires_at":    info.ExpiresAt.UTC().Format(time.RFC3339),
		})

	case p == "/api/auth/passkey/register/options":
		if _, _, ok := s.authorizeOwner(r); !ok {
			coordWriteUnauthorized(w)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var req struct {
			Label string `json:"label"`
		}
		if err := coordDecodeOptionalJSONBody(w, r, coordMaxGoalBodyBytes, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		opts, err := s.passkeys.BeginRegistration(r, req.Label)
		if err != nil {
			s.writePasskeyError(w, err)
			return
		}
		coordWriteJSON(w, http.StatusOK, opts)

	case p == "/api/auth/passkey/register/finish":
		if _, _, ok := s.authorizeOwner(r); !ok {
			coordWriteUnauthorized(w)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var req pkRegisterFinishRequest
		if err := coordDecodeJSONBody(w, r, coordMaxDeviceBodyBytes, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		view, err := s.passkeys.FinishRegistration(r, req)
		if err != nil {
			s.writePasskeyError(w, err)
			return
		}
		if s.activity != nil {
			s.activity.RecordEvent("owner", "passkey_registered", "", "", fmt.Sprintf("Registered owner passkey %q", view.Label))
		}
		coordWriteJSON(w, http.StatusCreated, view)

	case p == "/api/auth/passkeys":
		if _, _, ok := s.authorizeOwner(r); !ok {
			coordWriteUnauthorized(w)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		coordWriteJSON(w, http.StatusOK, s.passkeys.ListViews())

	case strings.HasPrefix(p, "/api/auth/passkeys/"):
		if _, _, ok := s.authorizeOwner(r); !ok {
			coordWriteUnauthorized(w)
			return
		}
		rest := strings.TrimPrefix(p, "/api/auth/passkeys/")
		parts := strings.Split(rest, "/")
		if len(parts) != 2 || parts[0] == "" || parts[1] != "revoke" {
			coordWriteJSONError(w, http.StatusNotFound, "not found")
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if err := s.passkeys.RevokeCredential(parts[0]); err != nil {
			s.writePasskeyError(w, err)
			return
		}
		if s.media != nil {
			if ms, ok := s.media.(*mediaSubsystem); ok {
				ms.purgeAssertionsForPasskey(parts[0])
			}
		}
		if s.activity != nil {
			s.activity.RecordEvent("owner", "passkey_revoked", "", "", "Revoked owner passkey and invalidated its sessions")
		}
		coordWriteJSON(w, http.StatusOK, map[string]any{"revoked": true, "id": parts[0]})

	default:
		coordWriteJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) writePasskeyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errPKNotFound), errors.Is(err, errPKNoActivePasskey):
		coordWriteJSONError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, errPKDuplicate):
		coordWriteJSONError(w, http.StatusConflict, err.Error())
	case errors.Is(err, errPKLimit):
		coordWriteJSONError(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, errPKSignature), errors.Is(err, errPKSignCount), errors.Is(err, errPKChallenge), errors.Is(err, errPKOrigin), errors.Is(err, errPKRPID):
		coordWriteJSONError(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, errPKInvalid):
		coordWriteJSONError(w, http.StatusBadRequest, err.Error())
	default:
		log.Printf("continuant: passkey error: %v", err)
		coordWriteJSONError(w, http.StatusInternalServerError, "passkey operation failed")
	}
}

func (s *Server) mergedConnections() []ConnectionRecord {
	byName := make(map[string]ConnectionRecord)
	for _, c := range s.store.ListConnections() {
		byName[c.Name] = c
	}
	if s.actions != nil {
		for _, b := range s.actions.ListConnections() {
			if existing, ok := byName[b.Connection]; !ok || b.Generation > existing.Generation {
				byName[b.Connection] = ConnectionRecord{
					Name:       b.Connection,
					Account:    b.Account,
					Label:      b.Label,
					Device:     b.Device,
					Origin:     b.Origin,
					Generation: b.Generation,
					Revoked:    b.Revoked,
					UpdatedAt:  b.UpdatedAt,
				}
			}
		}
	}
	out := make([]ConnectionRecord, 0, len(byName))
	for _, c := range byName {
		out = append(out, c)
	}
	return out
}

func (s *Server) activitySnapshot(r *http.Request) map[string]any {
	_, paused := s.store.Settings()
	method, _, _ := s.authorizeOwner(r)
	return map[string]any{
		"paused":      paused,
		"auth_method": method,
		"passkeys":    s.passkeys.ListViews(),
		"goals":       s.store.ListGoals(),
		"leases":      s.store.ListLeases(),
		"sessions":    s.activity.ListSessions(),
		"connections": s.mergedConnections(),
		"grants":      s.actions.ListGrants(),
		"receipts":    s.actions.Snapshot(),
		"events":      s.activity.ListEvents(),
	}
}

func (s *Server) handleActivity(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/api/activity":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		coordWriteJSON(w, http.StatusOK, s.activitySnapshot(r))

	case p == "/api/activity/stream":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleActivityStream(w, r)

	case p == "/api/activity/stop-all":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var req struct {
			Reason string `json:"reason"`
		}
		if err := coordDecodeOptionalJSONBody(w, r, coordMaxGoalBodyBytes, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		summary, err := s.executeEmergencyStop(req.Reason, false)
		if err != nil {
			if errors.Is(err, errStateTooLarge) || errors.Is(err, errGoalLimit) || errors.Is(err, errGoalNotFound) || errors.Is(err, errConnectionRevoked) {
				s.writeStoreError(w, err)
				return
			}
			coordWriteJSONError(w, http.StatusInternalServerError, "failed to persist stop state")
			return
		}
		coordWriteJSON(w, http.StatusOK, map[string]any{
			"paused":                   true,
			"stopped_sessions":         summary.StoppedActivitySessions,
			"stopped_desktop_sessions": summary.StoppedDesktopSessions,
			"stopped_browser_sessions": summary.StoppedBrowserSessions,
			"revoked_goals":            summary.RevokedGoals,
		})

	case p == "/api/activity/sessions":
		switch r.Method {
		case http.MethodGet:
			coordWriteJSON(w, http.StatusOK, s.activity.ListSessions())
		case http.MethodPost:
			var req actStartSessionRequest
			if err := coordDecodeJSONBody(w, r, coordMaxGoalBodyBytes, &req); err != nil {
				coordWriteDecodeError(w, err)
				return
			}
			sess, err := s.activity.StartSession(req, s.actions)
			if err != nil {
				s.writeActivityError(w, err)
				return
			}
			if sess.RemoteInputEnabled {
				ttl := actDefaultHeartbeatTTL
				if req.HeartbeatMS > 0 {
					ttl = time.Duration(req.HeartbeatMS) * time.Millisecond
				}
				s.authorizeControlHubForActivity(sess, ttl)
			}
			coordWriteJSON(w, http.StatusCreated, sess)
		default:
			w.Header().Set("Allow", "GET, POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}

	case strings.HasPrefix(p, "/api/activity/sessions/"):
		rest := strings.TrimPrefix(p, "/api/activity/sessions/")
		parts := strings.Split(rest, "/")
		if len(parts) == 1 && parts[0] != "" {
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", "GET")
				coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			sess, ok := s.activity.GetSession(parts[0])
			if !ok {
				coordWriteJSONError(w, http.StatusNotFound, errActNotFound.Error())
				return
			}
			coordWriteJSON(w, http.StatusOK, sess)
			return
		}
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			coordWriteJSONError(w, http.StatusNotFound, "not found")
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleActivitySessionAction(w, r, parts[0], parts[1])

	default:
		coordWriteJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) handleActivitySessionAction(w http.ResponseWriter, r *http.Request, id, action string) {
	switch action {
	case "stop":
		var req struct {
			Reason string `json:"reason"`
		}
		if err := coordDecodeOptionalJSONBody(w, r, coordMaxGoalBodyBytes, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		sess, err := s.activity.StopSession(id, req.Reason)
		if err != nil {
			s.writeActivityError(w, err)
			return
		}
		s.revokeControlBridge(sess.StopReason)
		coordWriteJSON(w, http.StatusOK, sess)

	case "handback":
		var req struct {
			Reason string `json:"reason"`
			Note   string `json:"note"`
		}
		if err := coordDecodeOptionalJSONBody(w, r, coordMaxGoalBodyBytes, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		sess, err := s.activity.RequestHandback(id, req.Reason, req.Note)
		if err != nil {
			s.writeActivityError(w, err)
			return
		}
		s.revokeControlBridge(sess.StopReason)
		coordWriteJSON(w, http.StatusOK, sess)

	case "resume":
		var req struct {
			EnableRemoteInput bool  `json:"enable_remote_input"`
			HeartbeatMS       int64 `json:"heartbeat_ms"`
		}
		if err := coordDecodeOptionalJSONBody(w, r, coordMaxGoalBodyBytes, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		ttl := actDefaultHeartbeatTTL
		if req.HeartbeatMS > 0 {
			ttl = time.Duration(req.HeartbeatMS) * time.Millisecond
		}
		sess, err := s.activity.ResumeAfterHandback(id, req.EnableRemoteInput, ttl, s.actions)
		if err != nil {
			s.writeActivityError(w, err)
			return
		}
		if sess.RemoteInputEnabled {
			s.authorizeControlHubForActivity(sess, ttl)
		}
		coordWriteJSON(w, http.StatusOK, sess)

	case "select-target":
		var req actSelectTargetRequest
		if err := coordDecodeJSONBody(w, r, coordMaxGoalBodyBytes, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		sess, err := s.activity.SelectReplacementTarget(id, req, s.actions)
		if err != nil {
			s.writeActivityError(w, err)
			return
		}
		if sess.RemoteInputEnabled {
			ttl := actDefaultHeartbeatTTL
			if req.HeartbeatMS > 0 {
				ttl = time.Duration(req.HeartbeatMS) * time.Millisecond
			}
			s.authorizeControlHubForActivity(sess, ttl)
		}
		coordWriteJSON(w, http.StatusOK, sess)

	case "attach":
		var req struct {
			HeartbeatMS int64 `json:"heartbeat_ms"`
		}
		if err := coordDecodeOptionalJSONBody(w, r, coordMaxGoalBodyBytes, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		ttl := actDefaultHeartbeatTTL
		if req.HeartbeatMS > 0 {
			ttl = time.Duration(req.HeartbeatMS) * time.Millisecond
		}
		sess, err := s.activity.AttachControl(id, ttl, s.actions)
		if err != nil {
			s.writeActivityError(w, err)
			return
		}
		coordWriteJSON(w, http.StatusOK, sess)

	case "heartbeat":
		var req struct {
			HeartbeatMS int64 `json:"heartbeat_ms"`
		}
		if err := coordDecodeOptionalJSONBody(w, r, coordMaxGoalBodyBytes, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		ttl := actDefaultHeartbeatTTL
		if req.HeartbeatMS > 0 {
			ttl = time.Duration(req.HeartbeatMS) * time.Millisecond
		}
		sess, err := s.activity.Heartbeat(id, ttl)
		if err != nil {
			s.writeActivityError(w, err)
			return
		}
		if sess.RemoteInputEnabled {
			s.refreshControlHubForActivity(sess, ttl)
		}
		coordWriteJSON(w, http.StatusOK, sess)

	case "input":
		var req actRemoteInputRequest
		if err := coordDecodeJSONBody(w, r, coordMaxGoalBodyBytes, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		_, paused := s.store.Settings()
		sess, err := s.activity.AuthorizeRemoteInput(id, req, paused, s.actions)
		if err != nil {
			s.writeActivityError(w, err)
			return
		}
		coordWriteJSON(w, http.StatusOK, sess)

	default:
		coordWriteJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) handleActivityStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		coordWriteJSONError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	var attached []string
	for _, raw := range r.URL.Query()["session"] {
		for _, part := range strings.Split(raw, ",") {
			if id := strings.TrimSpace(part); id != "" {
				attached = append(attached, id)
			}
		}
	}
	ch, unsub, subscribed := s.activity.Subscribe(attached...)
	if !subscribed {
		coordWriteJSONError(w, http.StatusTooManyRequests, "too many active activity streams")
		return
	}
	defer unsub()

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	writeEvent := func() bool {
		b, err := json.Marshal(s.activitySnapshot(r))
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	if !writeEvent() {
		return
	}

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.ctx.Done():
			return
		case <-ch:
			if !writeEvent() {
				return
			}
		case <-ticker.C:
			if _, err := io.WriteString(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (s *Server) writeActivityError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errActNotFound):
		coordWriteJSONError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, errActInvalid):
		coordWriteJSONError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, errActControlStopped), errors.Is(err, errActReselectRequired), errors.Is(err, errActHandbackPending), errors.Is(err, policy.ErrStale), errors.Is(err, policy.ErrRevoked):
		coordWriteJSONError(w, http.StatusConflict, err.Error())
	case errors.Is(err, policy.ErrDenied):
		coordWriteJSONError(w, http.StatusForbidden, err.Error())
	default:
		log.Printf("continuant: activity error: %v", err)
		coordWriteJSONError(w, http.StatusInternalServerError, "activity operation failed")
	}
}

func (s *Server) handleConnections(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if p == "/api/connections" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		coordWriteJSON(w, http.StatusOK, s.mergedConnections())
		return
	}
	rest := strings.TrimPrefix(p, "/api/connections/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	name, action := parts[0], parts[1]
	switch action {
	case "select":
		var req struct {
			Account  string `json:"account"`
			Label    string `json:"label"`
			Device   string `json:"device"`
			Origin   string `json:"origin"`
			TargetID string `json:"target_id"`
			Profile  string `json:"profile"`
		}
		if err := coordDecodeJSONBody(w, r, coordMaxGoalBodyBytes, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		rec, err := s.store.SelectConnection(name, req.Account, req.Label, req.Device, req.Origin)
		if err != nil {
			coordWriteJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		binding, err := s.actions.BindConnection(name, rec.Account, rec.Label, rec.Device, rec.Origin)
		if err != nil {
			s.writePolicyError(w, err)
			return
		}
		if binding.Generation > rec.Generation {
			rec.Generation = binding.Generation
		} else if rec.Generation > binding.Generation {
			_ = s.actions.SetConnectionGeneration(name, rec.Generation)
			binding.Generation = rec.Generation
		}
		if targetID := strings.TrimSpace(req.TargetID); targetID != "" {
			s.syncSelectedConnectionTarget(name, rec.Account, rec.Label, targetID, strings.TrimSpace(req.Profile))
		}
		if s.activity != nil {
			s.activity.RecordEvent("owner", "connection_selected", "", name, fmt.Sprintf("Selected connection %s account %s gen %d", name, rec.Account, binding.Generation))
		}
		coordWriteJSON(w, http.StatusOK, binding)

	case "replace":
		var req struct {
			Account  string `json:"account"`
			Label    string `json:"label"`
			Device   string `json:"device"`
			Origin   string `json:"origin"`
			TargetID string `json:"target_id"`
		}
		if err := coordDecodeJSONBody(w, r, coordMaxGoalBodyBytes, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		_, newStoreRec, revokedGoals, err := s.store.ReplaceConnectionAccount(name, req.Account, req.Label, req.Device, req.Origin)
		if err != nil {
			coordWriteJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		oldBinding, newBinding, err := s.actions.ReplaceConnection(name, newStoreRec.Account, newStoreRec.Label, newStoreRec.Device, newStoreRec.Origin)
		if err != nil {
			s.writePolicyError(w, err)
			return
		}
		for id, rev := range revokedGoals {
			s.cancelGoalRunsBefore(id, rev)
			_ = s.actions.SetTaskRevision(id, rev)
		}
		halted := 0
		if s.activity != nil {
			halted = s.activity.OnConnectionReplaced(name, actTargetRef{
				Connection: name,
				Account:    newBinding.Account,
				Generation: newBinding.Generation,
				TargetID:   strings.TrimSpace(req.TargetID),
				Label:      newBinding.Label,
			})
		}
		haltedDesktop, haltedBrowser := s.propagateConnectionReplaced(name, newBinding.Account, newBinding.Label, strings.TrimSpace(req.TargetID), newBinding.Generation)
		if s.actions != nil {
			if cur, ok := s.actions.Connection(name); ok && cur.Generation >= newBinding.Generation {
				newBinding = cur
			}
		}
		coordWriteJSON(w, http.StatusOK, map[string]any{
			"previous":                oldBinding,
			"connection":              newBinding,
			"halted_sessions":         halted,
			"halted_desktop_sessions": haltedDesktop,
			"halted_browser_sessions": haltedBrowser,
			"revoked_goals":           len(revokedGoals),
		})

	case "revoke":
		rec, revokedGoals, err := s.store.RevokeConnection(name)
		if err != nil {
			coordWriteJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		binding, err := s.actions.RevokeConnection(name)
		if err != nil {
			s.writePolicyError(w, err)
			return
		}
		for id, rev := range revokedGoals {
			s.cancelGoalRunsBefore(id, rev)
			_ = s.actions.SetTaskRevision(id, rev)
		}
		halted := 0
		if s.activity != nil {
			halted = s.activity.OnConnectionRevoked(name)
		}
		haltedDesktop, haltedBrowser := s.propagateConnectionRevoked(name, binding.Generation, false)
		coordWriteJSON(w, http.StatusOK, map[string]any{
			"connection":              binding,
			"revoked":                 rec.Revoked,
			"halted_sessions":         halted,
			"halted_desktop_sessions": haltedDesktop,
			"halted_browser_sessions": haltedBrowser,
			"revoked_goals":           len(revokedGoals),
		})

	default:
		coordWriteJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) handlePolicyGrants(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if p == "/api/policy/grants" {
		switch r.Method {
		case http.MethodGet:
			coordWriteJSON(w, http.StatusOK, s.actions.ListGrants())
		case http.MethodPost:
			var req struct {
				ID                 string         `json:"id"`
				Subject            string         `json:"subject"`
				Workspace          string         `json:"workspace"`
				Connection         string         `json:"connection"`
				Account            string         `json:"account"`
				Generation         uint64         `json:"generation"`
				Device             string         `json:"device"`
				Origin             string         `json:"origin"`
				Operation          string         `json:"operation"`
				Target             string         `json:"target"`
				Classification     string         `json:"classification"`
				AllowedRecipients  []string       `json:"allowed_recipients"`
				AllowedAttachments []string       `json:"allowed_attachments"`
				MinRevision        int64          `json:"min_revision"`
				TTLSeconds         int64          `json:"ttl_seconds"`
				ExactAction        *policy.Action `json:"exact_action"`
			}
			if err := coordDecodeJSONBody(w, r, coordMaxGoalBodyBytes, &req); err != nil {
				coordWriteDecodeError(w, err)
				return
			}
			id := strings.TrimSpace(req.ID)
			if id == "" {
				var err error
				id, err = coordRandomID(8)
				if err != nil {
					coordWriteJSONError(w, http.StatusInternalServerError, "could not create grant id")
					return
				}
				id = "grant-" + id
			}
			if req.ExactAction != nil {
				act := *req.ExactAction
				if act.Owner == "" {
					act.Owner = "owner"
				}
				if err := s.actions.GrantOwner(id, act); err != nil {
					s.writePolicyError(w, err)
					return
				}
			} else {
				var exp time.Time
				if req.TTLSeconds > 0 {
					exp = s.now().UTC().Add(time.Duration(req.TTLSeconds) * time.Second)
				}
				subject := strings.TrimSpace(req.Subject)
				if subject == "" {
					subject = "owner"
				}
				if err := s.actions.GrantTypedOwner(policy.Grant{
					ID:                 id,
					Subject:            subject,
					Workspace:          req.Workspace,
					Connection:         req.Connection,
					Account:            req.Account,
					Generation:         req.Generation,
					Device:             req.Device,
					Origin:             req.Origin,
					Operation:          req.Operation,
					Target:             req.Target,
					Classification:     req.Classification,
					AllowedRecipients:  req.AllowedRecipients,
					AllowedAttachments: req.AllowedAttachments,
					MinRevision:        req.MinRevision,
					Expires:            exp,
				}); err != nil {
					s.writePolicyError(w, err)
					return
				}
			}
			if s.activity != nil {
				s.activity.RecordEvent("owner", "grant_created", "", req.Connection, fmt.Sprintf("Created owner grant %s", id))
			}
			coordWriteJSON(w, http.StatusCreated, map[string]any{"id": id, "granted": true})
		default:
			w.Header().Set("Allow", "GET, POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return
	}

	rest := strings.TrimPrefix(p, "/api/policy/grants/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] != "revoke" {
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.actions.RevokeOwner(parts[0]); err != nil {
		s.writePolicyError(w, err)
		return
	}
	if s.activity != nil {
		s.activity.RecordEvent("owner", "grant_revoked", "", "", fmt.Sprintf("Revoked owner grant %s", parts[0]))
	}
	coordWriteJSON(w, http.StatusOK, map[string]any{"id": parts[0], "revoked": true})
}

func (s *Server) handleActions(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/api/actions/propose":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var req policy.Action
		if err := coordDecodeJSONBody(w, r, coordMaxDeviceBodyBytes, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		dec, dig, err := s.actions.Proposal(req)
		if err != nil {
			s.writePolicyError(w, err)
			return
		}
		coordWriteJSON(w, http.StatusOK, map[string]any{"decision": dec, "digest": dig})

	case p == "/api/actions/approve":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var req struct {
			Digest     string `json:"digest"`
			TTLSeconds int64  `json:"ttl_seconds"`
		}
		if err := coordDecodeJSONBody(w, r, coordMaxGoalBodyBytes, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		ttl := 10 * time.Minute
		if req.TTLSeconds > 0 {
			ttl = time.Duration(req.TTLSeconds) * time.Second
		}
		if err := s.actions.ApproveOwner(strings.TrimSpace(req.Digest), s.now().UTC().Add(ttl)); err != nil {
			s.writePolicyError(w, err)
			return
		}
		if s.activity != nil {
			s.activity.RecordEvent("owner", "action_approved", "", "", "Recorded exact single-use owner approval")
		}
		coordWriteJSON(w, http.StatusOK, map[string]any{"approved": true, "digest": strings.TrimSpace(req.Digest)})

	case p == "/api/actions/execute":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var req struct {
			IntentID string        `json:"intent_id"`
			Action   policy.Action `json:"action"`
		}
		if err := coordDecodeJSONBody(w, r, coordMaxDeviceBodyBytes, &req); err != nil {
			coordWriteDecodeError(w, err)
			return
		}
		if s.actionDispatcher == nil {
			coordWriteJSONError(w, http.StatusNotImplemented, "no action dispatcher configured")
			return
		}
		receipt, err := s.actions.Execute(strings.TrimSpace(req.IntentID), req.Action, func(key string) (string, error) {
			if err := s.actions.VerifyEffect(strings.TrimSpace(req.IntentID), req.Action); err != nil {
				return "", err
			}
			return s.actionDispatcher(r.Context(), key, req.Action)
		})
		if err != nil {
			if errors.Is(err, policy.ErrUnknownOutcome) {
				if s.activity != nil {
					s.activity.RecordEvent("system", "delivery_unconfirmed", "", req.Action.Connection, fmt.Sprintf("Delivery unconfirmed for %s; manual investigation required", receipt.IntentID))
				}
				coordWriteJSON(w, http.StatusConflict, map[string]any{
					"error":   err.Error(),
					"receipt": receipt,
				})
				return
			}
			s.writePolicyError(w, err)
			return
		}
		if s.activity != nil {
			s.activity.RecordEvent("owner", "action_executed", "", req.Action.Connection, fmt.Sprintf("Executed %s (%s)", req.Action.Operation, receipt.IntentID))
		}
		coordWriteJSON(w, http.StatusOK, receipt)

	case p == "/api/actions/receipts":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		coordWriteJSON(w, http.StatusOK, s.actions.Snapshot())

	case strings.HasPrefix(p, "/api/actions/receipts/"):
		rest := strings.TrimPrefix(p, "/api/actions/receipts/")
		parts := strings.Split(rest, "/")
		if len(parts) == 1 && parts[0] != "" {
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", "GET")
				coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			rec, err := s.actions.Receipt(parts[0])
			if err != nil {
				s.writePolicyError(w, err)
				return
			}
			coordWriteJSON(w, http.StatusOK, rec)
			return
		}
		if len(parts) == 2 && parts[0] != "" && parts[1] == "reconcile" {
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				coordWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			var req struct {
				RemoteID string `json:"remote_id"`
				Outcome  string `json:"outcome"`
				Evidence string `json:"evidence"`
			}
			if err := coordDecodeJSONBody(w, r, coordMaxDeviceBodyBytes, &req); err != nil {
				coordWriteDecodeError(w, err)
				return
			}
			rec, err := s.actions.ReconcileWithEvidence(parts[0], req.RemoteID, req.Outcome, []byte(strings.TrimSpace(req.Evidence)))
			if err != nil {
				if errors.Is(err, policy.ErrUnknownOutcome) {
					coordWriteJSON(w, http.StatusConflict, map[string]any{
						"error":   err.Error(),
						"receipt": rec,
					})
					return
				}
				s.writePolicyError(w, err)
				return
			}
			if s.activity != nil {
				s.activity.RecordEvent("owner", "receipt_reconciled", "", rec.Connection, fmt.Sprintf("Reconciled %s from provider evidence", rec.IntentID))
			}
			coordWriteJSON(w, http.StatusOK, rec)
			return
		}
		coordWriteJSONError(w, http.StatusNotFound, "not found")

	default:
		coordWriteJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) writePolicyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, policy.ErrNotFound):
		coordWriteJSONError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, policy.ErrDenied), errors.Is(err, policy.ErrApprovalRequired):
		coordWriteJSONError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, policy.ErrStale), errors.Is(err, policy.ErrRevoked), errors.Is(err, policy.ErrUnknownOutcome):
		coordWriteJSONError(w, http.StatusConflict, err.Error())
	default:
		log.Printf("continuant: policy error: %v", err)
		coordWriteJSONError(w, http.StatusInternalServerError, "policy operation failed")
	}
}

type emergencyStopSummary struct {
	RevokedGoals            int
	StoppedActivitySessions int
	StoppedDesktopSessions  int
	StoppedBrowserSessions  int
}

func (s *Server) stopInteractiveSubsystems(reason string, fromControls bool) (desktopStopped, browserStopped int) {
	if s.desktop != nil {
		desktopStopped = s.desktop.StopAll(reason)
	}
	if s.browserSessions != nil {
		browserStopped = s.browserSessions.StopAll(reason)
	}
	if s.browserBroker != nil {
		s.browserBroker.StopAll(reason)
	}
	if s.usesDefaultBrowserBroker {
		defaultBrowserBroker.StopAll(reason)
	}
	if s.ambient != nil {
		s.ambient.DisableAll(reason)
	}
	if s.ambientReceiver != nil {
		_ = s.ambientReceiver.SetEnabled(false)
	}
	if s.controlHub != nil {
		s.controlHub.Stop(reason)
	}
	if !fromControls && s.media != nil {
		if ms, ok := s.media.(*mediaSubsystem); ok {
			ms.externalEmergencyStop(reason)
		}
	}
	return desktopStopped, browserStopped
}

func (s *Server) executeEmergencyStop(reason string, fromControls bool) (emergencyStopSummary, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "owner emergency stop"
	}
	var out emergencyStopSummary
	pauseTrue := true
	revokedRevs, _, err := s.store.UpdateSettings(nil, &pauseTrue)
	if err != nil {
		return out, err
	}
	out.RevokedGoals = len(revokedRevs)
	for id, rev := range revokedRevs {
		s.cancelGoalRunsBefore(id, rev)
		if s.actions != nil {
			_ = s.actions.SetTaskRevision(id, rev)
		}
	}
	if s.activity != nil {
		stopped, err := s.activity.StopAll(reason)
		if err != nil {
			return out, err
		}
		out.StoppedActivitySessions = stopped
	}
	out.StoppedDesktopSessions, out.StoppedBrowserSessions = s.stopInteractiveSubsystems(reason, fromControls)
	return out, nil
}

func (s *Server) emergencyStopAll() error {
	_, err := s.executeEmergencyStop("owner emergency stop", true)
	return err
}

func (s *Server) propagateConnectionReplaced(name, account, label, targetID string, generation uint64) (desktopHalted, browserHalted int) {
	if s.desktop != nil {
		desktopHalted = s.desktop.OnConnectionReplaced(name, account, label, targetID, generation)
	}
	if s.browserSessions != nil {
		browserHalted = s.browserSessions.OnConnectionReplaced(name, account, label, targetID, generation)
	}
	if name == "browser" || strings.HasPrefix(name, "browser:") {
		reason := fmt.Sprintf("connection %s replaced", name)
		if s.browserBroker != nil {
			s.browserBroker.RevokeGeneration(reason)
		}
		if s.usesDefaultBrowserBroker {
			defaultBrowserBroker.RevokeGeneration(reason)
		}
	}
	if s.ambientReceiver != nil {
		_ = s.ambientReceiver.SetEnabled(false)
	}
	if s.controlHub != nil {
		s.controlHub.Revoke(fmt.Sprintf("connection %s replaced; fresh target selection and grant required", name))
	}
	if s.connectors != nil {
		if connID, ok := strings.CutPrefix(name, "google:"); ok && connID != "" {
			if gSvc := s.connectors.GoogleService(); gSvc != nil {
				if existing, err := gSvc.GetConnection(connID); err == nil {
					email := strings.TrimSpace(account)
					if !strings.Contains(email, "@") {
						if strings.Contains(label, "@") {
							email = strings.TrimSpace(label)
						} else if email != "" {
							email = email + "@replaced.invalid"
						}
					}
					activeTarget := strings.TrimSpace(targetID)
					if activeTarget == "" {
						activeTarget = existing.StoppedTarget
					}
					if _, err := gSvc.ReplaceAccount(connID, account, email, activeTarget); err != nil {
						_, _ = gSvc.RevokeConnection(connID)
					}
				}
			}
		}
		if connID, ok := strings.CutPrefix(name, "social:"); ok && connID != "" {
			if sSvc := s.connectors.SocialService(); sSvc != nil {
				_, _ = sSvc.RevokeConnection(connID)
			}
		}
	}
	if s.media != nil {
		if ms, ok := s.media.(*mediaSubsystem); ok {
			ms.syncConnectionReplaced(name, account, label, generation)
		}
	}
	return desktopHalted, browserHalted
}

func (s *Server) propagateConnectionRevoked(name string, generation uint64, fromControls bool) (desktopHalted, browserHalted int) {
	reason := fmt.Sprintf("connection %s revoked", name)
	if s.desktop != nil {
		desktopHalted = s.desktop.RevokeConnection(name, reason)
	}
	if s.browserSessions != nil {
		browserHalted = s.browserSessions.RevokeConnection(name, reason)
	}
	if name == "browser" || strings.HasPrefix(name, "browser:") {
		if s.browserBroker != nil {
			s.browserBroker.RevokeGeneration(reason)
		}
		if s.usesDefaultBrowserBroker {
			defaultBrowserBroker.RevokeGeneration(reason)
		}
	}
	if name == "device" && s.ambient != nil {
		s.ambient.DisableAll(reason)
	}
	if s.ambientReceiver != nil {
		_ = s.ambientReceiver.SetEnabled(false)
	}
	if s.controlHub != nil {
		s.controlHub.Revoke(reason)
	}
	if s.connectors != nil {
		if connID, ok := strings.CutPrefix(name, "google:"); ok && connID != "" {
			if gSvc := s.connectors.GoogleService(); gSvc != nil {
				_, _ = gSvc.RevokeConnection(connID)
			}
		}
		if connID, ok := strings.CutPrefix(name, "social:"); ok && connID != "" {
			if sSvc := s.connectors.SocialService(); sSvc != nil {
				_, _ = sSvc.RevokeConnection(connID)
			}
		}
	}
	if !fromControls && s.media != nil {
		if ms, ok := s.media.(*mediaSubsystem); ok {
			ms.syncConnectionRevoked(name, generation)
		}
	}
	return desktopHalted, browserHalted
}

func (s *Server) onMediaConnectionRevoked(connID string) error {
	connID = strings.TrimSpace(connID)
	if connID == "" {
		return nil
	}
	_, revokedGoals, _ := s.store.RevokeConnection(connID)
	var gen uint64
	if s.actions != nil {
		if b, err := s.actions.RevokeConnection(connID); err == nil {
			gen = b.Generation
		}
	}
	for id, rev := range revokedGoals {
		s.cancelGoalRunsBefore(id, rev)
		if s.actions != nil {
			_ = s.actions.SetTaskRevision(id, rev)
		}
	}
	if s.activity != nil {
		s.activity.OnConnectionRevoked(connID)
	}
	s.propagateConnectionRevoked(connID, gen, true)
	return nil
}

func (s *Server) authorizeControlHubForActivity(sess actSession, ttl time.Duration) {
	if s.controlHub == nil || !sess.RemoteInputEnabled || sess.State != actStateActive {
		return
	}
	if _, paused := s.store.Settings(); paused {
		return
	}
	if ttl <= 0 {
		ttl = actDefaultHeartbeatTTL
	}
	_, _ = s.controlHub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner",
		ControlID:       "activity:" + sess.ID,
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
		SelectedTarget:  sess.TargetID,
		HeartbeatTTL:    ttl,
	})
}

func (s *Server) refreshControlHubForActivity(sess actSession, ttl time.Duration) {
	if s.controlHub == nil || !sess.RemoteInputEnabled || sess.State != actStateActive {
		return
	}
	if _, paused := s.store.Settings(); paused {
		return
	}
	ctrlID := "activity:" + sess.ID
	if err := s.controlHub.Heartbeat(ctrlID); err == nil {
		return
	} else if errors.Is(err, ErrControlLoss) {
		if s.ambientReceiver != nil {
			_ = s.ambientReceiver.SetEnabled(false)
		}
		return
	}
	st := s.controlHub.State()
	if !st.ControlLost {
		s.authorizeControlHubForActivity(sess, ttl)
	}
}

func (s *Server) onActivityControlAttached(sess actSession) {
	ttl := actDefaultHeartbeatTTL
	if sess.ControlHeartbeatUntil != nil {
		if rem := sess.ControlHeartbeatUntil.Sub(s.now().UTC()); rem > 0 {
			ttl = rem
		}
	}
	s.authorizeControlHubForActivity(sess, ttl)
}

func (s *Server) onActivityControlLost(_, reason string) {
	if s.ambientReceiver != nil {
		_ = s.ambientReceiver.SetEnabled(false)
	}
	if s.controlHub != nil {
		s.controlHub.TriggerControlLoss(reason)
	}
}

func (s *Server) revokeControlBridge(reason string) {
	if s.ambientReceiver != nil {
		_ = s.ambientReceiver.SetEnabled(false)
	}
	if s.controlHub != nil {
		s.controlHub.Revoke(reason)
	}
}

func (s *Server) onMediaTakeoverStart(target controlTarget) {
	if s.controlHub == nil {
		return
	}
	_, _ = s.controlHub.Authorize(OwnerControlAuthConfig{
		OwnerID:         "owner",
		ControlID:       "takeover:" + target.ID,
		ActivityVisible: true,
		StopArmed:       true,
		HandbackReady:   true,
		SelectedTarget:  target.ID,
		HeartbeatTTL:    ownerControlMaxHeartbeatTTL,
	})
}

func (s *Server) onMediaTakeoverHandback(reason string) {
	if s.ambientReceiver != nil {
		_ = s.ambientReceiver.SetEnabled(false)
	}
	if s.controlHub != nil {
		s.controlHub.Stop(reason)
	}
}

func (s *Server) onMediaConnectionReplaced(connID, account, label string, generation uint64) {
	connID = strings.TrimSpace(connID)
	if connID == "" {
		return
	}
	if s.activity != nil {
		s.activity.OnConnectionReplaced(connID, actTargetRef{
			Connection: connID,
			Account:    account,
			Generation: generation,
			Label:      label,
		})
	}
	s.propagateConnectionReplaced(connID, account, label, "", generation)
}

func (s *Server) syncSelectedConnectionTarget(name, account, label, targetID, profile string) {
	if targetID == "" {
		return
	}
	if profile == "" {
		profile = ProfileClientGranted
	}
	switch {
	case name == "browser" || strings.HasPrefix(name, "browser:"):
		if s.browserSessions != nil && s.browserBroker != nil {
			cfg := BrowserConnectionConfig{
				ConnectionID: name,
				Profile:      profile,
				AccountID:    account,
				DisplayName:  label,
				TargetID:     targetID,
			}
			if profile == ProfileClientGranted {
				cfg.Broker = s.browserBroker
			}
			_, _ = s.browserSessions.RegisterConnection(cfg)
		}
	case name == "desktop" || strings.HasPrefix(name, "desktop:"):
		if s.desktop != nil && profile == ProfileClientGranted {
			_, _ = s.desktop.RegisterTarget(DesktopTargetRegistration{
				ConnectionID: name,
				Profile:      ProfileClientGranted,
				AccountID:    account,
				DisplayName:  label,
				TargetID:     targetID,
				Driver:       newClientDesktopTargetDriver(targetID, label),
			})
		}
	}
}

func (s *Server) handleAmbient(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/ambient/enable":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			ambientWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if _, paused := s.store.Settings(); paused {
			ambientWriteError(w, ErrOwnerStopped)
			return
		}
		if s.controlHub != nil && s.controlHub.Check(s.now()) != nil {
			prevTarget := s.controlHub.State().SelectedTarget
			if _, err := s.controlHub.Authorize(OwnerControlAuthConfig{
				OwnerID:         "owner",
				ControlID:       "ambient-owner",
				ActivityVisible: true,
				StopArmed:       true,
				HandbackReady:   true,
				SelectedTarget:  prevTarget,
				HeartbeatTTL:    ownerControlMaxHeartbeatTTL,
			}); err != nil {
				ambientWriteError(w, err)
				return
			}
		}
		if err := s.ambient.SetEnabled(true); err != nil {
			ambientWriteError(w, err)
			return
		}
		if s.ambientReceiver != nil {
			if err := s.ambientReceiver.SetEnabled(true); err != nil {
				s.ambient.DisableAll("ambient receiver enable failed")
				ambientWriteError(w, err)
				return
			}
		}
		if s.activity != nil {
			s.activity.RecordEvent("owner", "ambient_enabled", "", "ambient", "Owner explicitly enabled ambient collection")
		}
		enabled, sources, dropped := s.ambient.Status()
		ambientWriteJSON(w, http.StatusOK, map[string]any{
			"enabled":                 enabled,
			"sources":                 sources,
			"sensitive_permissions":   s.ambient.SensitivePermissions(),
			"advertised_integrations": s.ambient.AdvertisedIntegrations(),
			"dropped":                 dropped,
		})

	case "/api/ambient/disable":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			ambientWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var req struct {
			Reason string `json:"reason"`
		}
		if err := coordDecodeOptionalJSONBody(w, r, 4096, &req); err != nil {
			ambientWriteDecodeError(w, err)
			return
		}
		reason := strings.TrimSpace(req.Reason)
		if reason == "" {
			reason = "owner disabled ambient collection"
		}
		s.ambient.DisableAll(reason)
		if s.ambientReceiver != nil {
			_ = s.ambientReceiver.SetEnabled(false)
		}
		if s.controlHub != nil && s.controlHub.State().ControlID == "ambient-owner" {
			s.controlHub.Revoke(reason)
		}
		if s.activity != nil {
			s.activity.RecordEvent("owner", "ambient_disabled", "", "ambient", reason)
		}
		ambientWriteJSON(w, http.StatusOK, map[string]any{"enabled": false})

	case "/api/ambient/batches":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			ambientWriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var batches []AmbientBatch
		if s.ambientReceiver != nil {
			batches = s.ambientReceiver.Batches()
		}
		if batches == nil {
			batches = []AmbientBatch{}
		}
		ambientWriteJSON(w, http.StatusOK, map[string]any{"batches": batches})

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
			s.ambient.DisableAll(req.Reason)
			if s.ambientReceiver != nil {
				_ = s.ambientReceiver.SetEnabled(false)
			}
			if s.controlHub != nil && s.controlHub.State().ControlID == "ambient-owner" {
				s.controlHub.Revoke(req.Reason)
			}
			ambientWriteJSON(w, http.StatusOK, map[string]any{"enabled": false})
			return
		}
		if err := s.ambient.SetEnabled(true); err != nil {
			ambientWriteError(w, err)
			return
		}
		if s.ambientReceiver != nil {
			if err := s.ambientReceiver.SetEnabled(true); err != nil {
				s.ambient.DisableAll("ambient receiver enable failed")
				ambientWriteError(w, err)
				return
			}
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
			err = s.ambient.SetSourceOptIn(req.Source, true)
			if err == nil && s.ambientReceiver != nil {
				s.ambientReceiver.AllowSource(req.Source)
			}
		} else {
			err = s.ambient.RevokeSource(req.Source, req.Reason)
			if err == nil && s.ambientReceiver != nil {
				s.ambientReceiver.RevokeSource(req.Source)
			}
		}
		if err != nil {
			ambientWriteError(w, err)
			return
		}
		_, sources, _ := s.ambient.Status()
		ambientWriteJSON(w, http.StatusOK, map[string]any{"sources": sources})

	default:
		s.ambient.Handler().ServeHTTP(w, r)
	}
}

func (s *Server) serveMemoryHTTP(w http.ResponseWriter, r *http.Request) {
	s.memory.ServeHTTP(w, r)
}

func (s *Server) scrubForgottenMemoryFromGoals(forgottenKeys map[string]struct{}) {
	if len(forgottenKeys) == 0 || s.store == nil {
		return
	}
	_, revokedGoals, err := s.store.ScrubMemorySources(forgottenKeys)
	if err != nil {
		log.Printf("continuant: scrub forgotten memory from goals: %v", err)
		return
	}
	for id, rev := range revokedGoals {
		s.cancelGoalRunsBefore(id, rev)
		if s.actions != nil {
			_ = s.actions.SetTaskRevision(id, rev)
		}
	}
}
