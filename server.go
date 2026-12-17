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
	OwnerToken    string
	DeviceToken   string
	UIHTML        []byte
	MaxConcurrent int
	JobLease      time.Duration
	StepTimeout   time.Duration
	ReviewTimeout time.Duration
	Now           func() time.Time
	Decide        func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error)
	FetchPage     func(ctx context.Context, raw string) (string, error)
	ReadBrowser   func(ctx context.Context, query, openURL string) (string, error)
	HandleBrowser func(w http.ResponseWriter, r *http.Request)
}

type SettingsView struct {
	Profile string `json:"profile"`
	Paused  bool   `json:"paused"`
	Browser bool   `json:"browser"`
	Device  bool   `json:"device"`
	Model   string `json:"model"`
}

type Server struct {
	actions         *policy.Store
	memory          http.Handler
	store           *Store
	ownerToken      string
	deviceToken     string
	uiHTML          []byte
	jobLease        time.Duration
	stepTimeout     time.Duration
	reviewTimeout   time.Duration
	now             func() time.Time
	decideFn        func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error)
	fetchPageFn     func(ctx context.Context, raw string) (string, error)
	readBrowserFn   func(ctx context.Context, query, openURL string) (string, error)
	handleBrowserFn func(w http.ResponseWriter, r *http.Request)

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
	memory, err := newMemoryHandler(store.dir)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		actions:         actions,
		memory:          memory,
		store:           store,
		ownerToken:      cfg.OwnerToken,
		deviceToken:     cfg.DeviceToken,
		uiHTML:          cfg.UIHTML,
		jobLease:        jobLease,
		stepTimeout:     stepTimeout,
		reviewTimeout:   reviewTimeout,
		now:             nowFn,
		decideFn:        decideFn,
		fetchPageFn:     fetchPageFn,
		readBrowserFn:   readBrowserFn,
		handleBrowserFn: handleBrowserFn,
		ctx:             ctx,
		cancel:          cancel,
		wakeCh:          make(chan struct{}, 1),
		sem:             make(chan struct{}, maxConc),
		activeRuns:      make(map[string]map[int64]context.CancelCauseFunc),
		minRev:          make(map[string]int64),
	}, nil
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

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Cache-Control", "no-store")

	p := r.URL.Path
	if p == "/" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(s.uiHTML)
		}
		return
	}

	if p == "/api/memory" || strings.HasPrefix(p, "/api/memory/") {
		if !coordAuthorizeBearer(r, s.ownerToken) {
			coordWriteUnauthorized(w)
			return
		}
		s.memory.ServeHTTP(w, r)
		return
	}
	if p == "/api/settings" {
		if !coordAuthorizeBearer(r, s.ownerToken) {
			coordWriteUnauthorized(w)
			return
		}
		s.handleSettings(w, r)
		return
	}

	if p == "/api/goals" || strings.HasPrefix(p, "/api/goals/") {
		if !coordAuthorizeBearer(r, s.ownerToken) {
			coordWriteUnauthorized(w)
			return
		}
		s.handleGoals(w, r)
		return
	}

	if strings.HasPrefix(p, "/api/device/") {
		if s.deviceToken == "" || !coordAuthorizeBearer(r, s.deviceToken) {
			coordWriteUnauthorized(w)
			return
		}
		s.handleDevice(w, r)
		return
	}

	if strings.HasPrefix(p, "/api/browser/") {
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
	Goal     string `json:"goal"`
	URL      string `json:"url"`
	Interval int    `json:"interval"`
	Device   bool   `json:"device"`
	Once     bool   `json:"once"`
	Browser  bool   `json:"browser"`
	OpenPage bool   `json:"open_page"`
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
	if req.Browser && os.Getenv(browserTokenEnvVar) == "" {
		coordWriteJSONError(w, http.StatusBadRequest, "browser access is not available")
		return
	}

	view, err := s.store.CreateGoalWithOptions(goalText, cleanURL, interval, GoalOptions{
		Once:           req.Once,
		Device:         req.Device,
		Browser:        req.Browser,
		OpenPage:       req.OpenPage,
		BrowserBinding: browserBinding(req.Browser),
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
