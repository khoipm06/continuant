package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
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
}

type Server struct {
	store         *Store
	ownerToken    string
	deviceToken   string
	uiHTML        []byte
	jobLease      time.Duration
	stepTimeout   time.Duration
	reviewTimeout time.Duration
	now           func() time.Time
	decideFn      func(ctx context.Context, goal, evidence, previous string, tools plannerTools) (Decision, error)
	fetchPageFn   func(ctx context.Context, raw string) (string, error)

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

	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		store:         store,
		ownerToken:    cfg.OwnerToken,
		deviceToken:   cfg.DeviceToken,
		uiHTML:        cfg.UIHTML,
		jobLease:      jobLease,
		stepTimeout:   stepTimeout,
		reviewTimeout: reviewTimeout,
		now:           nowFn,
		decideFn:      decideFn,
		fetchPageFn:   fetchPageFn,
		ctx:           ctx,
		cancel:        cancel,
		wakeCh:        make(chan struct{}, 1),
		sem:           make(chan struct{}, maxConc),
		activeRuns:    make(map[string]map[int64]context.CancelCauseFunc),
		minRev:        make(map[string]int64),
	}, nil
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

	if strings.HasPrefix(p, "/api/") {
		coordWriteJSONError(w, http.StatusNotFound, "not found")
		return
	}

	http.NotFound(w, r)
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

type createGoalRequest struct {
	Goal     string `json:"goal"`
	URL      string `json:"url"`
	Interval int    `json:"interval"`
	Device   bool   `json:"device"`
}

func (s *Server) handleCreateGoal(w http.ResponseWriter, r *http.Request) {
	var req createGoalRequest
	if err := coordDecodeJSONBody(w, r, coordMaxGoalBodyBytes, &req); err != nil {
		coordWriteDecodeError(w, err)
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
	if req.Interval < coordMinIntervalSec || req.Interval > coordMaxIntervalSec {
		coordWriteJSONError(w, http.StatusBadRequest, fmt.Sprintf("interval must be between %d and %d seconds", coordMinIntervalSec, coordMaxIntervalSec))
		return
	}

	view, err := s.store.CreateGoal(goalText, cleanURL, req.Interval, req.Device)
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
